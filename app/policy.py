"""Hostname scope and a DNS-pinning forward proxy for command-line tools."""
import asyncio
import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field, field_validator

from app.scanner import hostname


def rule(value):
    value = value.strip()
    return '*.' + hostname(value[2:]) if value.startswith('*.') else hostname(value)


def matches(host, pattern):
    return host.endswith('.' + pattern[2:]) if pattern.startswith('*.') else host == pattern


class Program(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    platform: str = Field(default='Other', max_length=40)
    brief_url: str = Field(default='', max_length=1000)
    include: list[str] = Field(min_length=1, max_length=100)
    exclude: list[str] = Field(default_factory=list, max_length=100)
    rate: int = Field(default=2, ge=1, le=20)
    ports: list[int] = Field(default_factory=lambda: [80, 443], min_length=1, max_length=10)
    headers: dict[str, str] = Field(default_factory=dict, max_length=10)

    @field_validator('include', 'exclude')
    @classmethod
    def scopes(cls, values):
        return list(dict.fromkeys(rule(v) for v in values))

    @field_validator('ports')
    @classmethod
    def port_numbers(cls, values):
        if any(not 1 <= p <= 65535 for p in values):
            raise ValueError('Cổng phải từ 1 đến 65535')
        return sorted(set(values))

    @field_validator('headers')
    @classmethod
    def identification_headers(cls, headers):
        for name, value in headers.items():
            if not re.fullmatch(r'[A-Za-z0-9-]{1,80}', name) or name.lower() in ('host', 'authorization', 'cookie', 'proxy-authorization', 'connection', 'content-length', 'transfer-encoding'):
                raise ValueError('Chỉ dùng header nhận diện researcher, không dùng cookie/token đăng nhập')
            if not value.isascii() or '\r' in value or '\n' in value or len(value) > 500:
                raise ValueError('Giá trị header phải là ASCII, một dòng, tối đa 500 ký tự')
        return headers


class Scope:
    def __init__(self, config):
        self.config = config
        self.include = config.get('include', [])
        self.exclude = config.get('exclude', [])
        self.rate = config.get('rate', 2)
        self.ports = config.get('ports', [80, 443])
        self.headers = config.get('headers', {})

    def allows_host(self, host):
        try:
            host = hostname(host)
        except (ValueError, UnicodeError):
            return False
        return any(matches(host, r) for r in self.include) and not any(matches(host, r) for r in self.exclude)

    def url(self, value):
        try:
            parsed = urlsplit(value)
            if parsed.scheme not in ('http', 'https') or parsed.username or parsed.password or not self.allows_host(parsed.hostname or ''):
                return None
            port = parsed.port or (443 if parsed.scheme == 'https' else 80)
            if port not in self.ports:
                return None
            host = hostname(parsed.hostname)
            authority = host if port == (443 if parsed.scheme == 'https' else 80) else f'{host}:{port}'
            return urlunsplit((parsed.scheme, authority, parsed.path or '/', parsed.query, ''))
        except (ValueError, UnicodeError):
            return None

    def regex(self):
        parts = [r'(?:[a-z0-9-]+\.)+' + re.escape(r[2:]) if r.startswith('*.') else re.escape(r) for r in self.include]
        return r'^https?://(?:' + '|'.join(parts) + r')(?::\d+)?(?:/|$)'


async def public_addresses(host):
    infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM), 8)
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    if not addresses or any(not ipaddress.ip_address(ip).is_global for ip in addresses):
        raise ValueError('DNS không public; chặn kết nối')
    return addresses


class ScopeProxy:
    """Re-resolve/check each new connection and connect only to the checked IP.

    Host/port scope (not path scope). CONNECT is opaque TLS; tools own HTTP rate
    limiting. This is a routing guard, not an OS sandbox for arbitrary binaries.
    """
    def __init__(self, scope, hosts):
        self.scope, self.hosts = scope, set(hosts)
        self.clients = set()
        self.blocked = 0

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.handle, '127.0.0.1', 0, limit=65536)
        self.url = f'http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}'
        return self

    async def __aexit__(self, *args):
        self.server.close()
        await self.server.wait_closed()
        for task in list(self.clients):
            task.cancel()
        await asyncio.gather(*list(self.clients), return_exceptions=True)

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.clients.add(task)
        upstream = None
        try:
            raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
            method, target, version = raw.split(b'\r\n', 1)[0].decode('ascii').split(' ')
            if method == 'CONNECT':
                parsed = urlsplit('https://' + target)
            else:
                if method not in ('GET', 'HEAD', 'OPTIONS'):
                    raise ValueError('Method not permitted')
                parsed = urlsplit(target)
            host = hostname(parsed.hostname or '')
            port = parsed.port or (443 if method == 'CONNECT' or parsed.scheme == 'https' else 80)
            if host not in self.hosts or not self.scope.allows_host(host) or port not in self.scope.ports:
                raise ValueError('Out of scope')
            addresses = await public_addresses(host)
            remote, upstream = await asyncio.wait_for(asyncio.open_connection(addresses[0], port), 10)
            if method == 'CONNECT':
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            else:
                path = urlunsplit(('', '', parsed.path or '/', parsed.query, ''))
                headers = []
                for line in raw.split(b'\r\n')[1:-2]:
                    if line.split(b':', 1)[0].lower() not in (b'host', b'connection', b'proxy-connection', b'proxy-authorization'):
                        headers.append(line)
                authority = host if port == 80 else f'{host}:{port}'
                upstream.write(f'{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n'.encode() + b'\r\n'.join(headers) + b'\r\n\r\n')
                await upstream.drain()
            await writer.drain()

            async def relay(source, sink):
                while data := await source.read(65536):
                    sink.write(data)
                    await sink.drain()

            bridges = [asyncio.create_task(relay(reader, upstream)), asyncio.create_task(relay(remote, writer))]
            try:
                await asyncio.wait(bridges, timeout=90, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for bridge in bridges:
                    bridge.cancel()
                await asyncio.gather(*bridges, return_exceptions=True)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.blocked += 1
            try:
                writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
        finally:
            if upstream:
                upstream.close()
            writer.close()
            self.clients.discard(task)
