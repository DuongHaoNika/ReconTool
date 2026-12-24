import asyncio
import ipaddress
import os
import re
import shutil
import socket
from datetime import datetime, timezone

import aiohttp
import dns.asyncresolver

# Never passed to scanning tools.
SECRETS = ('SECURITYTRAILS_API_KEY', 'SHODAN_API_KEY', 'APP_TOKEN', 'BROWSER_TOKEN', 'TELEGRAM_BOT_TOKEN', 'TELEGRAM_CHAT_ID')
MAX_HOSTS = max(1, int(os.getenv('MAX_HOSTS', '2000')))


def hostname(value):
    value = value.strip().rstrip('.').lower().encode('idna').decode()
    if len(value) > 253 or '.' not in value or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in value.split('.')):
        raise ValueError('Tên miền không hợp lệ; chỉ nhập hostname, không nhập URL.')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError('Vui lòng nhập tên miền, không phải địa chỉ IP.')


def in_scope(host, domain):
    return host == domain or host.endswith('.' + domain)


async def discover(domain, sources):
    found = {domain: {'apex'}}
    warnings = []

    def add(value, source):
        try:
            value = hostname(value.removeprefix('*.'))
            if in_scope(value, domain):
                if value not in found and len(found) >= MAX_HOSTS:
                    return
                found.setdefault(value, set()).add(source)
        except (ValueError, UnicodeError):
            pass

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60), trust_env=False) as session:
        for source in sources:
            try:
                if source == 'securitytrails':
                    key = os.getenv('SECURITYTRAILS_API_KEY')
                    if not key:
                        raise ValueError('chưa cấu hình API key')
                    async with session.get(f'https://api.securitytrails.com/v1/domain/{domain}/subdomains', headers={'APIKEY': key}) as response:
                        if response.status != 200:
                            raise ValueError(f'HTTP {response.status} (kiểm tra key/quota)')
                        data = await response.json()
                    for label in data.get('subdomains', []):
                        add(f'{label}.{domain}', source)
                    if data.get('meta', {}).get('limit_reached'):
                        warnings.append('SecurityTrails giới hạn kết quả theo gói tài khoản.')
                elif source == 'crtsh':
                    async with session.get('https://crt.sh/', params={'q': '%.' + domain, 'output': 'json'}) as response:
                        if response.status != 200:
                            raise ValueError(f'HTTP {response.status}')
                        data = await response.json(content_type=None)
                    for item in data:
                        for name in item.get('name_value', '').splitlines():
                            add(name, source)
                elif source == 'subfinder':
                    if not shutil.which('subfinder'):
                        raise ValueError('không có binary; chạy bản Docker để sử dụng')
                    process = await asyncio.create_subprocess_exec('subfinder', '-d', domain, '-silent', '-max-time', '2', env={k: v for k, v in os.environ.items() if k not in SECRETS}, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
                    try:
                        stdout, _ = await asyncio.wait_for(process.communicate(), 150)
                    except (asyncio.TimeoutError, asyncio.CancelledError):
                        process.kill()
                        await process.wait()
                        raise
                    if process.returncode:
                        raise ValueError('subfinder kết thúc với lỗi')
                    for name in stdout.decode(errors='replace').splitlines():
                        add(name, source)
            except Exception as exc:
                warnings.append(f'{source}: {type(exc).__name__}' if not isinstance(exc, ValueError) else f'{source}: {exc}')
    if len(found) >= MAX_HOSTS:
        warnings.append(f'Đã chạm giới hạn {MAX_HOSTS} hostname; kết quả có thể chưa đầy đủ.')
    return [{'hostname': h, 'sources': sorted(s), 'status': 'not_checked'} for h, s in sorted(found.items())], warnings


class PinnedResolver(aiohttp.abc.AbstractResolver):
    def __init__(self, addresses):
        self.addresses = addresses

    async def resolve(self, host, port=0, family=socket.AF_INET):
        return [dict(hostname=host, host=ip, port=port, family=socket.AF_INET6 if ':' in ip else socket.AF_INET, proto=0, flags=0) for ip in self.addresses]

    async def close(self):
        pass


def fingerprint(headers, body):
    tech = []
    for key in ('Server', 'X-Powered-By', 'X-AspNet-Version'):
        if headers.get(key):
            tech.append({'name': headers[key][:150], 'evidence': f'HTTP {key}', 'confidence': 'medium'})
    for name, pattern in [('WordPress', r'wp-content/|wp-includes/'), ('Next.js', r'/_next/|__NEXT_DATA__'), ('Drupal', r'Drupal.settings|/sites/default/'), ('React', r'data-reactroot|react-dom'), ('Vue', r'data-v-[a-f0-9]{6,}')]:
        if re.search(pattern, body, re.I):
            tech.append({'name': name, 'evidence': f'HTML pattern: {pattern}', 'confidence': 'medium'})
    return tech


async def inspect_host(row, use_shodan=False, shodan_cache=None, policy=None):
    result = {**row, 'checked_at': datetime.now(timezone.utc).isoformat(), 'ips': [], 'technologies': [], 'findings': [], 'http': [], 'errors': [], 'shodan': []}
    resolver = dns.asyncresolver.Resolver()
    if policy and not policy.allows_host(row['hostname']):
        result['status'] = 'out_of_scope'
        return result
    for record in ('A', 'AAAA'):
        try:
            answers = await resolver.resolve(row['hostname'], record, lifetime=5)
            result['ips'].extend(str(a) for a in answers)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        except Exception:
            result['errors'].append(f'DNS {record}: lỗi hoặc timeout')
    if not result['ips']:
        result['status'] = 'dns_error' if result['errors'] else 'unresolved'
        return result
    if any(not ipaddress.ip_address(ip).is_global for ip in result['ips']):
        result['status'] = 'blocked_private_ip'
        return result
    connector = aiohttp.TCPConnector(resolver=PinnedResolver(result['ips']), use_dns_cache=False)
    async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=12), trust_env=False) as session:
        for scheme in ('https', 'http'):
            url = f"{scheme}://{row['hostname']}"
            if policy and not policy.url(url):
                continue
            try:
                if policy:
                    await asyncio.sleep(1 / policy.rate)
                async with session.get(url, allow_redirects=False, headers={'User-Agent': 'ReconTool/2.0', **(policy.headers if policy else {})}) as response:
                    body = (await response.content.read(262144)).decode(errors='replace')
                    result['http'].append({'url': url, 'status': response.status, 'redirect': response.headers.get('Location', '')[:500]})
                    title = re.search(r'<title[^>]*>(.*?)</title>', body, re.I | re.S)
                    if title:
                        result['title'] = re.sub(r'\s+', ' ', title.group(1)).strip()[:300]
                    result['technologies'].extend(fingerprint(response.headers, body))
                    if scheme == 'https' and 'text/html' in response.headers.get('Content-Type', ''):
                        for header in ('Strict-Transport-Security', 'Content-Security-Policy', 'X-Content-Type-Options'):
                            if header not in response.headers:
                                result['findings'].append({'type': 'hardening', 'severity': 'info', 'detail': f'Thiếu {header} trên HTTPS; cần đánh giá ngữ cảnh, không phải CVE.'})
            except Exception as exc:
                result['errors'].append(f'{scheme}: {type(exc).__name__}')
    result['status'] = 'web_alive' if result['http'] else 'dns_only'
    result['technologies'] = list({t['name']: t for t in result['technologies']}.values())
    if use_shodan:
        key = os.getenv('SHODAN_API_KEY')
        if not key:
            result['errors'].append('Shodan: chưa cấu hình API key')
        else:
            async def lookup(ip):
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as client:
                    async with client.get(f'https://api.shodan.io/shodan/host/{ip}', params={'key': key, 'minify': 'true'}) as response:
                        if response.status != 200:
                            return {'ip': ip, 'error': f'HTTP {response.status}'}
                        data = await response.json()
                        return {'ip': ip, 'ports': data.get('ports', []), 'cves': list(data.get('vulns', [])), 'last_update': data.get('last_update'), 'attribution': 'IP-level, unverified for this hostname; shared hosting/CDN may belong to other services'}
            result['shodan'] = []
            for ip in result['ips']:
                cache = shodan_cache if shodan_cache is not None else {}
                if ip not in cache:
                    cache[ip] = asyncio.create_task(lookup(ip))
                try:
                    result['shodan'].append(await cache[ip])
                except Exception:
                    result['errors'].append(f'Shodan {ip}: lỗi kết nối')
    return result
