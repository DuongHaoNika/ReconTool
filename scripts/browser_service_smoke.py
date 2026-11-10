"""Real Chromium capture through the scope proxy using a local-only fixture."""
import asyncio
import os
import sys

sys.path.insert(0, '/browser')
from app import policy
from server import app, lifespan, capture, Capture


async def main():
    seen = []
    async def website(reader, writer):
        try:
            raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
            seen.append(raw.decode(errors='replace'))
            body = b'<html><head><title>Fixture screenshot</title></head><body><h1>Recon fixture</h1><script>fetch("http://outside.invalid/");fetch("/write",{method:"POST"});</script></body></html>'
            writer.write(f'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
            await writer.drain()
        finally:
            writer.close()
    server = await asyncio.start_server(website, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    original = policy.public_addresses
    async def fixture_only(host):
        assert host == 'fixture.example.test'
        return ['127.0.0.1']
    policy.public_addresses = fixture_only
    try:
        async with lifespan(app):
            body = Capture(url=f'http://fixture.example.test:{port}/', hosts=['fixture.example.test'], scope={'name': 'Fixture', 'include': ['fixture.example.test'], 'ports': [port], 'rate': 10})
            class Request:
                headers = {'X-Browser-Token': os.getenv('BROWSER_TOKEN', 'recon-internal')}
            response = await capture(body, Request())
            assert response.body.startswith(b'\x89PNG')
            assert len(response.body) > 1000
            assert all(not row.startswith('POST') for row in seen)
            print(f'PASS: actual Chromium capture ({len(response.body)} bytes), scoped proxy, POST/out-of-scope requests blocked.')
    finally:
        policy.public_addresses = original
        server.close()
        await server.wait_closed()


if __name__ == '__main__':
    asyncio.run(main())
