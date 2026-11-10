"""Real CLI adapter integration against a local fixture, never a bounty target.

Run inside the recon container. DNS and checked IP routing are monkeypatched
only in this test process; production policy always rejects private addresses.
"""
import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, '/app')
import dns.message
import dns.rrset
from app import pipeline, policy
from app.toolrunner import run_tool


class DNS(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        request = dns.message.from_wire(data)
        response = dns.message.make_response(request)
        if request.question[0].rdtype == 1:
            response.answer.append(dns.rrset.from_text(request.question[0].name, 60, 'IN', 'A', '8.8.8.8'))
        self.transport.sendto(response.to_wire(), addr)


async def main():
    requests = []
    async def website(reader, writer):
        try:
            data = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 4)
            text = data.decode(errors='replace')
            if not text.startswith(('GET ', 'HEAD ', 'OPTIONS ')):
                return
            requests.append(text)
            path = text.split(' ')[1]
            if path.startswith('/assets/app.js'):
                body = b'const api="/api/users?id=1"; fetch(api);'
                content_type = 'application/javascript'
            else:
                body = b'<html><head><title>Index of /</title></head><body>Parent Directory<a href="/api/users?id=1">API</a><a href="http://outside.invalid/">excluded</a><script src="/assets/app.js"></script></body></html>'
                content_type = 'text/html'
            writer.write(f'HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(website, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(DNS, local_addr=('127.0.0.1', 0))
    dns_port = transport.get_extra_info('sockname')[1]
    original_addresses = policy.public_addresses
    async def fixture_only(host):
        assert host == 'fixture.example.test', host
        return ['127.0.0.1']
    policy.public_addresses = fixture_only
    original_tool = pipeline.run_tool
    async def adapter(tool, args, **kwargs):
        if tool in ('dnsx', 'httpx'):
            args = [*args, '-r', f'127.0.0.1:{dns_port}']
        elif tool == 'nuclei':
            args = [*args, '-r', resolver_file]
        return await run_tool(tool, args, **kwargs)
    pipeline.run_tool = adapter
    try:
        with tempfile.TemporaryDirectory() as temp:
            resolver_file = Path(temp) / 'resolvers.txt'
            resolver_file.write_text(f'127.0.0.1:{dns_port}\n')
            row = {'hostname': 'fixture.example.test', 'sources': ['fixture'], 'status': 'web_alive', 'http': [{'url': f'http://fixture.example.test:{port}/', 'status': 200}], 'ips': ['8.8.8.8']}
            job = {'id': 'adapter-fixture', 'domain': 'example.test', 'options': {**{name: True for name in ('dnsx', 'httpx', 'katana', 'nuclei', 'ffuf')}, 'timeout': 60, 'depth': 2, 'max_urls': 20, 'nuclei_profile': 'exposures'}, 'scope': {'include': ['fixture.example.test'], 'ports': [port], 'rate': 10, 'headers': {'X-Researcher': 'fixture'}}, 'results': [row], 'warnings': []}
            await pipeline.run_pipeline(job, [row], lambda j: None, Path(temp), lambda: False)
            print(json.dumps({'stages': job['stages'], 'warnings': job['warnings'], 'httpx': row.get('httpx'), 'endpoints': job['endpoints'], 'findings': job['scan_findings']}, indent=2))
            assert all(stage['status'] == 'completed' for stage in job['stages']), job['warnings']
            assert row.get('dnsx', {}).get('a') == ['8.8.8.8']
            assert row.get('httpx'), 'httpx produced no fixture result'
            assert any('katana' in ep['sources'] for ep in job['endpoints']), 'Katana produced no endpoint'
            assert any('ffuf' in ep['sources'] for ep in job['endpoints']), 'ffuf produced no endpoint'
            assert job['scan_findings'], 'Nuclei produced no finding'
            assert all('outside.invalid' not in ep['url'] for ep in job['endpoints'])
            assert any('X-Researcher: fixture'.lower() in text.lower() for text in requests)
            print('PASS: actual dnsx/httpx/katana/nuclei/ffuf binaries against local fixture; no external target contacted.')
    finally:
        policy.public_addresses = original_addresses
        pipeline.run_tool = original_tool
        transport.close()
        server.close()
        await server.wait_closed()


if __name__ == '__main__':
    asyncio.run(main())
