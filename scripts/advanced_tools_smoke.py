"""Run installed upstream DNS/parameter adapters against local fixtures only.

Use a disposable container, with no production data volume. Public DNS pinning
is replaced only in this test process to route the fake hostname to loopback.
"""
import asyncio
from pathlib import Path
import sys
import tempfile
import shutil
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, '/app')
import dns.message
import dns.rcode
import dns.rrset

from app import advanced, policy
from app.policy import Scope, ScopeProxy
from app.toolrunner import capabilities, run_tool


class FixtureDNS(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        message = dns.message.from_wire(data)
        response = dns.message.make_response(message)
        question = message.question[0]
        if str(question.name) == 'api.example.test.' and question.rdtype == 1:
            response.answer.append(dns.rrset.from_text(question.name, 60, 'IN', 'A', '8.8.8.8'))
        else:
            response.set_rcode(dns.rcode.NXDOMAIN)
        self.transport.sendto(response.to_wire(), addr)


async def main():
    installed = capabilities()
    assert all(installed[name]['installed'] for name in ('amass', 'puredns', 'massdns', 'dnsgen', 'arjun'))
    assert installed['param_miner']['mode'] == 'export/import'
    process = await asyncio.create_subprocess_exec('amass', '-version', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await asyncio.wait_for(process.communicate(), 20)
    assert process.returncode == 0 and b'4.2.0' in out + err, (out, err)
    requests = []

    async def web(reader, writer):
        try:
            raw = await reader.readuntil(b'\r\n\r\n')
            method, path, _ = raw.decode().split('\r\n')[0].split(' ')
            requests.append((method, path))
            enabled = 'debug' in parse_qs(urlsplit(path).query)
            body = (b'Debug output enabled for this test fixture.' if enabled else b'Stable public response for this test fixture.') * 20
            status = '201 Created' if enabled else '200 OK'
            writer.write(f'HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(web, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    dns_transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(FixtureDNS, local_addr=('127.0.0.1', 0))
    dns_port = dns_transport.get_extra_info('sockname')[1]
    original = policy.public_addresses

    async def local_only(host):
        assert host == 'api.example.test'
        return ['127.0.0.1']

    policy.public_addresses = local_only
    try:
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            seed = work / 'seeds.txt'
            seed.write_text('api.example.test\n')
            generated = await run_tool('dnsgen', ['-w', '/app/app/wordlists/subdomains.txt', seed], cwd=work, timeout=30)
            assert 'example.test' in generated
            resolver = work / 'resolvers.txt'
            resolver.write_text(f'127.0.0.1:{dns_port}\n')
            names = work / 'names.txt'
            names.write_text('api.example.test\nmissing.example.test\n')
            output = work / 'resolved.txt'
            await run_tool('puredns', ['resolve', names, '--resolvers', resolver, '--resolvers-trusted', resolver, '--rate-limit', '20', '--rate-limit-trusted', '20', '--threads', '1', '--wildcard-tests', '2', '--write', output], cwd=work, timeout=45)
            assert output.read_text().splitlines() == ['api.example.test']
            fixture_root = work / 'fixtures'
            shutil.copytree('/app/app/wordlists', fixture_root / 'wordlists')
            (fixture_root / 'wordlists/resolvers.txt').write_text(resolver.read_text())
            asset_job = {'id': 'asset-fixture', 'domain': 'example.test', 'warnings': [], 'scope': {'include': ['*.example.test'], 'ports': [port], 'rate': 20}, 'results': [{'hostname': 'api.example.test', 'sources': ['manual'], 'status': 'not_checked'}]}
            original_root = advanced.ROOT
            advanced.ROOT = fixture_root
            try:
                request = SimpleNamespace(sources=[], discovery_tools=['dnsgen', 'puredns'], max_candidates=10, timeout=45)
                await advanced.asset_discovery(asset_job, request, lambda j: None, work, lambda: False)
            finally:
                advanced.ROOT = original_root
            assert all(stage['status'] == 'completed' for stage in asset_job['stages']), asset_job['stages']
            assert asset_job['results'][0]['puredns']['resolved'] is True
            assert asset_job['stages'][0]['count'] > 0, asset_job['stages']
            scope = Scope({'include': ['api.example.test'], 'ports': [port], 'rate': 20})
            url = f'http://api.example.test:{port}/'
            job = {'results': [{'hostname': 'api.example.test'}], 'endpoints': [], 'warnings': []}
            async with ScopeProxy(scope, ['api.example.test']) as proxy:
                count, details = await advanced.arjun_parameters(job, [url], scope, {'api.example.test'}, proxy.url, work, 1, 90, lambda: False)
            records = job['results'][0]['hidden_parameters']
            assert count >= 1 and 'debug' in records[0]['parameters'], records
            assert records[0]['budget']['requests'] <= 80
            assert all(method == 'GET' for method, _ in requests)
            assert requests
    finally:
        policy.public_addresses = original
        dns_transport.close()
        server.close()
        await server.wait_closed()
    print('PASS: installed Amass version, offline DNSGen CLI, puredns/massdns local DNS validation, real Arjun hidden parameter discovery via scope proxy and request budget; no bounty targets contacted.')


asyncio.run(main())
