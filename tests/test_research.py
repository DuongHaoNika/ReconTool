import asyncio
import io
import json

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from app import main, pipeline, policy, research
from app.policy import Scope, ScopeProxy


def test_static_routes_forms_scope_and_no_template_expansion():
    scope = Scope({'include': ['*.example.com'], 'exclude': ['secret.example.com'], 'ports': [443]})
    body = '''<script src="/assets/app.js"></script><script>fetch("/api/users?id=1");fetch("https://secret.example.com/api");fetch("https://evil.org/api");fetch(`/api/${id}`)</script>
    <form method="post" action="/upload"><input name="file"><input name="csrf"></form>'''
    rows = research.extract_links(body, 'https://app.example.com/', scope, {'app.example.com'}, html=True)
    assert len(rows) == 3
    assert all(not r['verified'] for r in rows)
    form = next(r for r in rows if r['method'] == 'POST')
    assert form['parameters'] == ['csrf', 'file']
    assert form['tags'] == ['upload']
    assert next(r for r in rows if 'api' in r['tags'])['parameters'] == ['id']


def test_triage_groups_and_host_isolation():
    scope = Scope({'include': ['*.example.com'], 'ports': [443]})
    rows = [pipeline.endpoint(f'https://api.example.com/api/users/{n}?id={n}', 'gau', scope) for n in (1, 2)]
    rows += [pipeline.endpoint('https://other.example.com/admin', 'gau', scope)]
    assets = [{'hostname': 'api.example.com'}, {'hostname': 'other.example.com', 'research': {'untouched': True}}]
    job = {'results': assets, 'endpoints': rows}
    research.triage(job, assets[:1])
    report = assets[0]['research']
    assert report['endpoint_count'] == 2
    assert report['route_groups'][0]['variants'] == 2
    assert len(report['route_groups']) == 1
    assert report['parameters'] == [{'name': 'id', 'endpoints': 2}]
    assert report['priority_score'] == 25
    assert assets[1]['research'] == {'untouched': True}
    assert 'tags' not in rows[-1]


def test_native_http_stages_use_proxy_limits_and_head_only(monkeypatch):
    async def run():
        received = []
        async def fixture(reader, writer):
            raw = await reader.readuntil(b'\r\n\r\n')
            line = raw.decode().split('\r\n')[0]
            received.append(line)
            path = line.split(' ')[1]
            if path == '/':
                body, content_type = b'<script src="/app.js"></script><form method="post" action="/upload"><input name="file"></form>', 'text/html'
            elif path == '/app.js':
                body, content_type = b'fetch("/api/orders?id=1");fetch("https://evil.org/private")', 'application/javascript'
            else:
                body, content_type = b'', 'text/plain'
            status = '302 Found' if path.startswith('/api') else '200 OK'
            writer.write(f'HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nLocation: https://evil.org/\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(fixture, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        async def local_only(host):
            return ['127.0.0.1']
        monkeypatch.setattr(policy, 'public_addresses', local_only)
        scope = Scope({'include': ['app.example.com'], 'ports': [port], 'rate': 1000})
        base = f'http://app.example.com:{port}/'
        async with ScopeProxy(scope, ['app.example.com']) as proxy:
            rows, details = await research.javascript_recon([base], [], scope, {'app.example.com'}, proxy.url, 10, lambda: False)
            assert details['fetched'] == 2
            assert {r['sources'][0] for r in rows} == {'form', 'javascript'}
            api = next(r for r in rows if '/api/orders' in r['url'])
            assert api['evidence_url'] == base + 'app.js'
            rows += [pipeline.endpoint(base + 'logout', 'gau', scope), pipeline.endpoint('http://other.example.com/', 'gau', Scope({'include': ['other.example.com']}))]
            count, skipped = await research.verify_endpoints(rows, scope, {'app.example.com'}, proxy.url, 10, lambda: False)
            assert count == 2 and skipped == 2
            assert api['verification']['status'] == 302
            assert api['verified'] is False
            assert not any('evil.org' in line or '/logout ' in line or '/upload ' in line or line.startswith('POST') for line in received)
            assert len(received) == 4
            with pytest.raises(asyncio.CancelledError):
                await research.verify_endpoints(rows, scope, {'app.example.com'}, proxy.url, 1, lambda: True)
        server.close()
        await server.wait_closed()
    asyncio.run(run())


def test_tcp_uses_checked_ip_and_only_scope_ports(monkeypatch):
    async def run():
        calls = []
        async def public(host):
            if host == 'private.example.com':
                raise ValueError('private')
            return ['8.8.8.8']
        class Writer:
            def close(self):
                pass
            async def wait_closed(self):
                pass
        async def connect(ip, port):
            calls.append((ip, port))
            return None, Writer()
        monkeypatch.setattr(research, 'public_addresses', public)
        monkeypatch.setattr(asyncio, 'open_connection', connect)
        rows = [{'hostname': h} for h in ('api.example.com', 'private.example.com', 'evil.org')]
        count = await research.tcp_ports(rows, Scope({'include': ['*.example.com'], 'ports': [443, 8443], 'rate': 1000}), 10, lambda: False)
        assert count == 2 and calls == [('8.8.8.8', 443), ('8.8.8.8', 8443)]
        assert rows[1]['port_scan']['error'] == 'dns_unavailable_or_non_public'
        assert 'port_scan' not in rows[2]
    asyncio.run(run())


def test_selected_host_nuclei_does_not_erase_other_findings(tmp_path, monkeypatch):
    async def tool(*args, **kwargs):
        return ''
    monkeypatch.setattr(pipeline, 'run_tool', tool)
    row = {'hostname': 'api.example.com', 'status': 'web_alive', 'http': [{'url': 'https://api.example.com/'}]}
    keep = {'tool': 'nuclei', 'url': 'https://other.example.com/', 'name': 'Preserve'}
    job = {'id': 'isolation', 'domain': 'example.com', 'options': {'nuclei': True}, 'scope': {'include': ['*.example.com'], 'ports': [443]}, 'warnings': [], 'scan_findings': [keep, {'tool': 'nuclei', 'url': 'https://api.example.com/'}]}
    asyncio.run(pipeline.run_pipeline(job, [row], lambda j: None, tmp_path, lambda: False))
    assert job['scan_findings'] == [keep]
    assert job['stages'][0]['hosts'] == ['api.example.com']


def test_merge_keeps_form_parameters_and_head_observation():
    old = {'url': 'https://example.com/', 'method': 'GET', 'sources': ['javascript'], 'parameters': ['file'], 'verified': False, 'status': None, 'verification': {'status': 403}, 'evidence_url': 'https://example.com/app.js'}
    new = {**old, 'sources': ['gau'], 'parameters': ['id']}
    del new['verification']
    del new['evidence_url']
    result = pipeline.merge_endpoints([old], [new])[0]
    assert result['parameters'] == ['file', 'id']
    assert result['verification']['status'] == 403
    assert result['evidence_url'].endswith('app.js')


def test_offline_api_and_research_exports(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DB', tmp_path / 'recon.db')
    monkeypatch.setenv('APP_TOKEN', '')
    monkeypatch.setenv('WORKER_MODE', 'external')
    with TestClient(main.app) as client:
        job = {'id': 'research', 'domain': 'example.com', 'status': 'completed', 'created_at': '2026-01-01', 'warnings': [], 'results': [{'hostname': h, 'status': 'web_alive', 'sources': ['manual']} for h in ('api.example.com', 'other.example.com')], 'endpoints': [{'url': 'https://api.example.com/admin?id=1', 'method': 'GET', 'sources': ['gau'], 'parameters': ['id']}]}
        main.save(job)
        result = client.post('/api/jobs/research/research', json={'hosts': ['api.example.com']})
        assert result.status_code == 200
        assert 'research' in result.json()['results'][0]
        assert 'research' not in result.json()['results'][1]
        assert result.json()['status'] == 'completed'
        assert client.post('/api/jobs/research/research', json={'hosts': ['missing.example.com']}).status_code == 422
        for fmt in ('json', 'csv', 'txt', 'pdf', 'xlsx'):
            response = client.get(f'/api/jobs/research/export/{fmt}?host=api.example.com')
            assert response.status_code == 200
            if fmt in ('csv', 'txt', 'json'):
                assert 'priority_score' in response.text
                assert 'other.example.com' not in response.text
            if fmt == 'xlsx':
                book = load_workbook(io.BytesIO(response.content))
                assert 'research' in [c.value for c in book['Subdomains'][1]]
        response = client.post('/api/jobs/research/check', json={'hosts': ['api.example.com'], 'tools': list(research.NATIVE_TOOLS), 'max_urls': 12, 'depth': 1, 'timeout': 45})
        assert response.status_code == 202
        assert all(response.json()['options'][name] for name in research.NATIVE_TOOLS)
        assert response.json()['options']['max_urls'] == 12
        assert client.post('/api/jobs/research/research', json={}).status_code == 409
