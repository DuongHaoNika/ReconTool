import asyncio
import io
import json

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from app import main, pipeline, policy
from app.policy import Program, Scope, ScopeProxy


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DB', tmp_path / 'recon.db')
    monkeypatch.setattr(main, 'DATA', tmp_path)
    monkeypatch.setenv('APP_TOKEN', '')
    monkeypatch.setenv('WORKER_MODE', 'external')
    with TestClient(main.app) as client:
        yield client


def make_program(client):
    response = client.post('/api/programs', json={'name': 'Test', 'platform': 'Bugcrowd', 'include': ['example.com', '*.example.com'], 'exclude': ['payments.example.com'], 'rate': 2})
    assert response.status_code == 201
    return response.json()


def test_scope_rules():
    scope = Scope({'include': ['*.example.com'], 'exclude': ['secret.example.com'], 'ports': [443]})
    assert scope.allows_host('api.example.com')
    assert not scope.allows_host('example.com')
    assert not scope.allows_host('secret.example.com')
    assert not scope.allows_host('api.example.com.evil.org')
    assert scope.url('https://API.example.com/a?q=1#fragment') == 'https://api.example.com/a?q=1'
    for value in ('http://api.example.com/', 'https://api.example.com:8443/', 'https://user:pass@api.example.com/', 'file:///etc/passwd', 'https://127.0.0.1/', 'https://api.example.com:bad/'):
        assert scope.url(value) is None


def test_program_validation(client):
    program = make_program(client)
    assert len(client.get('/api/programs').json()) == 1
    assert client.put('/api/programs/' + program['id'], json={**program, 'rate': 3}).status_code == 200
    for bad in ({'include': ['https://example.com/path']}, {'ports': [0]}, {'headers': {'Host': 'evil.org'}}, {'headers': {'X-Researcher': 'ok\r\nInjected: true'}}, {'headers': {'Cookie': 'session=secret'}}):
        assert client.post('/api/programs', json={**program, **bad}).status_code == 422


def test_queued_request_scope_and_cancel(client):
    p = make_program(client)
    payload = {'domain': 'example.com', 'program_id': p['id'], 'sources': [], 'tools': ['dnsx', 'httpx', 'katana']}
    assert client.post('/api/jobs', json={**payload, 'manual_hosts': ['payments.example.com']}).status_code == 422
    assert client.post('/api/jobs', json={**payload, 'domain': 'evil.org'}).status_code == 422
    job = client.post('/api/jobs', json=payload).json()
    assert job['status'] == 'queued'
    assert job['options']['katana'] is True
    assert job['request']['program_id'] == p['id']
    assert client.post(f'/api/jobs/{job["id"]}/cancel').status_code == 200
    assert client.get(f'/api/jobs/{job["id"]}').json()['status'] == 'cancelled'
    assert main.is_cancelled(job['id'])


def test_schedule(client):
    p = make_program(client)
    scan = {'domain': 'example.com', 'program_id': p['id'], 'tools': ['httpx']}
    response = client.post('/api/schedules', json={'scan': scan, 'interval_hours': 24})
    assert response.status_code == 201
    assert len(client.get('/api/schedules').json()) == 1
    assert client.post('/api/schedules', json={'scan': {**scan, 'tools': ['nuclei']}}).status_code == 422
    assert client.delete('/api/schedules/' + response.json()['id']).status_code == 204
    assert client.get('/api/schedules').json() == []


def test_diff_and_endpoint_provenance():
    scope = Scope({'include': ['example.com'], 'ports': [443]})
    old = pipeline.endpoint('https://example.com/api?x=1', 'gau', scope)
    live = pipeline.endpoint('https://example.com/api?x=1', 'katana', scope, status=200)
    merged = pipeline.merge_endpoints([live], [old])
    assert merged[0]['verified'] is True
    assert merged[0]['sources'] == ['gau', 'katana']
    assert merged[0]['parameters'] == ['x']
    assert pipeline.endpoint('https://evil.org/', 'gau', scope) is None
    previous = {'id': 'old', 'created_at': '2026-01-01', 'results': [{'hostname': 'example.com', 'status': 'dns_only', 'first_seen': '2025-01-01'}, {'hostname': 'old.example.com'}]}
    job = {'id': 'new', 'created_at': '2026-01-02', 'results': [{'hostname': 'example.com', 'status': 'web_alive'}, {'hostname': 'new.example.com'}], 'endpoints': merged}
    pipeline.compare(job, previous)
    assert {r['type'] for r in job['changes']} == {'new', 'changed', 'not_seen'}
    assert job['results'][0]['first_seen'] == '2025-01-01'
    assert job['baseline_id'] == 'old'


def test_private_and_mixed_dns_rejected(monkeypatch):
    async def run():
        loop = asyncio.get_running_loop()
        async def resolve(*args, **kwargs):
            return [(2, 1, 6, '', ('8.8.8.8', 0)), (2, 1, 6, '', ('127.0.0.1', 0))]
        monkeypatch.setattr(loop, 'getaddrinfo', resolve)
        with pytest.raises(ValueError):
            await policy.public_addresses('example.com')
    asyncio.run(run())


def test_proxy_routing_and_scope(monkeypatch):
    async def run():
        received = []
        async def fixture(reader, writer):
            received.append(await reader.readuntil(b'\r\n\r\n'))
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(fixture, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        async def local_fixture_only(host):
            return ['127.0.0.1']
        monkeypatch.setattr(policy, 'public_addresses', local_fixture_only)
        scope = Scope({'include': ['example.com'], 'ports': [port]})
        async with ScopeProxy(scope, ['example.com']) as proxy:
            from urllib.parse import urlsplit
            proxy_port = urlsplit(proxy.url).port
            reader, writer = await asyncio.open_connection('127.0.0.1', proxy_port)
            writer.write(f'GET http://example.com:{port}/api?q=1 HTTP/1.1\r\nHost: evil.org\r\n\r\n'.encode())
            await writer.drain()
            assert b'200 OK' in await reader.read()
            assert f'Host: example.com:{port}'.encode() in received[0]
            writer.close()
            reader, writer = await asyncio.open_connection('127.0.0.1', proxy_port)
            writer.write(f'CONNECT evil.org:{port} HTTP/1.1\r\n\r\n'.encode())
            await writer.drain()
            assert b'403' in await reader.read()
            writer.close()
            assert len(received) == 1
        server.close()
        await server.wait_closed()
    asyncio.run(run())


def test_pipeline_normalization_and_failure(tmp_path, monkeypatch):
    seen = []
    async def fake_tool(tool, args, **kwargs):
        seen.append((tool, [str(a) for a in args]))
        if tool == 'dnsx':
            return json.dumps({'host': 'example.com', 'a': ['8.8.8.8'], 'cname': ['cdn.provider.org']})
        if tool == 'httpx':
            return json.dumps({'url': 'https://example.com', 'title': 'Portal', 'tech': ['Next.js'], 'status_code': 200})
        if tool == 'katana':
            return '\n'.join(json.dumps({'request': {'endpoint': url, 'method': 'GET'}, 'response': {'status_code': 200}}) for url in ['https://example.com/api?a=1', 'https://evil.org/'])
        if tool == 'gau':
            raise RuntimeError('fixture provider unavailable')
        if tool == 'nuclei':
            return json.dumps({'template-id': 'test', 'matched-at': 'https://example.com/', 'info': {'name': 'Technology', 'severity': 'info'}, 'extracted-results': ['server: nginx']})
        return ''
    monkeypatch.setattr(pipeline, 'run_tool', fake_tool)
    row = {'hostname': 'example.com', 'sources': ['manual'], 'status': 'web_alive', 'http': [{'url': 'https://example.com', 'status': 200}]}
    job = {'id': 'pipeline-test', 'domain': 'example.com', 'options': {name: True for name in ['dnsx', 'httpx', 'katana', 'gau', 'nuclei']}, 'scope': {'include': ['example.com'], 'ports': [443], 'rate': 2, 'headers': {'X-Researcher': 'tester'}}, 'results': [row], 'warnings': []}
    asyncio.run(pipeline.run_pipeline(job, [row], lambda j: None, tmp_path, lambda: False))
    assert row['title'] == 'Portal'
    assert row['dnsx']['cname'] == ['cdn.provider.org']
    assert len(job['endpoints']) == 1
    assert job['endpoints'][0]['verified']
    assert job['scan_findings'][0]['status'] == 'needs_verification'
    assert next(s for s in job['stages'] if s['name'] == 'gau')['status'] == 'failed'
    assert next(s for s in job['stages'] if s['name'] == 'katana')['status'] == 'completed'
    assert all('-proxy' in args for tool, args in seen if tool in ('httpx', 'katana', 'nuclei'))
    assert '-dr' in dict(seen)['katana']


def test_enriched_exports(client):
    job = {'id': 'export', 'domain': 'example.com', 'status': 'completed', 'created_at': '2026-01-01', 'warnings': [], 'results': [{'hostname': 'example.com', 'status': 'web_alive', 'sources': ['manual']}], 'endpoints': [{'url': '=formula', 'method': 'GET', 'sources': ['gau']}], 'scan_findings': [{'name': 'Test', 'url': 'https://example.com/', 'status': 'needs_verification'}], 'changes': [{'hostname': 'example.com', 'type': 'new'}]}
    main.save(job)
    book = load_workbook(io.BytesIO(client.get('/api/jobs/export/export/xlsx').content))
    assert {'Subdomains', 'Endpoints', 'Findings', 'Changes', 'Metadata'} <= set(book.sheetnames)
    assert book['Endpoints']['A2'].value == '=formula'
    assert book['Endpoints']['A2'].data_type == 's'
    assert "'=formula" in client.get('/api/jobs/export/export/csv?dataset=endpoints').text
    assert client.get('/api/jobs/export/export/json?dataset=findings').json()[0]['status'] == 'needs_verification'


def test_legacy_and_unknown_screenshot(client):
    job = {'id': 'legacy', 'domain': 'example.com', 'status': 'completed', 'created_at': '2026-01-01', 'warnings': [], 'results': [], 'progress': {'done': 0, 'total': 0}}
    main.save(job)
    assert client.get('/api/jobs/legacy').status_code == 200
    assert client.get('/api/jobs/legacy/screenshots/unknown.png').status_code == 404


def test_single_host_exports_are_isolated(client):
    job = {'id':'hosts-export','domain':'example.com','status':'completed','created_at':'2026-01-01','warnings':['other.example.com warning'], 'scope':{'headers':{'X-Researcher':'private-metadata'}},'selection':['other.example.com'], 'stages':[{'name':'katana','count':100}],
           'results':[{'hostname':host,'status':'web_alive','sources':['manual']} for host in ('api.example.com','other.example.com')],
           'endpoints':[{'url':'https://api.example.com/api?q=1','method':'GET','sources':['katana'],'hostname':'api.example.com'}, {'url':'https://other.example.com/private','method':'GET','sources':['gau']}],
           'scan_findings':[{'url':'https://api.example.com/','name':'Selected finding'}, {'url':'https://other.example.com/','name':'Other finding'}],
           'changes':[{'hostname':'api.example.com','type':'new'}, {'hostname':'other.example.com','type':'new'}]}
    main.save(job)
    base = '/api/jobs/hosts-export/export/'
    query = '?host=api.example.com'
    response = client.get(base+'json'+query)
    assert response.status_code == 200
    report = response.json()
    assert report['export_host'] == 'api.example.com'
    assert [r['hostname'] for r in report['results']] == ['api.example.com']
    assert len(report['endpoints']) == len(report['scan_findings']) == len(report['changes']) == 1
    assert 'other.example.com' not in response.text
    assert 'private-metadata' not in response.text
    assert 'stages' not in report
    assert 'api.example.com' in response.headers['content-disposition']
    book = load_workbook(io.BytesIO(client.get(base+'xlsx'+query).content))
    assert book['Subdomains'].max_row == 2
    assert book['Endpoints'].max_row == 2
    assert book['Findings'].max_row == 2
    for fmt in ('txt','csv'):
        text = client.get(base+fmt+query).text
        assert 'https://api.example.com/api?q=1' in text
        assert 'Selected finding' in text
        assert 'other.example.com' not in text
    assert client.get(base+'pdf'+query).content.startswith(b'%PDF')
    endpoints = client.get(base+'json'+query+'&dataset=endpoints').json()
    assert len(endpoints) == 1
    assert endpoints[0]['hostname'] == 'api.example.com'
    assert client.get(base+'json?host=missing.example.com').status_code == 404
    assert client.get(base+'json?host=https://api.example.com').status_code == 422


def test_scope_edit_revokes_queued_runs(client):
    p = make_program(client)
    job = client.post('/api/jobs', json={'domain': 'example.com', 'program_id': p['id'], 'sources': [], 'check_alive': False}).json()
    assert client.put('/api/programs/' + p['id'], json={**p, 'exclude': ['www.example.com']}).status_code == 200
    assert client.get('/api/jobs/' + job['id']).json()['status'] == 'cancelled'


def test_durable_queue_handoff(client):
    response = client.post('/api/jobs', json={'domain': 'example.com', 'sources': [], 'check_alive': False})
    job = response.json()
    assert job['status'] == 'queued'
    asyncio.run(main.drive(job, main.ScanRequest(**job['request'])))
    result = client.get('/api/jobs/' + job['id']).json()
    assert result['status'] == 'completed'
    assert result['results'][0]['hostname'] == 'example.com'
    assert result['results'][0]['first_seen']


def test_scheduler_creates_one_run(client):
    from app.worker import tick_schedules
    p = make_program(client)
    response = client.post('/api/schedules', json={'scan': {'domain': 'example.com', 'program_id': p['id'], 'sources': [], 'check_alive': False}, 'interval_hours': 24})
    item = response.json()
    item['next_run'] = '2000-01-01'
    main.persist('schedules', item)
    asyncio.run(tick_schedules())
    asyncio.run(tick_schedules())
    jobs = client.get('/api/jobs').json()
    assert len(jobs) == 1
    saved = main.get_job(jobs[0]['id'])
    assert saved['schedule_id'] == item['id']


def test_running_cancellation(client, monkeypatch):
    async def inspect(*args):
        await asyncio.sleep(30)
    monkeypatch.setattr(main, 'inspect_host', inspect)
    job = client.post('/api/jobs', json={'domain': 'example.com', 'sources': []}).json()
    async def run():
        task = asyncio.create_task(main.drive(job, main.ScanRequest(**job['request'])))
        await asyncio.sleep(.05)
        with main.connection() as conn:
            conn.execute('INSERT INTO controls VALUES (?)', (job['id'],))
        await asyncio.wait_for(task, 2)
    asyncio.run(run())
    assert main.get_job(job['id'])['status'] == 'cancelled'
