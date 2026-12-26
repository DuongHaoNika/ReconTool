import asyncio
import io
import zipfile

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from app import main, scanner


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DATA', tmp_path)
    monkeypatch.setattr(main, 'DB', tmp_path / 'test.db')
    monkeypatch.setenv('APP_TOKEN', '')
    with TestClient(main.app) as client:
        yield client


def seed():
    job = {'id': 'test', 'domain': 'example.com', 'status': 'completed', 'created_at': '2026-11-10', 'progress': {'done': 0, 'total': 0}, 'warnings': ['Kiểm tra tiếng Việt'], 'results': [{'hostname': 'www.example.com', 'sources': ['manual'], 'status': 'not_checked', 'technologies': [{'name': '=HYPERLINK("bad")', 'evidence': 'header'}]}]}
    main.save(job)
    return job


def test_scope_and_validation(client):
    assert client.post('/api/jobs', json={'domain': 'https://example.com'}).status_code == 422
    assert client.post('/api/jobs', json={'domain': 'example.com', 'manual_hosts': ['example.com.evil.org']}).status_code == 422
    assert scanner.in_scope('a.example.com', 'example.com')
    assert not scanner.in_scope('badexample.com', 'example.com')


def test_frontend_assets(client):
    home = client.get('/')
    assert home.status_code == 200
    assert '/static/app.js' in home.text
    assert home.headers['cache-control'] == 'no-cache'
    script = client.get('/static/app.js')
    assert script.status_code == 200
    assert 'Promise.allSettled' in script.text
    assert client.get('/static/app.css').status_code == 200


def test_page_routes_and_refresh(client):
    root = client.get('/', follow_redirects=False)
    assert root.status_code == 307
    assert root.headers['location'] == '/home'
    for path in ('/home', '/subdomains', '/history', '/connections', '/results/test', '/results/test/endpoints', '/results/test/findings', '/results/test/map', '/results/test/gallery', '/results/test/changes', '/results/test/subdomains/api.example.com'):
        response = client.get(path)
        assert response.status_code == 200, path
        assert '/static/router.js' in response.text
        assert response.headers['cache-control'] == 'no-cache'
    assert client.get('/results/test/not-a-tab').status_code == 404


def test_auth(client, monkeypatch):
    monkeypatch.setenv('APP_TOKEN', 'secret')
    assert client.get('/api/jobs').status_code == 401
    assert client.get('/api/jobs', headers={'Authorization': 'Bearer secret'}).status_code == 200
    assert client.get('/health').status_code == 200


def test_exports(client):
    seed()
    for fmt in ('xlsx', 'pdf', 'txt', 'json', 'csv'):
        response = client.get(f'/api/jobs/test/export/{fmt}')
        assert response.status_code == 200
        assert 'attachment' in response.headers['content-disposition']
        if fmt == 'pdf':
            assert response.content.startswith(b'%PDF')
        if fmt == 'xlsx':
            assert zipfile.is_zipfile(io.BytesIO(response.content))
            book = load_workbook(io.BytesIO(response.content))
            assert book.active['A2'].value == 'www.example.com'
            assert book.active['F2'].data_type == 's'
        if fmt == 'json':
            assert response.json()['warnings'] == ['Kiểm tra tiếng Việt']


def test_selection(client):
    seed()
    assert client.post('/api/jobs/test/check', json={'hosts': []}).status_code == 422
    assert client.post('/api/jobs/test/check', json={'hosts': ['evil.org']}).status_code == 422
    job = seed()
    job['status'] = 'running'
    main.save(job)
    assert client.post('/api/jobs/test/check', json={}).status_code == 409


def test_execution_selected_only(client, monkeypatch):
    job = seed()
    job['results'].append({'hostname': 'api.example.com', 'sources': ['manual'], 'status': 'not_checked'})
    calls = []

    async def inspect(row, *args):
        calls.append(row['hostname'])
        return {**row, 'status': 'web_alive'}

    monkeypatch.setattr(main, 'inspect_host', inspect)
    asyncio.run(main.execute(job, hosts=['api.example.com']))
    assert calls == ['api.example.com']
    saved = main.get_job('test')
    assert saved['status'] == 'completed'
    assert saved['results'][0]['status'] == 'not_checked'
    assert saved['progress'] == {'done': 1, 'total': 1}


def test_delete_job_removes_data_but_never_an_active_scan(client):
    job = seed()
    runs = main.DATA / 'runs'
    for name in (job['id'], 'other'):
        (runs / name).mkdir(parents=True)
        (runs / name / 'shot.png').write_bytes(b'x')
    for status in ('queued', 'running'):
        main.save({**job, 'status': status})
        assert client.delete('/api/jobs/' + job['id']).status_code == 409
        assert (runs / job['id'] / 'shot.png').exists()
    main.save({**job, 'status': 'cancelled'})
    with main.connection() as conn:
        conn.execute('INSERT INTO controls VALUES (?)', (job['id'],))
    assert client.delete('/api/jobs/' + job['id']).status_code == 204
    assert client.get('/api/jobs/' + job['id']).status_code == 404
    assert client.delete('/api/jobs/' + job['id']).status_code == 404
    assert not (runs / job['id']).exists() and (runs / 'other' / 'shot.png').exists()
    assert not main.is_cancelled(job['id'])


def test_private_ip_blocked(monkeypatch):
    async def resolve(self, host, record, **kwargs):
        return ['127.0.0.1'] if record == 'A' else []

    monkeypatch.setattr(scanner.dns.asyncresolver.Resolver, 'resolve', resolve)
    result = asyncio.run(scanner.inspect_host({'hostname': 'local.example.com', 'sources': ['manual']}))
    assert result['status'] == 'blocked_private_ip'
    assert result['http'] == []


def test_fingerprint():
    tech = scanner.fingerprint({'Server': 'nginx'}, '<script src="/_next/static/a.js"></script>')
    assert {t['name'] for t in tech} == {'nginx', 'Next.js'}
    assert all(t['evidence'] for t in tech)


def test_no_key_graceful(monkeypatch):
    monkeypatch.delenv('SECURITYTRAILS_API_KEY', raising=False)
    rows, warnings = asyncio.run(scanner.discover('example.com', ['securitytrails']))
    assert rows[0]['hostname'] == 'example.com'
    assert 'API key' in warnings[0]


def test_create_and_check_api(client, monkeypatch):
    async def discover(domain, sources):
        return [{'hostname': domain, 'sources': ['apex'], 'status': 'not_checked'}], []

    monkeypatch.setattr(main, 'discover', discover)
    response = client.post('/api/jobs', json={'domain': 'example.com', 'sources': [], 'manual_hosts': ['www.example.com'], 'check_alive': False})
    assert response.status_code == 202
    import time
    for _ in range(100):
        job = client.get('/api/jobs/' + response.json()['id']).json()
        if job['status'] == 'completed':
            break
        time.sleep(0.01)
    assert job['status'] == 'completed'
    assert {r['hostname'] for r in job['results']} == {'example.com', 'www.example.com'}
    assert all(r['status'] == 'not_checked' for r in job['results'])
