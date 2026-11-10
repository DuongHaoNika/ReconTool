import asyncio
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import advanced, main
from app.burp import import_issues, burp_targets
from app.policy import Scope


def fixture_job():
    return {'id': 'advanced', 'domain': 'example.com', 'status': 'completed', 'created_at': '2026-11-10', 'warnings': [], 'scope': {'include': ['example.com', '*.example.com'], 'exclude': ['secret.example.com'], 'ports': [80, 443], 'rate': 2}, 'results': [{'hostname': host, 'status': 'web_alive', 'sources': ['manual'], 'http': [{'url': f'https://{host}/', 'status': 200}]} for host in ('api.example.com', 'other.example.com')], 'endpoints': [], 'scan_findings': []}


def test_asset_discovery_filters_before_dns_and_caps_candidates(tmp_path, monkeypatch):
    calls = []
    async def tool(name, args, **kwargs):
        calls.append((name, list(map(str, args))))
        if name == 'amass':
            Path(args[args.index('-o') + 1]).write_text('stage.example.com (FQDN) --> a_record --> 8.8.8.8\nsecret.example.com\nevil.org')
        elif name == 'dnsgen':
            return 'api-dev.example.com\nsecret.example.com\nevil.org\n'
        elif name == 'puredns':
            candidates = Path(args[1]).read_text().splitlines()
            assert len(candidates) <= 10
            assert 'secret.example.com' not in candidates and 'evil.org' not in candidates
            assert 'api-dev.example.com' in candidates
            Path(args[args.index('--write') + 1]).write_text('api-dev.example.com\nsecret.example.com\nevil.org\n')
        return ''
    monkeypatch.setattr(advanced, 'run_tool', tool)
    job = fixture_job()
    request = main.ScanRequest(domain='example.com', sources=['amass'], discovery_tools=['dnsgen', 'puredns'], max_candidates=10)
    asyncio.run(advanced.asset_discovery(job, request, lambda j: None, tmp_path, lambda: False))
    by_host = {r['hostname']: r for r in job['results']}
    assert set(by_host) == {'api.example.com', 'other.example.com', 'stage.example.com', 'api-dev.example.com'}
    assert by_host['api-dev.example.com']['sources'] == ['dnsgen', 'puredns']
    assert by_host['api-dev.example.com']['status'] == 'not_checked'
    assert all(s['status'] == 'completed' for s in job['stages'])
    assert '-passive' in calls[0][1]
    assert '-rf' in calls[0][1] and '-rqps' in calls[0][1] and '-dns-qps' in calls[0][1]
    assert '--rate-limit' in calls[2][1] and '--rate-limit-trusted' in calls[2][1]


def test_discovery_partial_output_and_cancellation(tmp_path, monkeypatch):
    async def tool(name, args, **kwargs):
        Path(args[args.index('-o') + 1]).write_text('partial.example.com')
        raise TimeoutError
    monkeypatch.setattr(advanced, 'run_tool', tool)
    job = fixture_job()
    req = main.ScanRequest(domain='example.com', sources=['amass'])
    asyncio.run(advanced.asset_discovery(job, req, lambda j: None, tmp_path, lambda: False))
    assert job['stages'][0]['status'] == 'failed'
    assert any(r['hostname'] == 'partial.example.com' for r in job['results'])
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(advanced.asset_discovery(fixture_job(), req, lambda j: None, tmp_path, lambda: True))


def test_arjun_target_limits_scope_methods_and_normalization(tmp_path, monkeypatch):
    calls = []
    async def tool(name, args, **kwargs):
        assert name == 'arjun' and '-m' in args and args[args.index('-m')+1] == 'GET'
        assert '--disable-redirects' in args and kwargs['proxy'] == 'http://127.0.0.1:1234'
        url = args[args.index('-u')+1]
        calls.append(url)
        Path(args[args.index('-oJ')+1]).write_text(json.dumps({url: {'params': ['debug', 'debug'], 'headers': {'Secret': 'never persist'}}, 'https://other.example.com/': {'params': ['leak']}}))
        (Path(kwargs['cwd']) / 'arjun-budget.json').write_text(json.dumps({'requests': 12, 'limit': 80, 'exhausted': False}))
        return ''
    monkeypatch.setattr(advanced, 'run_tool', tool)
    job = fixture_job()
    for path in ('/api', '/users', '/orders', '/more', '/logout'):
        job['endpoints'].append({'url': 'https://api.example.com' + path, 'verified': True, 'method': 'GET'})
    job['endpoints'] += [{'url': 'https://other.example.com/', 'verified': True}, {'url': 'https://api.example.com/upload', 'method': 'POST', 'verified': True}]
    count, details = asyncio.run(advanced.arjun_parameters(job, [], Scope(job['scope']), {'api.example.com'}, 'http://127.0.0.1:1234', tmp_path, 100, 60, lambda: False))
    assert count == 3 and len(calls) == 3 and details['eligible'] == 4
    assert all(r['parameters'] == ['debug'] for r in job['results'][0]['hidden_parameters'])
    assert 'hidden_parameters' not in job['results'][1]
    assert 'never persist' not in json.dumps(job)


def test_arjun_failure_keeps_partial_observations(tmp_path, monkeypatch):
    async def tool(name, args, **kwargs):
        Path(args[args.index('-oJ')+1]).write_text(json.dumps({'https://api.example.com/': {'params': ['debug']}}))
        raise TimeoutError
    monkeypatch.setattr(advanced, 'run_tool', tool)
    job = fixture_job()
    with pytest.raises(TimeoutError):
        asyncio.run(advanced.arjun_parameters(job, ['https://api.example.com/'], Scope(job['scope']), {'api.example.com'}, 'http://127.0.0.1:1234', tmp_path, 1, 30, lambda: False))
    record = job['results'][0]['hidden_parameters'][0]
    assert record['parameters'] == ['debug'] and record['status'] == 'partial_or_failed'


BURP_XML = b'''<?xml version="1.0"?><!DOCTYPE issues [<!ELEMENT issues ANY>]><issues><issue><name>Secret input: debug</name><host>https://api.example.com</host><path>/api</path><severity>Information</severity><confidence>Firm</confidence><issueDetail>Cookie session=private</issueDetail><request base64="true">PRIVATE_TRAFFIC</request></issue><issue><name>Secret input: other</name><host>https://other.example.com</host><path>/</path></issue><issue><name>Outside</name><host>https://evil.org</host><path>/</path></issue></issues>'''


def test_burp_import_host_isolation_dedup_and_no_traffic_storage():
    job = fixture_job()
    result = import_issues(job, BURP_XML, 'api.example.com')
    assert result['imported'] == 1 and result['skipped_outside_scope_or_host'] == 2
    assert job['results'][0]['hidden_parameters'][0]['parameters'] == ['debug']
    assert 'hidden_parameters' not in job['results'][1]
    assert 'PRIVATE_TRAFFIC' not in json.dumps(job) and 'session=private' not in json.dumps(job)
    assert import_issues(job, BURP_XML, 'api.example.com')['duplicates'] == 1
    assert job['scan_findings'][0]['severity'] == 'info'
    assert burp_targets(job, 'api.example.com') == 'https://api.example.com/\n'


@pytest.mark.parametrize('content', [b'<!DOCTYPE issues [<!ENTITY x "secret">]><issues>&x;</issues>', b'<!DOCTYPE issues SYSTEM "https://evil.org"><issues/>', b'<html/>', b'<issues>', b'\x00<issues/>'])
def test_burp_rejects_invalid_or_entity_xml(content):
    with pytest.raises(ValueError):
        import_issues(fixture_job(), content)


def test_api_discovery_validation_and_burp_exchange(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DB', tmp_path / 'recon.db')
    monkeypatch.setenv('APP_TOKEN', '')
    monkeypatch.setenv('WORKER_MODE', 'external')
    with TestClient(main.app) as client:
        invalid = {'domain': 'example.com', 'sources': [], 'discovery_tools': ['dnsgen']}
        assert client.post('/api/jobs', json=invalid).status_code == 422
        response = client.post('/api/jobs', json={**invalid, 'sources': ['amass'], 'discovery_tools': ['dnsgen', 'puredns'], 'tools': ['arjun'], 'max_candidates': 50})
        assert response.status_code == 202 and response.json()['request']['max_candidates'] == 50
        job = fixture_job()
        main.save(job)
        base = '/api/jobs/advanced/burp/'
        assert client.get(base + 'targets?host=api.example.com').text == 'https://api.example.com/\n'
        assert client.get(base + 'targets?host=missing.example.com').status_code == 404
        result = client.post(base + 'import?host=api.example.com', content=BURP_XML, headers={'Content-Type': 'application/xml'})
        assert result.status_code == 200 and result.json()['imported'] == 1
        exported = client.get('/api/jobs/advanced/export/json?host=api.example.com').json()
        assert exported['results'][0]['hidden_parameters'][0]['parameters'] == ['debug']
        assert len(exported['scan_findings']) == 1
        assert client.post(base + 'import', content=b'x' * (2*1024*1024+1)).status_code == 413
        job['status'] = 'running'
        main.save(job)
        assert client.post(base + 'import', content=BURP_XML).status_code == 409
