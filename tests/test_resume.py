"""Long scans keep finished batches, survive restarts, and resume without repeating work."""
import asyncio
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main, pipeline, worker
from app.runstate import Checkpoint, PartialStage, estimate, run_batches
from app.toolrunner import ToolTimeout, run_tool

HOSTS = [f'h{i:03}.example.com' for i in range(30)]


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DATA', tmp_path)
    monkeypatch.setattr(main, 'DB', tmp_path / 'recon.db')
    monkeypatch.setenv('WORKER_MODE', 'external')
    monkeypatch.delenv('APP_TOKEN', raising=False)
    with TestClient(main.app) as value:
        yield value


def scan_job(tools=('httpx',), status='web_alive'):
    rows = [{'hostname': h, 'sources': ['manual'], 'status': status} for h in HOSTS]
    return {'id': 'resume-test', 'domain': 'example.com', 'created_at': '2026-01-01T00:00:00+00:00', 'status': 'queued', 'results': rows, 'warnings': [], 'progress': {'done': 0, 'total': 0},
            'options': {name: True for name in tools}, 'scope': {'include': ['example.com', '*.example.com'], 'ports': [443], 'rate': 2, 'headers': {}}, 'action': 'check', 'selection': None}


def answer(names):
    return '\n'.join(json.dumps({'url': f'https://{h}', 'status_code': 200, 'title': h}) for h in names)


def batch_of(args):
    return Path(args[args.index('-l') + 1]).read_text().split()


def run(job, tmp_path):
    asyncio.run(pipeline.run_pipeline(job, job['results'], lambda j: None, tmp_path, lambda: False))
    return job['stages'][-1]


def test_run_tool_timeout_keeps_printed_output(monkeypatch):
    monkeypatch.setattr('app.toolrunner.shutil.which', lambda name: name)
    code = "import time; print('first', flush=True); time.sleep(30)"
    with pytest.raises(ToolTimeout) as caught:
        asyncio.run(run_tool(sys.executable, ['-c', code], timeout=3))
    assert caught.value.output.strip() == 'first'


def test_timed_out_batch_keeps_partial_results_and_resume_only_redoes_it(tmp_path, monkeypatch):
    calls = []

    async def tool(name, args, **kwargs):
        names = batch_of(args)
        calls.append(names)
        if HOSTS[10] in names and len(calls) < 4:
            raise ToolTimeout(answer(names[:4]) + '\n{"url": "https://h0')
        return answer(names)

    monkeypatch.setattr(pipeline, 'run_tool', tool)
    job = scan_job()
    stage = run(job, tmp_path)
    assert stage['status'] == 'partial' and '10/30' in stage['error']
    assert sum('title' in row for row in job['results']) == 24
    assert len(calls) == 3
    stage = run(job, tmp_path)
    assert stage['status'] == 'completed' and len(job['stages']) == 1
    assert calls[3:] == [HOSTS[10:20]]
    assert all(row['title'] == row['hostname'] for row in job['results'])
    run(job, tmp_path)
    assert len(calls) == 4


def test_httpx_skips_hosts_known_to_have_no_dns(tmp_path, monkeypatch):
    probed = []

    async def tool(name, args, **kwargs):
        if name == 'dnsx':
            names = kwargs['stdin'].split()
            return json.dumps({'host': HOSTS[2], 'a': ['8.8.8.8']}) if HOSTS[2] in names else ''
        probed.extend(batch_of(args))
        return ''

    monkeypatch.setattr(pipeline, 'run_tool', tool)
    job = scan_job(('dnsx', 'httpx'), status='unresolved')
    job['results'][0]['status'] = 'web_alive'
    stage = run(job, tmp_path)
    assert probed == [HOSTS[0], HOSTS[2]]
    assert stage['details'] == {'skipped_without_dns': 28}


def test_batches_stop_after_repeated_failures(tmp_path):
    calls = []

    async def broken(batch):
        calls.append(batch)
        if len(calls) > 1:
            raise RuntimeError('boom')
        return 1

    store = Checkpoint(tmp_path, 'x')
    with pytest.raises(PartialStage) as caught:
        asyncio.run(run_batches('s', range(10), 1, broken, store, lambda *a: None, lambda: False))
    assert len(calls) == 4 and '9/10' in str(caught.value)
    assert Checkpoint(tmp_path, 'x').get('s') == ({0}, 1)


def test_interrupted_check_resumes_without_repeating_hosts(client, monkeypatch):
    checked = []

    async def inspect(row, *args):
        if len(checked) == 5:
            raise asyncio.CancelledError
        checked.append(row['hostname'])
        return {**row, 'status': 'web_alive', 'checked_at': main.datetime.now(main.timezone.utc).isoformat()}

    monkeypatch.setattr(main, 'inspect_host', inspect)
    job = scan_job(())
    main.save(job)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(main.drive(job))
    saved = main.get_job(job['id'])
    assert saved['status'] == 'interrupted' and saved['resume_on_start']

    response = client.post(f"/api/jobs/{job['id']}/resume")
    assert response.status_code == 202 and response.json()['status'] == 'queued'
    assert client.post(f"/api/jobs/{job['id']}/resume").status_code == 409
    first, checked[:] = list(checked), []

    async def finish(row, *args):
        checked.append(row['hostname'])
        return {**row, 'status': 'web_alive', 'checked_at': main.datetime.now(main.timezone.utc).isoformat()}

    monkeypatch.setattr(main, 'inspect_host', finish)
    asyncio.run(main.drive(main.get_job(job['id'])))
    saved = main.get_job(job['id'])
    assert saved['status'] == 'completed'
    assert sorted(first + checked) == HOSTS
    assert saved['progress'] == {'done': 30, 'total': 30}


def test_a_new_check_does_not_reuse_an_old_checkpoint(client, monkeypatch):
    job = scan_job(())
    main.save({**job, 'status': 'completed'})
    Checkpoint(main.DATA, job['id']).put('httpx', HOSTS, 30)
    monkeypatch.setattr(main, 'inspect_host', lambda row, *args: asyncio.sleep(0, {**row, 'status': 'dns_only'}))
    queued = client.post(f"/api/jobs/{job['id']}/check", json={'hosts': None, 'tools': []}).json()
    asyncio.run(main.drive(queued))
    assert Checkpoint(main.DATA, job['id']).get('httpx') == (set(), 0)


def test_session_from_before_checkpoints_resumes_unchecked_hosts_only(client, monkeypatch):
    job = {**scan_job(()), 'status': 'cancelled'}
    job['results'][0]['checked_at'] = '2025-01-01T00:00:00+00:00'
    main.save(job)
    checked = []

    async def inspect(row, *args):
        checked.append(row['hostname'])
        return {**row, 'status': 'dns_only'}

    monkeypatch.setattr(main, 'inspect_host', inspect)
    client.post(f"/api/jobs/{job['id']}/resume")
    asyncio.run(main.drive(main.get_job(job['id'])))
    assert sorted(checked) == HOSTS[1:]


def start_worker():
    async def go():
        task = asyncio.create_task(worker.serve())
        await asyncio.sleep(.3)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    asyncio.run(go())


def test_worker_restart_resumes_running_scan_but_not_forever(client, monkeypatch):
    driven = []

    async def drive(job, *args):
        driven.append(job['resume'])
        job['status'] = 'completed'
        main.save(job)

    monkeypatch.setattr(main, 'drive', drive)
    run_state = {'started_at': '2026-01-01', 'discovered': True}
    main.save({**scan_job(()), 'status': 'running', 'run': run_state})
    main.save({**scan_job(()), 'id': 'looping', 'status': 'running', 'run': run_state, 'auto_resumes': 3})
    main.save({**scan_job(()), 'id': 'user-stopped', 'status': 'interrupted', 'run': run_state})
    start_worker()
    assert driven == [True]
    assert main.get_job('looping')['status'] == 'interrupted'
    assert main.get_job('user-stopped')['status'] == 'interrupted'


def test_estimate_scales_with_hosts_and_rate(client):
    scope = {'rate': 2, 'ports': [80, 443]}
    small, large = (estimate(n, {'httpx': True}, scope)['total'] for n in (100, 500))
    assert large == 5 * small
    assert estimate(100, {'httpx': True}, {**scope, 'rate': 10})['total'] < small
    body = client.get('/api/estimate?hosts=100&tools=httpx,dnsx').json()
    assert set(body['stages']) == {'check', 'httpx', 'dnsx'}
