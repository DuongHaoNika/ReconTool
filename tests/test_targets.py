"""The active-scan budget goes to hosts with real answers, not to the first names in the alphabet."""
import asyncio
import json

from app import main, pipeline, targets
from app.policy import Scope

CONFIG = {'include': ['example.com', '*.example.com'], 'exclude': [], 'ports': [80, 443], 'rate': 10, 'headers': {}}


def host(name, *statuses, redirect=''):
    fqdn = name + '.example.com'
    return {'hostname': fqdn, 'sources': ['manual'], 'status': 'web_alive', 'http': [{'url': f'{scheme}://{fqdn}', 'status': s, 'redirect': redirect} for scheme, s in zip(('https', 'http'), statuses)]}


def test_urls_favour_content_and_give_every_host_a_turn():
    rows = [host('a-moved', 301, redirect='https://other.test/'), host('b-login', 302, redirect='/login'), host('c-error', 500), host('y', 200, 200), host('z-admin', 200)]
    rows[3]['http'].append({'url': 'https://y.example.com/', 'status': 200})
    assert targets.scan_urls(rows, Scope(CONFIG), 100) == ['https://z-admin.example.com', 'https://y.example.com', 'https://b-login.example.com', 'https://c-error.example.com', 'https://a-moved.example.com', 'http://y.example.com']
    assert targets.scan_urls(rows, Scope(CONFIG), 1) == ['https://z-admin.example.com']


def test_plain_upgrade_to_https_is_not_a_second_target():
    row = host('www', 200, 301)
    row['http'][1]['redirect'] = 'https://www.example.com/'
    assert targets.scan_urls([row], Scope(CONFIG), 9) == ['https://www.example.com']


def test_blocking_needs_many_hosts_and_a_large_share():
    denied, fine = [host(f'd{i}', 403) for i in range(12)], [host(f'f{i}', 200) for i in range(40)]
    assert targets.blocked_hosts(denied[:9]) == set()
    assert targets.blocked_hosts(denied + fine) == set()
    assert len(targets.blocked_hosts(denied + fine[:20])) == 12
    mixed = host('mixed', 403, 200)
    assert 'mixed.example.com' not in targets.blocked_hosts(denied + [mixed])
    assert '12/13 host web' in targets.session_warnings({'results': denied + [mixed]})[0]


def run(job, tmp_path, monkeypatch):
    crawled = []

    async def tool(name, args, **kwargs):
        url = args[args.index('-list') + 1].read_text() if name == 'katana' else ''
        crawled.append(url)
        return '\n'.join(json.dumps({'request': {'endpoint': f'{url}/{i}.png'}}) for i in range(500)) + '\n' + json.dumps({'request': {'endpoint': url + '/find?q=1'}})
    monkeypatch.setattr(pipeline, 'run_tool', tool)
    asyncio.run(pipeline.run_pipeline(job, job['results'], lambda j: None, tmp_path, lambda: False))
    return crawled


def test_crawl_skips_blocked_hosts_and_shares_the_limit(tmp_path, monkeypatch):
    rows = [host(f'a{i:02}', 403) for i in range(20)] + [host(f'z{i}', 200) for i in range(4)]
    job = {'id': 'targets', 'domain': 'example.com', 'results': rows, 'warnings': [], 'options': {'katana': True, 'max_urls': 40}, 'scope': CONFIG, 'selection': None}
    assert run(job, tmp_path, monkeypatch) == [f'https://z{i}.example.com' for i in range(4)]
    per_host = [sum(e['hostname'] == f'z{i}.example.com' for e in job['endpoints']) for i in range(4)]
    assert per_host == [10, 10, 10, 10]
    # The endpoint with a parameter survives the cut although the tool printed it last.
    assert sum(bool(e['parameters']) for e in job['endpoints']) == 4
    assert len([w for w in job['warnings'] if w.startswith('katana:')]) == 1


def test_hand_picked_hosts_are_scanned_even_when_blocked(tmp_path, monkeypatch):
    rows = [host(f'a{i:02}', 403) for i in range(20)]
    job = {'id': 'picked', 'domain': 'example.com', 'results': rows, 'warnings': [], 'options': {'katana': True, 'max_urls': 40}, 'scope': CONFIG, 'selection': [r['hostname'] for r in rows]}
    assert len(run(job, tmp_path, monkeypatch)) == 4


def test_resume_keeps_warnings_that_still_hold():
    job = {'id': 'x', 'domain': 'example.com', 'status': 'partial', 'request': {}, 'results': [host('a', 200)], 'run': {'started_at': 'x', 'discovered': True}, 'options': {'dnsx': True, 'gau': True}, 'scope': CONFIG,
           'stages': [{'name': 'amass', 'status': 'failed'}, {'name': 'dnsx', 'status': 'partial'}, {'name': 'gau', 'status': 'completed'}],
           'warnings': ['crtsh: HTTP 502', 'Đã chạm giới hạn 2000 hostname', 'amass: hết giờ', 'dnsx: 5/10 mục chưa xong', 'gau: chỉ giữ một phần', 'Lỗi xử lý: KeyError']}
    main.prepare_resume(job)
    assert job['warnings'] == ['crtsh: HTTP 502', 'Đã chạm giới hạn 2000 hostname', 'amass: hết giờ', 'gau: chỉ giữ một phần']
