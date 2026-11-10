"""Verify the adapter request cap and forced proxy without any network I/O."""
import json
import os
from pathlib import Path
import runpy
import tempfile

import requests

calls = []


def fake_request(self, method, url, **kwargs):
    calls.append(kwargs)
    response = requests.Response()
    response.status_code = 200
    response._content = b'fixture'
    response._content_consumed = True
    return response


def fake_arjun(*args, **kwargs):
    for _ in range(90):
        requests.get('https://fixture.invalid/', allow_redirects=True, proxies={'https': 'http://outside.invalid'})


requests.sessions.Session.request = fake_request
runpy.run_module = fake_arjun
os.environ['RECON_SCOPE_PROXY'] = 'http://127.0.0.1:1234'
with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    runpy.run_path('/app/app/arjun_entry.py', run_name='__main__')
    budget = json.loads(Path('arjun-budget.json').read_text())
    assert budget == {'requests': 80, 'limit': 80, 'exhausted': True}, budget
    assert len(calls) == 80
    assert all(c['proxies'] == {'http': 'http://127.0.0.1:1234', 'https': 'http://127.0.0.1:1234'} and c['allow_redirects'] is False and c['stream'] is True for c in calls)
print('PASS: Arjun adapter enforces 80 requests, mandatory proxy and disabled redirects; no network I/O.')
