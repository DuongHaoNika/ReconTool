"""Check deployed API -> durable worker handoff without any target requests."""
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, '/app')
from app import main

BASE = 'http://recon:8000/api/'
def api(path, body=None):
    request = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None, headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + os.getenv('APP_TOKEN', '')})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


config = api('config')
assert config['worker_mode'] == 'external'
assert config['worker_online']
assert all(tool['installed'] for tool in config['tools'].values())
assert config['screenshots']
job = api('jobs', {'domain': 'deployment-smoke.invalid', 'sources': [], 'tools': [], 'check_alive': False})
try:
    for _ in range(100):
        result = api('jobs/' + job['id'])
        if result['status'] not in ('queued', 'running'):
            break
        time.sleep(.2)
    assert result['status'] == 'completed', result['status']
    assert result['results'][0]['hostname'] == 'deployment-smoke.invalid'
    print('PASS: deployed API/auth, installed tools, live worker heartbeat, API-to-worker queue handoff and completed job; no target requests.')
finally:
    # Remove only this script's own no-network test record, keep user history.
    with main.connection() as conn:
        conn.execute("DELETE FROM jobs WHERE id=? AND json_extract(body,'$.domain')='deployment-smoke.invalid'", (job['id'],))
