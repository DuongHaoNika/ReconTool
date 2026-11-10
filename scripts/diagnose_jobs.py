"""Print only pipeline state/counts; never print tokens or custom headers."""
import json
import sys
sys.path.insert(0, '/app')
from app.main import connection
with connection() as conn:
    rows = conn.execute('SELECT body FROM jobs ORDER BY rowid DESC LIMIT 4').fetchall()
for raw in rows:
    job = json.loads(raw[0])
    selection = job.get('selection')
    print(json.dumps({'id': job['id'][:8], 'domain': job['domain'], 'status': job['status'], 'action': job.get('action'), 'selection': selection, 'tools': [k for k, v in job.get('options', {}).items() if v is True], 'phase': job.get('phase'), 'stages': job.get('stages', []), 'endpoints': len(job.get('endpoints', [])), 'findings': len(job.get('scan_findings', [])), 'selected_results': [{'hostname': r['hostname'], 'status': r['status'], 'httpx': len(r.get('httpx', [])), 'dnsx': bool(r.get('dnsx')), 'errors': r.get('errors', [])} for r in job['results'] if selection is not None and r['hostname'] in selection][:3]}, ensure_ascii=True))
