from datetime import datetime, timezone
from fastapi.testclient import TestClient
from app import main
from app.dashboard import build_dashboard


NOW = datetime(2026, 11, 10, 12, tzinfo=timezone.utc)


def job(key, day, status='completed', rows=None):
    return {'id':key,'domain':'example.com','created_at':day,'status':status,'results':rows or [],'endpoints':[],'scan_findings':[]}


def test_empty_dashboard():
    data = build_dashboard([], 7, now=NOW)
    assert data['totals']['assets'] == data['totals']['jobs'] == data['totals']['findings'] == 0
    assert len(data['activity']) == 7
    assert all(row['jobs'] == row['new_assets'] == 0 for row in data['activity'])
    assert data['technologies'] == data['recent_jobs'] == []


def test_latest_snapshots_deduplicate_and_keep_history():
    old = job('old','2026-11-01','completed', [{'hostname':'old.example.com','status':'dns_only'}, {'hostname':'api.example.com','status':'dns_only'}])
    latest = job('latest','2026-11-10',rows=[{'hostname':'api.example.com','status':'web_alive','first_seen':'2026-11-01','technologies':[{'name':'Nginx'},{'name':'nginx'}]}])
    latest['endpoints'] = [{'url':'https://api.example.com/v1','method':'GET'}]*2
    latest['scan_findings'] = [{'template_id':'header','url':'https://api.example.com','severity':'info'}]*2
    running = job('running','2026-11-10T11:00:00Z','running',[{'hostname':'incomplete.example.com','status':'not_checked'}])
    other = job('other','2026-11-09',rows=[{'hostname':'api.example.com','status':'web_alive','technologies':[{'name':'Nginx'}]}])
    other['program_id'] = 'another-program'
    other['endpoints'] = latest['endpoints']
    other['scan_findings'] = latest['scan_findings']
    data = build_dashboard([old,latest,running,other],30,2,1,now=NOW)
    assert data['totals'] == {'jobs':4,'programs':2,'domains':1,'schedules':1,'assets':1,'web_alive':1,'endpoints':1,'findings':1,'running':1,'queued':0}
    assert data['asset_status'] == {'web_alive':1}
    assert data['technologies'][0]['hosts'] == 1
    assert data['severity'] == {'info':1}
    assert next(r for r in data['activity'] if r['date']=='2026-11-01')['new_assets'] == 2
    assert next(r for r in data['activity'] if r['date']=='2026-11-10')['jobs'] == 2
    assert data['recent_jobs'][0]['id'] == 'running'


def test_completed_empty_snapshot_removes_old_assets():
    older=job('old','2026-11-01',rows=[{'hostname':'old.example.com','status':'web_alive'}])
    newer=job('new','2026-11-10')
    assert build_dashboard([older,newer],7,now=NOW)['totals']['assets'] == 0


def test_dashboard_api_auth_range_and_routes(tmp_path, monkeypatch):
    monkeypatch.setattr(main,'DB',tmp_path/'dashboard.db')
    monkeypatch.setenv('APP_TOKEN','test-secret')
    with TestClient(main.app) as client:
        assert client.get('/api/dashboard').status_code == 401
        headers={'Authorization':'Bearer test-secret'}
        response=client.get('/api/dashboard?days=7',headers=headers)
        assert response.status_code == 200
        assert response.json()['days'] == 7
        assert response.json()['totals']['assets'] == 0
        assert client.get('/api/dashboard?days=500',headers=headers).status_code == 422
        assert client.get('/home').status_code == 200
        assert client.get('/static/dashboard.js').status_code == 200
        assert client.get('/static/dashboard.css').status_code == 200
