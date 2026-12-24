"""Read-only verification of saved per-host results in the deployed UI."""
import os
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect

token = os.getenv('APP_TOKEN', '')
if Path('.env').exists():
    for line in Path('.env').read_text(encoding='utf-8-sig').splitlines():
        if line.startswith('APP_TOKEN='):
            token = line.split('=', 1)[1].strip().strip('\"\'')

with sync_playwright() as p:
    browser = p.chromium.launch(channel='msedge', headless=True)
    page = browser.new_page(viewport={'width': 1536, 'height': 1000})
    page.goto('http://127.0.0.1:8000/connections')
    if token:
        page.locator('#token').fill(token)
        page.locator('#connect').click()
    expect(page.locator('#connection')).to_have_attribute('data-state', 'online')
    headers = {'Authorization': 'Bearer ' + token}
    jobs = page.request.get('http://127.0.0.1:8000/api/jobs', headers=headers).json()
    candidate = None
    summaries = [{'id':os.environ['CHECK_JOB']}] if os.getenv('CHECK_JOB') else jobs[:5]
    for summary in summaries:
        job = page.request.get('http://127.0.0.1:8000/api/jobs/' + summary['id'], headers=headers).json()
        if job.get('endpoints') and (job.get('selection') or os.getenv('CHECK_HOST')):
            candidate = job
            break
    assert candidate, 'No saved checked-host fixture available'
    host = os.getenv('CHECK_HOST') or candidate['selection'][0]
    endpoints = [r for r in candidate['endpoints'] if (r.get('hostname') or urlsplit(r['url']).hostname) == host]
    page.locator('.sidebar a[href="/history"]').click()
    page.locator('#history-rows a.history-job-link[href="/results/' + candidate['id'] + '"]').click()
    result = page.locator('.result-open[data-host="' + host + '"]')
    expect(result).to_be_visible()
    expect(result.locator('..')).to_contain_text(f'{len(endpoints)} endpoint')
    result.click()
    expect(page.locator('#host-page-title')).to_have_text(host)
    expect(page.locator('#host-page-content')).to_contain_text(f'Endpoints ({len(endpoints)})')
    if endpoints:
        expect(page.locator('#host-page-content')).to_contain_text(endpoints[0]['url'])
        table = page.locator('#host-page-content .host-endpoint-table')
        ratio = table.locator('th').first.bounding_box()['width'] / table.bounding_box()['width']
        assert .48 <= ratio <= .52, ratio
    from urllib.parse import urlencode
    report = page.request.get('http://127.0.0.1:8000/api/jobs/' + candidate['id'] + '/export/json?' + urlencode({'host':host}),headers=headers).json()
    assert report['export_host'] == host
    assert len(report['results']) == 1 and report['results'][0]['hostname'] == host
    assert len(report['endpoints']) == len(endpoints)
    assert all((r.get('hostname') or urlsplit(r['url']).hostname) == host for r in report['endpoints'])
    browser.close()
    print(f'PASS: saved host results ({len(endpoints)} endpoints), 50% URL column and hostname-only JSON export; no scan was launched.')
