"""Validate deployed native tools and offline triage of one saved hostname.

Only requests the local app. Persists research metadata, never launches a scan.
"""
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright, expect

base = os.getenv('BASE_URL', 'http://127.0.0.1:8000')
token = os.getenv('APP_TOKEN', '')
if Path('.env').exists():
    for line in Path('.env').read_text(encoding='utf-8-sig').splitlines():
        if line.startswith('APP_TOKEN='):
            token = line.split('=', 1)[1].strip().strip('\"\'')
headers = {'Authorization': 'Bearer ' + token}

with sync_playwright() as p:
    browser = p.chromium.launch(channel='msedge', headless=True)
    page = browser.new_page(viewport={'width': 1440, 'height': 1000})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.goto(base + '/connections')
    if token:
        page.locator('#token').fill(token)
        page.locator('#connect').click()
    expect(page.locator('#connection')).to_have_attribute('data-state', 'online')
    config = page.request.get(base + '/api/config', headers=headers).json()
    assert all(config['tools'][name]['installed'] for name in ('ports', 'javascript', 'verify', 'triage', 'amass', 'puredns', 'massdns', 'dnsgen', 'arjun'))
    assert config['tools']['param_miner']['mode'] == 'export/import'
    page.locator('.sidebar a.nav[href="/subdomains"]').click()
    expect(page.locator('#amass-source')).to_be_enabled()
    expect(page.locator('.discovery-tool[value=puredns]')).to_be_enabled()
    expect(page.locator('.discovery-tool[value=dnsgen]')).to_be_enabled()
    expect(page.locator('.tool[value=arjun]')).to_be_enabled()
    page.evaluate('document.fonts.ready')
    assert page.evaluate("document.fonts.check('300 13px \"JetBrains Mono\"', 'Tiếng Việt')")
    candidate, host = None, None
    jobs = page.request.get(base + '/api/jobs', headers=headers).json()
    for summary in jobs:
        if summary['status'] in ('queued', 'running'):
            continue
        job = page.request.get(base + '/api/jobs/' + summary['id'], headers=headers).json()
        endpoint_hosts = {urlsplit(r['url']).hostname for r in job.get('endpoints', [])}
        host = next((r['hostname'] for r in job['results'] if r['hostname'] in endpoint_hosts), None)
        if host:
            candidate = job
            break
    assert candidate, 'No saved endpoint dataset available for read-only analysis'
    job_id = candidate['id']
    other = {r['hostname']: r for r in candidate['results'] if r['hostname'] != host}
    response = page.request.post(base + f'/api/jobs/{job_id}/research', headers=headers, data={'hosts': [host]})
    assert response.ok
    result = response.json()
    assert other == {r['hostname']: r for r in result['results'] if r['hostname'] != host}
    assert result.get('scan_findings') == candidate.get('scan_findings')
    assert result['status'] == candidate['status']
    report = next(r['research'] for r in result['results'] if r['hostname'] == host)
    assert report['endpoint_count'] == sum(urlsplit(r['url']).hostname == host for r in candidate['endpoints'])
    page.locator('.sidebar a.nav[href="/history"]').click()
    page.locator('#history-rows a.history-job-link[href="/results/' + job_id + '"]').click()
    page.locator(f'.result-open[data-host="{host}"]').click()
    expect(page.locator('.research-summary')).to_contain_text(str(report['priority_score']))
    page.locator('#host-page-content [data-analyze-host]').click()
    expect(page.locator('.research-summary')).to_be_visible()
    for width in (1440, 390):
        page.set_viewport_size({'width': width, 'height': 900})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    Path('artifacts').mkdir(exist_ok=True)
    page.screenshot(path='artifacts/research-live-mobile.png', full_page=True)
    assert not errors, errors
    browser.close()
    print(f"PASS: deployed native capabilities, offline triage ({report['endpoint_count']} saved endpoints), hostname isolation and mobile UI; no target scan launched.")
