"""Read-only verification of deployed export controls using saved results."""
import os
from pathlib import Path
from urllib.parse import urlencode

from openpyxl import load_workbook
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
    summaries = page.request.get(base + '/api/jobs', headers=headers).json()
    job = None
    for summary in summaries[:20]:
        if summary['status'] in ('queued', 'running'):
            continue
        candidate = page.request.get(base + '/api/jobs/' + summary['id'], headers=headers).json()
        if candidate['results']:
            job = candidate
            if any(r['status'] == 'web_alive' for r in candidate['results']):
                break
    assert job, 'No saved subdomain data available'
    page.locator('.sidebar a[href="/history"]').click()
    page.locator('#history-rows a.history-job-link[href="/results/' + job['id'] + '"]').click()
    expect(page.locator('#rows tr')).to_have_count(len(job['results']))
    ranks = ['web_alive', 'dns_only', 'not_checked', 'unresolved', 'dns_error', 'blocked_private_ip', 'out_of_scope', 'error']
    expected = sorted(job['results'], key=lambda r: (-(ranks.index(r['status']) if r['status'] in ranks else len(ranks)), r['hostname']))
    page.locator('#asset-sort').select_option('status_desc')
    expect(page.locator('#asset-status-heading')).to_have_attribute('aria-sort', 'descending')
    assert page.locator('#rows .pick').first.get_attribute('data-host') == expected[0]['hostname']
    page.locator('#export-format').select_option('xlsx')
    page.locator('#export').click()
    expect(page.locator('#export-column-list input[value=hostname]')).to_be_visible()
    page.locator('[data-export-columns=basic]').click()
    page.locator('#export-status-filter').select_option('web_alive')
    Path('artifacts').mkdir(exist_ok=True)
    page.screenshot(path='artifacts/export-options-live.png', full_page=True)
    with page.expect_download() as download:
        page.locator('#confirm-export').click()
    output = Path('artifacts/export-web-alive.xlsx')
    download.value.save_as(output)
    book = load_workbook(output)
    assert book.sheetnames == ['Subdomains']
    rows = list(book['Subdomains'].values)
    assert rows[0] == ('hostname', 'status')
    alive = {r['hostname'] for r in job['results'] if r['status'] == 'web_alive'}
    assert {r[0] for r in rows[1:]} == alive
    assert all(r[1] == 'web_alive' for r in rows[1:])
    query = urlencode({'columns': 'hostname,status', 'status': 'web_alive', 'sort': 'hostname'})
    result = page.request.get(base + '/api/jobs/' + job['id'] + '/export/json?' + query, headers=headers).json()
    assert {r['hostname'] for r in result} == alive and all(set(r) == {'hostname', 'status'} for r in result)
    assert not errors, errors
    browser.close()
    print(f'PASS: deployed status sort, selected-column Excel/JSON export and Web alive filter ({len(alive)} saved hosts); no scans or data mutations.')
