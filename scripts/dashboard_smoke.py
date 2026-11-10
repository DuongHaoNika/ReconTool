"""Read-only dashboard verification against stored data; never start scans."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

base = os.getenv('BASE_URL', 'http://127.0.0.1:8000')
token = os.getenv('APP_TOKEN', '')
if Path('.env').exists():
    for line in Path('.env').read_text(encoding='utf-8-sig').splitlines():
        if line.startswith('APP_TOKEN='):
            token = line.split('=', 1)[1].strip().strip('\"\'')

with sync_playwright() as p:
    browser = p.chromium.launch(channel='msedge', headless=True)
    page = browser.new_page(viewport={'width': 1536, 'height': 1000})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.goto(base + '/connections')
    if token:
        page.locator('#token').fill(token)
        page.locator('#connect').click()
    expect(page.locator('#connection')).to_have_attribute('data-state', 'online')
    response = page.request.get(base + '/api/dashboard', headers={'Authorization': 'Bearer ' + token})
    assert response.ok
    data = response.json()
    page.locator('.sidebar a.nav[href="/home"]').click()
    expect(page).to_have_url(base + '/home')
    for element, key in [('assets', 'assets'), ('web', 'web_alive'), ('endpoints', 'endpoints'), ('findings', 'findings')]:
        value = f"{data['totals'][key]:,}".replace(',', '.')
        expect(page.locator('#home-' + element)).to_have_text(value)
    expect(page.locator('[data-point]')).to_have_count(30)
    page.locator('#home-range').select_option('7')
    expect(page.locator('[data-point]')).to_have_count(7)
    expect(page.locator('#home-error')).to_be_hidden()
    Path('artifacts').mkdir(exist_ok=True)
    page.screenshot(path='artifacts/home-live.png', full_page=True)
    assert not errors, errors
    browser.close()
    print('PASS: deployed dashboard matches stored API totals, chart range and navigation; no scan launched.')
