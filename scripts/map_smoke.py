"""Asset map in a browser with a mocked API; never scans external targets."""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

BASE = os.getenv('BASE_URL', 'http://127.0.0.1:8000')
ARTIFACTS = Path('artifacts')
ARTIFACTS.mkdir(exist_ok=True)


def host(name, ip=None, status='web_alive', **extra):
    return {'hostname': f'{name}.example.com', 'sources': ['subfinder'], 'status': status, 'ips': [ip] if ip else [], 'http': [], 'technologies': [], 'findings': [], 'shodan': [], **extra}


def fixture():
    rows = [host(f'web{i}', '203.0.113.1') for i in range(6)] + [host('api', '203.0.113.2', change='new', technologies=[{'name': 'nginx', 'evidence': 'header'}]), host('old', status='unresolved')]
    return {'id': 'map-test', 'domain': 'example.com', 'created_at': '2026-11-10T12:00:00Z', 'status': 'running', 'phase': 'httpx', 'warnings': [], 'progress': {'done': 2, 'total': 8}, 'results': rows, 'changes': [],
            'endpoints': [{'url': 'https://api.example.com/v1', 'method': 'GET', 'sources': ['katana']}],
            'scan_findings': [{'name': '<img src=x onerror=alert(1)>', 'template_id': 't', 'url': 'https://api.example.com/', 'severity': 'low', 'evidence': []}]}


def mock(page, job, deleted=None):
    job.setdefault('reviews', {})

    def route_api(route):
        path = route.request.url.split('/api/', 1)[1]
        if path == 'config': route.fulfill(json={'securitytrails': False, 'shodan': False, 'max_hosts': 2000, 'tools': {}, 'screenshots': False})
        elif path == 'reviews':
            body = route.request.post_data_json
            for name in body['hosts']:
                job['reviews'][name] = {'status': 'new', 'note': '', **job['reviews'].get(name, {}), **{k: body[k] for k in ('status', 'note') if k in body}, 'updated_at': datetime.now(timezone.utc).isoformat()}
            route.fulfill(json={name: job['reviews'][name] for name in body['hosts']})
        elif route.request.method == 'DELETE':
            deleted.append(path)
            route.fulfill(status=409, json={'detail': 'Phiên đang chạy'}) if len(deleted) == 1 else route.fulfill(status=204)
        elif path in ('programs', 'schedules', 'jobs'): route.fulfill(json=[])
        else: route.fulfill(json=job)
    page.route('**/api/**', route_api)


def run():
    with sync_playwright() as p:
        browser = p.chromium.launch(channel='msedge', headless=True)
        page = browser.new_page(viewport={'width': 1440, 'height': 900}, reduced_motion='reduce')
        errors, job, resumed, deleted = [], fixture(), [], []
        page.on('request', lambda request: resumed.append(request.method) if request.url.endswith('/api/jobs/map-test/resume') else None)
        page.on('pageerror', lambda error: errors.append(str(error)))
        # A new scan has no hosts yet; opening the map then must not break it for later.
        rows, job['results'] = job['results'], []
        mock(page, job, deleted)
        engine = []
        page.on('request', lambda request: engine.append(request.url) if 'three' in request.url else None)
        page.goto(BASE + '/results/map-test/map')
        # The matrix opens first and does not download the 3D engine.
        expect(page.locator('[data-view=matrix]')).to_have_attribute('aria-pressed', 'true')
        expect(page.locator('#map-fallback')).to_have_text('Chưa có host nào để hiển thị.')
        assert not engine, engine
        page.locator('[data-view="3d"]').click()
        expect(page.locator('#map-canvas canvas')).to_be_visible()
        expect(page.locator('#map-fallback')).to_have_text('Chưa có host nào để hiển thị.')
        page.locator('#map-group').select_option('ip')
        page.locator('#map-group').select_option('priority')
        job['results'] = rows
        expect(page.locator('#map-fallback')).to_be_hidden(timeout=6000)
        side = page.locator('#map-side')
        # The priority view opens first, explains itself, and leaves unresolved noise out.
        expect(side.locator('[data-map-host]').first).to_contain_text('api.example.com')
        expect(side).to_contain_text('không có tín hiệu')
        expect(page.locator('#map-noise-label')).to_contain_text('1 host không phân giải')
        page.locator('#map-noise').check()
        page.locator('#map-group').select_option('ip')
        expect(page.locator('#map-canvas canvas')).to_be_visible()
        expect(page.locator('#map-fallback')).to_be_hidden()
        expect(side).to_contain_text('6 host')
        expect(side).to_contain_text('chưa có IP')

        # A running step shows its own progress and pace.
        started = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        job['stage_progress'] = {'name': 'httpx', 'done': 30, 'total': 60, 'offset': 10, 'started_at': started}
        expect(page.locator('#phase-label')).to_contain_text('httpx · 30/60 · còn khoảng 2 phút', timeout=6000)
        expect(page.locator('#resume-job')).to_be_hidden()

        # Live scan: polling adds a host to the open map.
        job['results'].append(host('late', '203.0.113.1'))
        expect(side).to_contain_text('7 host', timeout=6000)
        job['status'] = 'interrupted'
        expect(page.locator('#resume-job')).to_be_visible(timeout=6000)
        job['status'] = 'completed'
        page.locator('#resume-job').click()
        expect(page.locator('#job-badge')).to_have_text('Hoàn tất', timeout=6000)
        assert resumed == ['POST'], resumed
        expect(page.locator('#resume-job')).to_be_hidden()

        # Click the real node on the canvas.
        page.wait_for_timeout(300)
        point = page.evaluate("MapUI.screenPosition('api.example.com')")
        page.locator('#map-canvas canvas').click(position={'x': point['x'], 'y': point['y']})
        expect(side.locator('.map-host')).to_have_text('api.example.com')
        expect(side).to_contain_text('<img src=x onerror=alert(1)>')
        side.locator('a.button').click()
        expect(page).to_have_url(BASE + '/results/map-test/subdomains/api.example.com')
        page.go_back()
        expect(page.locator('#map-canvas canvas')).to_be_visible()

        # Charts and signals cross-filter the map and the list.
        page.locator('#map-reset').click()
        page.locator('.bar-row[data-dim=ip][data-value="203.0.113.2"]').click()
        expect(side).to_contain_text('1 host khớp')
        expect(page.locator('.bar-row[data-dim=stage][data-value=found] b')).to_contain_text('1')
        page.locator('[data-clear-filters]').click()
        page.locator('.signal-list [data-value=finding]').click()
        expect(side.locator('[data-map-host]')).to_have_count(1)
        page.locator('.signal-list [data-value=finding]').click()
        expect(page.locator('#map-filters')).to_be_hidden()

        # The 2D views share selection and filters with the 3D map, and the choice is remembered.
        page.locator('[data-view=matrix]').click()
        expect(page.locator('.matrix tbody tr')).to_have_count(1)
        page.locator('[data-quiet]').click()
        expect(page.locator('.matrix tbody tr')).to_have_count(9)
        page.locator('.matrix [data-map-host="api.example.com"]').focus()
        page.keyboard.press('Enter')
        expect(side.locator('.map-host')).to_have_text('api.example.com')
        expect(page.locator('.matrix [data-map-host="api.example.com"]')).to_be_focused()
        page.locator('[data-view=blocks]').click()
        expect(page.locator('.block-cells i')).to_have_count(9)
        expect(page.locator('.block-cells i.chosen')).to_have_attribute('data-host', 'api.example.com')
        page.locator('.block-cells i[data-host="web1.example.com"]').hover()
        expect(page.locator('#map-tip')).to_contain_text('web1.example.com')
        page.locator('.block-head[data-map-cluster="203.0.113.1"]').click()
        expect(side.locator('[data-map-host]')).to_have_count(7)
        page.locator('.signal-list [data-value=finding]').click()
        expect(page.locator('.block-cells i.off')).to_have_count(8)
        page.locator('[data-view=matrix]').click()
        expect(page.locator('.matrix tbody tr')).to_have_count(1)
        page.locator('.matrix thead [data-value=finding]').click()
        expect(page.locator('#map-filters')).to_be_hidden()
        page.locator('[data-view=blocks]').click()
        page.reload()
        expect(page.locator('[data-view=blocks]')).to_have_attribute('aria-pressed', 'true')
        page.locator('#map-noise').check()
        page.locator('[data-view="3d"]').click()
        expect(page.locator('#map-canvas canvas')).to_be_visible()

        # Marks and notes: saved from the panel, typing survives live updates, skipped hosts leave the list.
        page.locator('[data-view=matrix]').click()
        page.locator('.matrix [data-map-host="api.example.com"]').click()
        side.locator('[data-review-status=issue]').click()
        expect(page.locator('.matrix .mark.issue')).to_have_text('Có lỗi')
        note = side.locator('textarea')
        job['status'] = 'running'
        page.locator('[data-tab="assets"]').click()
        page.reload()
        page.locator('[data-tab="map"]').click()
        page.locator('.matrix [data-map-host="api.example.com"]').click()
        note.click()
        page.keyboard.type('IDOR ')
        job['results'][6]['title'] = 'Changed while typing'
        expect(side).to_contain_text('Changed while typing', timeout=6000)
        page.keyboard.type('ở /v1')
        expect(note).to_have_value('IDOR ở /v1')
        expect(side.locator('.review-state')).to_have_text('Đã lưu')
        assert job['reviews']['api.example.com']['note'] == 'IDOR ở /v1'
        job['status'] = 'completed'
        side.locator('[data-review-status=skipped]').click()
        expect(page.locator('.matrix [data-map-host="api.example.com"]')).to_have_count(0)
        page.locator('#map-review').select_option('skipped')
        expect(page.locator('.matrix tbody tr')).to_have_count(1)
        page.locator('.matrix [data-map-host="api.example.com"]').click()
        side.locator('a.button').click()
        expect(page.locator('#host-review textarea')).to_have_value('IDOR ở /v1')
        page.locator('#host-review [data-review-status=new]').click()
        expect(page.locator('#host-review .review-state')).to_have_text('Đã lưu')
        page.go_back()
        page.locator('#map-review').select_option('')
        page.locator('[data-tab="assets"]').click()
        page.locator('.pick[data-host="web0.example.com"]').check()
        page.locator('.pick[data-host="web1.example.com"]').check()
        page.locator('#review-selected').select_option('reviewing')
        expect(page.locator('#rows .badge.pending')).to_have_count(2)
        page.locator('#filter').select_option('review:reviewing')
        expect(page.locator('#rows tr')).to_have_count(2)
        page.locator('#filter').select_option('')
        page.locator('[data-tab="map"]').click()
        page.locator('#map-noise').check()
        page.locator('[data-view="3d"]').click()
        expect(page.locator('#map-canvas canvas')).to_be_visible()

        # Search and grouping drive the panel; the list also works from the keyboard.
        page.locator('#map-reset').click()
        page.locator('#search').fill('web1')
        expect(side).to_contain_text('1 host')
        page.locator('#search').fill('')
        page.locator('#map-group').select_option('tech')
        expect(side).to_contain_text('8 hostname chưa nhận diện công nghệ')
        page.locator('#map-group').select_option('ip')
        side.locator('[data-map-cluster]').first.focus()
        page.keyboard.press('Enter')
        expect(side).to_contain_text('203.0.113.1')
        expect(side.locator('[data-map-host]')).to_have_count(7)
        page.locator('[data-tab="assets"]').click()
        expect(page.locator('#map-panel')).to_be_hidden()
        expect(page.locator('#rows tr')).to_have_count(9)

        page.locator('[data-tab="map"]').click()
        for view in ('3d', 'blocks', 'matrix'):
            page.locator(f'[data-view="{view}"]').click()
            for width in (390, 768, 1024):
                page.set_viewport_size({'width': width, 'height': 844})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), (view, width)
        page.screenshot(path=str(ARTIFACTS / 'map-mobile.png'), full_page=True)

        # Deleting asks first, reports refusals, and leaves the removed session's URL.
        page.set_viewport_size({'width': 1440, 'height': 900})
        page.locator('#delete-job').click()
        expect(page.locator('#delete-target')).to_contain_text('example.com')
        page.locator('#delete-cancel').click()
        assert deleted == []
        page.locator('#delete-job').click()
        page.locator('#delete-confirm').click()
        expect(page.locator('#delete-error')).to_contain_text('đang chạy')
        page.locator('#delete-confirm').click()
        expect(page).to_have_url(BASE + '/history')
        expect(page.locator('#delete-dialog')).to_be_hidden()
        assert len(deleted) == 2

        # Without WebGL a remembered 3D choice falls back to the matrix, and the 2D views stay usable.
        plain = browser.new_page()
        plain.on('pageerror', lambda error: errors.append(str(error)))
        plain.add_init_script("HTMLCanvasElement.prototype.getContext = () => null; localStorage.setItem('recon-map-view', '3d')")
        mock(plain, job)
        plain.goto(BASE + '/results/map-test/map')
        expect(plain.locator('[data-view="3d"]')).to_be_disabled()
        expect(plain.locator('.matrix')).to_be_visible()
        expect(plain.locator('#map-fallback')).to_be_hidden()
        expect(plain.locator('#map-canvas')).to_be_hidden()
        expect(plain.locator('.insight-chart')).to_have_count(6)
        plain.locator('[data-view=blocks]').click()
        plain.locator('#map-group').select_option('ip')
        plain.locator('#map-side [data-map-cluster]').first.click()
        expect(plain.locator('#map-side [data-map-host]')).to_have_count(7)
        assert not errors, errors
        browser.close()
    print('PASS: map opened on an empty scan; live update; node click; host link; priority view; signal/chart filters; search/group; keyboard list; mobile widths; delete session; matrix and block views; review marks and notes; no-WebGL fallback.')


if __name__ == '__main__': run()
