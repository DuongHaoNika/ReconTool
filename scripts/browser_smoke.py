"""Real auth read + mocked browser workflow; never scan external targets."""
import io
import os
import re
from urllib.parse import parse_qs, urlsplit
from datetime import datetime, timedelta, timezone
from pathlib import Path
from PIL import Image
from playwright.sync_api import sync_playwright, expect

BASE = os.getenv('BASE_URL', 'http://127.0.0.1:8000')
ARTIFACTS = Path('artifacts')
ARTIFACTS.mkdir(exist_ok=True)


def run():
    with sync_playwright() as p:
        browser = p.chromium.launch(channel='msedge', headless=True)
        page = browser.new_page(viewport={'width': 1536, 'height': 1100})
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.goto(BASE + '/connections')
        token = os.getenv('APP_TOKEN', '')
        if Path('.env').exists():
            for line in Path('.env').read_text(encoding='utf-8-sig').splitlines():
                if line.startswith('APP_TOKEN='):
                    token = line.split('=', 1)[1].strip().strip('\"\'')
        if token:
            page.locator('#token').fill(token)
            page.locator('#connect').click()
        expect(page.locator('#connection')).to_have_attribute('data-state', 'online')
        page.locator('#token').fill('')

        job = {'id':'browser-test','domain':'example.com','created_at':'2026-11-10T12:00:00Z','status':'completed','warnings':[],'progress':{'done':2,'total':2},'results':[
            {'hostname':'api.example.com','sources':['subfinder'],'status':'web_alive','ips':['93.184.216.34'],'http':[{'url':'https://api.example.com','status':200}],'technologies':[{'name':'nginx','evidence':'HTTP Server','confidence':'medium'}],'findings':[],'shodan':[],'screenshot':'fixture.png','screenshot_at':'2026-11-10T12:00:00Z'},
            {'hostname':'portal.example.com','sources':['crtsh'],'status':'dns_only','ips':['93.184.216.34'],'technologies':[],'findings':[],'shodan':[]}],
            'endpoints':[{'url':'https://api.example.com/v1/users?id=1','method':'GET','parameters':['id'],'sources':['katana'],'status':200,'verified':True,'change':'new'}],
            'scan_findings':[{'name':'Technology header','template_id':'recon-technology-header','url':'https://api.example.com/','severity':'info','evidence':['server: nginx']}],
            'changes':[{'hostname':'api.example.com','type':'new'}]}
        programs, schedules, checks, exports, created = [], [], [], [], []
        png = io.BytesIO()
        Image.new('RGB',(20,20),'#dddddd').save(png,format='PNG')
        today = datetime.now(timezone.utc).date()
        def route_api(route):
            path = route.request.url.split('/api/',1)[1]
            if path.startswith('dashboard'):
                days=int(parse_qs(urlsplit(route.request.url).query).get('days',['30'])[0])
                route.fulfill(json={'generated_at':datetime.now(timezone.utc).isoformat(),'days':days,'timezone':'UTC','totals':{'jobs':12,'programs':2,'domains':3,'schedules':1,'assets':156,'web_alive':92,'endpoints':428,'findings':7,'running':1,'queued':2},'asset_status':{'web_alive':92,'dns_only':34,'unresolved':18,'not_checked':12},'job_status':{'completed':9,'running':1,'queued':2},'severity':{'info':4,'low':2,'medium':1},'activity':[{'date':(today-timedelta(days=days-1-i)).isoformat(),'jobs':i%4,'new_assets':i%9} for i in range(days)],'technologies':[{'name':'Nginx','hosts':54},{'name':'Next.js','hosts':26},{'name':'Cloudflare','hosts':19},{'name':'WordPress','hosts':11}], 'recent_jobs':[{**{k:v for k,v in job.items() if k in ('id','domain','created_at','status')},'result_count':2,'endpoint_count':1}], 'services':{'worker_online':True,'screenshots':True}})
            elif path == 'config':
                route.fulfill(json={'securitytrails':False,'shodan':False,'max_hosts':2000,'tools':{n:{'installed':True,'version':'fixture'} for n in ('dnsx','httpx','katana','gau','nuclei','ffuf','ports','javascript','verify','triage','arjun','amass','puredns','dnsgen','massdns')},'screenshots':True})
            elif path == 'programs' and route.request.method == 'GET': route.fulfill(json=programs)
            elif path == 'programs' and route.request.method == 'POST':
                programs.append({**route.request.post_data_json,'id':'program-fixture'}); route.fulfill(status=201,json=programs[-1])
            elif path == 'schedules' and route.request.method == 'GET': route.fulfill(json=schedules)
            elif path == 'schedules' and route.request.method == 'POST':
                schedules.append({**route.request.post_data_json,'id':'schedule-fixture','next_run':'2026-11-11T12:00:00Z'}); route.fulfill(status=201,json=schedules[-1])
            elif path.startswith('schedules/') and route.request.method == 'DELETE': schedules.clear(); route.fulfill(status=204)
            elif path == 'jobs' and route.request.method == 'GET': route.fulfill(json=[{**{k:v for k,v in job.items() if k not in ('results','endpoints','scan_findings','changes')},'result_count':2,'endpoint_count':1}])
            elif path == 'jobs' and route.request.method == 'POST': created.append(route.request.post_data_json); route.fulfill(status=202,json=job)
            elif path.endswith('/research'):
                job['results'][0]['research']={'priority_score':25,'priority':'medium','endpoint_count':1,'head_checked':0,'route_groups':[{'route':'GET /v1/users?id=','variants':1}],'parameters':[{'name':'id','endpoints':1}],'reasons':[{'signal':'api','detail':'API/GraphQL','count':1}]}
                route.fulfill(json=job)
            elif '/burp/targets' in path: route.fulfill(body='https://api.example.com/v1/users?id=1',content_type='text/plain')
            elif '/burp/import' in path:
                job['results'][0]['hidden_parameters']=[{'tool':'param_miner_import','url':'https://api.example.com/','method':'external','parameters':['debug'],'status':'needs_verification'}]
                route.fulfill(json={'imported':1,'skipped_outside_scope_or_host':0,'duplicates':0})
            elif path.endswith('/check'): checks.append(route.request.post_data_json['hosts']); route.fulfill(status=202,json=job)
            elif '/export-fields' in path:
                query=parse_qs(urlsplit(route.request.url).query)
                dataset=query.get('dataset',['assets'])[0]
                fields={'assets':['hostname','status','ips','http','technologies','title'],'endpoints':['url','method','sources','status','parameters'],'findings':['name','url','severity','evidence'],'changes':['hostname','type']}[dataset]
                assets=[r for r in job['results'] if not query.get('host') or r['hostname']==query['host'][0]]
                route.fulfill(json={'fields':[{'key':key,'label':key} for key in fields],'statuses':[{'value':value,'label':value,'count':sum(r['status']==value for r in assets)} for value in ['web_alive','dns_only']],'total':len(assets)})
            elif '/export/' in path:
                exports.append(route.request.url)
                route.fulfill(body=b'hostname\napi.example.com',content_type='text/plain')
            elif '/screenshots/' in path: route.fulfill(body=png.getvalue(),content_type='image/png')
            else: route.fulfill(json=job)

        page.route('**/api/**',route_api)
        page.goto(BASE + '/subdomains')
        expect(page.locator('#scan')).to_be_visible()
        expect(page.locator('#connections')).not_to_be_visible()
        expect(page.locator('#history-panel')).not_to_be_visible()
        page.evaluate("localStorage.removeItem('recon-theme')")
        page.emulate_media(color_scheme='dark'); page.reload()
        expect(page.locator('html')).to_have_attribute('data-theme','dark')
        page.locator('[data-theme-choice="light"]').click(); page.reload()
        expect(page.locator('html')).to_have_attribute('data-theme','light')
        page.locator('[data-recon-preset=web]').click()
        expect(page.locator('.tool[value=javascript]')).to_be_checked()
        expect(page.locator('.tool[value=verify]')).to_be_checked()
        page.locator('[data-recon-preset=quick]').click()
        expect(page.locator('.tool[value=javascript]')).not_to_be_checked()
        expect(page.locator('.tool[value=triage]')).to_be_checked()
        page.locator('.discovery-box summary').click()
        page.locator('.discovery-tool[value=dnsgen]').check()
        expect(page.locator('.discovery-tool[value=puredns]')).to_be_checked()
        page.locator('.discovery-tool[value=puredns]').uncheck()
        expect(page.locator('.discovery-tool[value=dnsgen]')).not_to_be_checked()
        page.locator('.discovery-tool[value=dnsgen]').check()
        page.locator('#amass-source').check()
        page.locator('#max-candidates').fill('50')
        page.evaluate('document.fonts.ready')
        assert page.evaluate("document.fonts.check('300 13px \"JetBrains Mono\"', 'Tiếng Việt')")
        page.locator('#domain').fill('example.com')
        page.locator('#new-program').click()
        page.locator('#program-name').fill('Fixture bounty')
        page.locator('#program-include').fill('example.com\n*.example.com')
        page.locator('#save-program').click()
        expect(page.locator('#program-dialog')).not_to_be_visible()
        page.locator('#add-schedule').click()
        expect(page.locator('#schedule-list')).to_contain_text('example.com')
        page.locator('[data-delete-schedule]').click()
        expect(page.locator('#schedule-list')).to_contain_text('Chưa đặt lịch')
        page.screenshot(path=str(ARTIFACTS/'subdomains-page.png'),full_page=True)
        page.locator('#start-scan').click()
        expect(page).to_have_url(BASE + '/results/browser-test')
        assert created[-1]['max_candidates'] == 50
        assert set(created[-1]['discovery_tools']) == {'dnsgen','puredns'}
        assert 'amass' in created[-1]['sources']
        expect(page.locator('#scan')).not_to_be_visible()
        expect(page.locator('#rows tr')).to_have_count(2)
        expect(page.locator('.host-result').first).to_contain_text('1 endpoint')
        page.locator('.result-open').first.click()
        host_url = BASE + '/results/browser-test/subdomains/api.example.com'
        expect(page).to_have_url(host_url)
        expect(page.locator('#host-page-title')).to_have_text('api.example.com')
        expect(page.locator('#host-page-content')).to_contain_text('/v1/users?id=1')
        page.locator('#host-page-content [data-analyze-host]').click()
        expect(page.locator('.research-summary')).to_contain_text('25')
        expect(page).to_have_url(host_url)
        with page.expect_download() as burp_download:
            page.locator('#host-page-content [data-burp-export]').click()
        assert burp_download.value.suggested_filename == 'api.example.com-burp-urls.txt'
        page.locator('#host-page-content [data-burp-upload]').set_input_files({'name':'issues.xml','mimeType':'application/xml','buffer':b'<issues/>'})
        expect(page.locator('#host-page-content .hidden-param-record')).to_contain_text('debug')
        expect(page.locator('#host-page-content .burp-status')).to_contain_text('1 issue')
        page.screenshot(path=str(ARTIFACTS/'research-host.png'),full_page=True)
        table = page.locator('#host-page-content .host-endpoint-table')
        ratio = table.locator('th').first.bounding_box()['width'] / table.bounding_box()['width']
        assert .48 <= ratio <= .52, ratio
        page.locator('#host-export-format').select_option('json')
        page.locator('#host-export-dataset').select_option('endpoints')
        page.locator('#host-export').click()
        expect(page.locator('#export-dialog')).to_be_visible()
        expect(page.locator('#export-column-list input')).to_have_count(5)
        page.locator('[data-export-columns=none]').click()
        expect(page.locator('#confirm-export')).to_be_disabled()
        page.locator('#export-column-list input[value=url]').check()
        page.locator('#export-column-list input[value=method]').check()
        page.locator('#export-status-filter').select_option('web_alive')
        with page.expect_download() as host_download:
            page.locator('#confirm-export').click()
        assert host_download.value.suggested_filename == 'api.example.com-endpoints.json'
        assert 'host=api.example.com' in exports[-1] and 'dataset=endpoints' in exports[-1]
        host_query=parse_qs(urlsplit(exports[-1]).query)
        assert host_query['columns']==['url,method'] and host_query['status']==['web_alive']
        page.locator('#host-recheck').click()
        expect(page).to_have_url(host_url)
        expect(page.locator('#host-recheck')).to_be_enabled()
        page.reload()
        expect(page.locator('#host-page-content')).to_contain_text('HTTP Server')
        page.locator('#host-back').click()
        expect(page).to_have_url(BASE + '/results/browser-test')
        page.locator('.row-check').first.click()
        expect(page).to_have_url(host_url)
        page.locator('#host-back').click()
        page.locator('.pick').first.check()
        page.locator('#checkSelected').click()
        expect(page).to_have_url(host_url)
        page.locator('#host-back').click()
        page.locator('#checkAll').click()
        expect(page.locator('#checkAll')).to_be_enabled()
        assert checks == [['api.example.com'],['api.example.com'],['api.example.com'],None],checks
        page.locator('.result-open').nth(1).click()
        expect(page.locator('#host-page-title')).to_have_text('portal.example.com')
        expect(page.locator('#host-page-content')).not_to_contain_text('/v1/users?id=1')
        page.locator('#host-back').click()
        for tab,content in [('endpoints','/v1/users'),('findings','Cần xác minh'),('changes','Mới')]:
            page.locator(f'[data-tab="{tab}"]').click()
            expect(page).to_have_url(BASE + '/results/browser-test/' + tab)
            expect(page.locator('#extra-panel')).to_contain_text(content)
            page.reload()
            expect(page.locator('#extra-panel')).to_contain_text(content)
        page.locator('[data-tab="gallery"]').click()
        expect(page.locator('#extra-panel img')).to_have_js_property('naturalWidth',20)
        page.go_back()
        expect(page).to_have_url(BASE + '/results/browser-test/changes')
        page.go_forward()
        expect(page).to_have_url(BASE + '/results/browser-test/gallery')
        page.locator('[data-tab="assets"]').click()
        page.locator('#sort-status').click()
        expect(page.locator('#asset-status-heading')).to_have_attribute('aria-sort','ascending')
        page.locator('#sort-status').click()
        expect(page.locator('#asset-status-heading')).to_have_attribute('aria-sort','descending')
        expect(page.locator('#rows tr').first).to_contain_text('portal.example.com')
        page.locator('#sort-status').click()
        expect(page.locator('#asset-status-heading')).to_have_attribute('aria-sort','none')
        expect(page.locator('#rows tr').first).to_contain_text('api.example.com')
        page.locator('#asset-sort').select_option('status_desc')
        expect(page.locator('#rows tr').first).to_contain_text('portal.example.com')
        page.locator('#export-format').select_option('txt')
        page.locator('#export').click()
        expect(page.locator('#export-column-list input')).to_have_count(6)
        page.locator('[data-export-columns=basic]').click()
        page.locator('#export-status-filter').select_option('web_alive')
        expect(page.locator('#export-sort')).to_have_value('status_desc')
        page.screenshot(path=str(ARTIFACTS/'export-options.png'),full_page=True)
        page.set_viewport_size({'width':390,'height':844})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        assert page.locator('#export-dialog').evaluate('el=>el.scrollWidth<=el.clientWidth')
        page.screenshot(path=str(ARTIFACTS/'export-options-mobile.png'),full_page=True)
        page.set_viewport_size({'width':1536,'height':1100})
        with page.expect_download() as download:
            page.locator('#confirm-export').click()
        assert download.value.suggested_filename == 'example.com.txt'
        query=parse_qs(urlsplit(exports[-1]).query)
        assert query['columns']==['hostname,status'] and query['status']==['web_alive'] and query['sort']==['status_desc']
        page.screenshot(path=str(ARTIFACTS/'dashboard-results.png'),full_page=True)
        page.locator('[data-theme-choice="dark"]').click()
        page.screenshot(path=str(ARTIFACTS/'dashboard-dark.png'),full_page=True)
        page.locator('.sidebar a[href="/history"]').click()
        expect(page).to_have_url(BASE + '/history')
        expect(page.locator('#history-rows')).to_contain_text('example.com')
        expect(page.locator('#scan')).not_to_be_visible()
        page.locator('#history-search').fill('missing')
        expect(page.locator('#history-empty')).to_be_visible()
        page.locator('#history-search').fill('')
        page.locator('#history-rows a').first.click()
        expect(page).to_have_url(BASE + '/results/browser-test')
        page.locator('.sidebar a.nav[href="/home"]').click()
        expect(page).to_have_url(BASE + '/home')
        expect(page.locator('#home-assets')).to_have_text('156')
        expect(page.locator('#home-activity svg')).to_be_visible()
        expect(page.locator('#home-distribution svg')).to_be_visible()
        page.locator('#home-range').select_option('7')
        expect(page.locator('[data-point]')).to_have_count(7)
        page.locator('[data-home-series="new_assets"]').click()
        expect(page.locator('[data-home-series="new_assets"]')).to_have_attribute('aria-pressed','true')
        page.locator('[data-point]').first.focus()
        expect(page.locator('.dash-tooltip')).to_be_visible()
        page.locator('[data-home-series="jobs"]').click()
        page.locator('#home-range').select_option('30')
        expect(page.locator('[data-point]')).to_have_count(30)
        page.locator('[data-theme-choice="light"]').click()
        page.screenshot(path=str(ARTIFACTS/'home-light.png'),full_page=True)
        page.locator('[data-theme-choice="dark"]').click()
        page.screenshot(path=str(ARTIFACTS/'home-dark.png'),full_page=True)
        for width in (390,768,1024):
            page.set_viewport_size({'width':width,'height':900})
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'),width
        page.set_viewport_size({'width':390,'height':844})
        page.screenshot(path=str(ARTIFACTS/'dashboard-mobile.png'),full_page=True)
        page.screenshot(path=str(ARTIFACTS/'home-mobile.png'),full_page=True)
        page.locator('.sidebar a[href="/connections"]').click()
        expect(page.locator('#token')).to_be_visible()
        expect(page.locator('#scan')).not_to_be_visible()
        page.locator('#token').fill('fixture-token')
        page.locator('.sidebar a.nav[href="/subdomains"]').click()
        page.locator('.sidebar a[href="/connections"]').click()
        expect(page.locator('#token')).to_have_value('fixture-token')
        # Shared deep link asks for token then restores its original URL.
        auth_page = browser.new_page()
        def authenticated(route):
            if route.request.headers.get('authorization') != 'Bearer fixture-token': route.fulfill(status=401,body='Unauthorized')
            else: route_api(route)
        auth_page.route('**/api/**',authenticated)
        auth_page.goto(host_url)
        expect(auth_page.locator('[data-auth-link]')).to_be_visible()
        auth_page.locator('[data-auth-link]').click()
        expect(auth_page).to_have_url(re.compile('/connections\\?next='))
        auth_page.locator('#token').fill('fixture-token'); auth_page.locator('#connect').click()
        expect(auth_page).to_have_url(host_url)
        expect(auth_page.locator('#host-page-content')).to_contain_text('/v1/users?id=1')
        auth_page.close()
        assert not errors,errors
        browser.close()
    print('PASS: real auth/config; separate pages; per-job/host URLs; direct refresh; Back/Forward; auth return link; create/check/export; hostname isolation; history filter; themes; mobile navigation.')


if __name__ == '__main__': run()
