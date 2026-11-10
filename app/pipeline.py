import asyncio
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from app.policy import Scope, ScopeProxy
from app.toolrunner import VERSIONS, header_args, json_lines, run_tool
from app.advanced import arjun_parameters
from app.research import tcp_ports, javascript_recon, verify_endpoints, triage

ROOT = Path(__file__).parent
MAX_ENDPOINTS = 3000


def now():
    return datetime.now(timezone.utc).isoformat()


def endpoint(value, source, scope, method='GET', status=None):
    url = scope.url(value)
    if not url:
        return None
    parts = urlsplit(url)
    return {'url': url, 'hostname': parts.hostname, 'method': method, 'parameters': sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}), 'sources': [source], 'status': status, 'verified': status is not None, 'discovered_at': now()}


def merge_endpoints(existing, incoming):
    by_key = {(r['method'], r['url']): r for r in existing}
    for row in incoming:
        if not row:
            continue
        key = (row['method'], row['url'])
        if key not in by_key and len(by_key) >= MAX_ENDPOINTS:
            continue
        if key in by_key:
            old = by_key[key]
            row['sources'] = sorted(set(old['sources'] + row['sources']))
            if not row['verified'] and old['verified']:
                row['verified'], row['status'] = True, old['status']
            row['parameters'] = sorted(set(old.get('parameters', [])) | set(row.get('parameters', [])))
            for field in ('verification', 'evidence_url', 'route_group', 'tags'):
                if field not in row and field in old:
                    row[field] = old[field]
        by_key[key] = row
    return list(by_key.values())


async def run_pipeline(job, selected, save, data_dir, cancelled):
    options = job.get('options', {})
    scope = Scope(job['scope'])
    hosts = {row['hostname'] for row in selected if scope.allows_host(row['hostname']) and row['status'] != 'blocked_private_ip'}
    work = (Path(data_dir) / 'runs' / job['id']).resolve()
    work.mkdir(parents=True, exist_ok=True)
    stages = job.setdefault('stages', [])
    job.setdefault('endpoints', [])
    job.setdefault('scan_findings', [])
    cap = options.get('max_urls', 300)

    async def stage(name, action):
        if not options.get(name):
            return
        if cancelled():
            raise asyncio.CancelledError
        entry = {'name': name, 'status': 'running', 'started_at': now(), 'hosts': sorted(hosts), 'version': VERSIONS.get(name, 'native-v1' if name != 'screenshots' else 'playwright/chromium')}
        stages.append(entry)
        job['phase'] = name
        save(job)
        try:
            entry['count'] = await asyncio.wait_for(action(), options.get('timeout', 180) + 20)
            entry['status'] = 'completed'
        except asyncio.CancelledError:
            entry['status'] = 'cancelled'
            raise
        except Exception as exc:
            entry['status'] = 'failed'
            entry['error'] = 'Hết thời gian của bước; có thể tăng timeout' if isinstance(exc, TimeoutError) else str(exc)[:300] if isinstance(exc, (RuntimeError, ValueError)) else type(exc).__name__
            job['warnings'].append(f'{name}: {entry["error"]}')
        finally:
            entry['finished_at'] = now()
            save(job)

    targets = work / 'hosts.txt'
    targets.write_text('\n'.join(sorted(hosts)) + '\n', encoding='utf-8')

    async def dns_stage():
        if not hosts:
            return 0
        random_hosts = []
        for pattern in scope.include:
            if pattern.startswith('*.'):
                for _ in range(2):
                    candidate = uuid.uuid4().hex[:16] + '.' + pattern[2:]
                    if scope.allows_host(candidate):
                        random_hosts.append(candidate)
        # Query modes A/AAAA/CNAME are independent of dnsx's wildcard-filter mode.
        output = await run_tool('dnsx', ['-silent', '-json', '-a', '-aaaa', '-cname', '-resp', '-t', '1', '-rl', str(scope.rate), '-duc'], stdin='\n'.join(sorted(hosts) + random_hosts), timeout=options.get('timeout', 180), cwd=work)
        records = {r.get('host'): r for r in json_lines(output)}
        wildcard_ips = {ip for h in random_hosts for ip in records.get(h, {}).get('a', []) + records.get(h, {}).get('aaaa', [])}
        for row in selected:
            record = records.get(row['hostname'])
            if record:
                row['dnsx'] = {key: record.get(key, []) for key in ('a', 'aaaa', 'cname')}
                row['wildcard_candidate'] = bool(set(record.get('a', []) + record.get('aaaa', [])) & wildcard_ips)
        return len(records)

    await stage('dnsx', dns_stage)
    await stage('ports', lambda: tcp_ports(selected, scope, cap, cancelled))

    async with ScopeProxy(scope, hosts) as proxy:
        async def http_stage():
            if not hosts:
                return 0
            output = await run_tool('httpx', ['-l', targets, '-p', ','.join(map(str, scope.ports)), '-silent', '-json', '-sc', '-title', '-td', '-location', '-cl', '-ct', '-ip', '-cname', '-cdn', '-hash', 'sha256', '-t', '1', '-rl', scope.rate, '-timeout', '10', '-retries', '0', '-proxy', proxy.url, '-duc', *header_args(scope)], timeout=options.get('timeout', 180), cwd=work)
            count = 0
            by_host = {r['hostname']: r for r in selected}
            for item in json_lines(output):
                url = scope.url(item.get('url', ''))
                if not url or urlsplit(url).hostname not in by_host:
                    continue
                row = by_host[urlsplit(url).hostname]
                summary = {key: item.get(key) for key in ('url', 'title', 'status_code', 'webserver', 'content_type', 'content_length', 'location', 'tech', 'cdn_name', 'hash', 'timestamp')}
                summary['url'] = url
                row.setdefault('httpx', [])
                row['httpx'] = [r for r in row['httpx'] if r.get('url') != url] + [summary]
                row['title'] = item.get('title', '')
                for tech in item.get('tech') or []:
                    if tech not in {r['name'] for r in row.get('technologies', [])}:
                        row.setdefault('technologies', []).append({'name': tech, 'evidence': 'httpx/Wappalyzer', 'confidence': 'medium'})
                if item.get('status_code'):
                    row['status'] = 'web_alive'
                    row['http'] = [r for r in row.get('http', []) if r['url'] != url] + [{'url': url, 'status': item['status_code'], 'redirect': item.get('location', '')}]
                count += 1
            return count

        await stage('httpx', http_stage)
        urls = []
        for row in selected:
            for response in row.get('http', []):
                url = scope.url(response['url'])
                if url and url not in urls:
                    urls.append(url)
        urls = urls[:cap]
        url_file = work / 'urls.txt'
        url_file.write_text('\n'.join(urls), encoding='utf-8')

        async def archive_stage():
            incoming = []
            # gau is passive: never request the historical URLs during this stage.
            for host in sorted(hosts)[:min(cap, 30)]:
                output = await run_tool('gau', ['--providers', 'wayback,commoncrawl', '--threads', '1', '--timeout', '15', '--retries', '1', host], timeout=options.get('timeout', 180), cwd=work)
                incoming.extend(endpoint(line, 'gau', scope) for line in output.splitlines())
                if len(incoming) >= cap:
                    break
            incoming = [r for r in incoming if r and r['hostname'] in hosts][:cap]
            job['endpoints'] = merge_endpoints(job['endpoints'], incoming)
            return len(incoming)

        await stage('gau', archive_stage)

        async def crawl_stage():
            if not urls:
                return 0
            output = await run_tool('katana', ['-list', url_file, '-silent', '-jsonl', '-d', options.get('depth', 2), '-jc', '-cs', scope.regex(), '-dr', '-c', '1', '-p', '1', '-rl', scope.rate, '-ct', f'{options.get("timeout", 180)}s', '-timeout', '10', '-retry', '0', '-proxy', proxy.url, '-duc', *header_args(scope)], timeout=options.get('timeout', 180) + 15, cwd=work)
            incoming = []
            for item in json_lines(output):
                request, response = item.get('request', {}), item.get('response', {})
                row = endpoint(request.get('endpoint', ''), 'katana', scope, request.get('method', 'GET'), response.get('status_code'))
                if row and row['hostname'] in hosts:
                    incoming.append(row)
            job['endpoints'] = merge_endpoints(job['endpoints'], incoming[:cap])
            if len(incoming) > cap:
                job['warnings'].append(f'Katana: giữ {cap}/{len(incoming)} endpoint do giới hạn URL/bước.')
            return len(incoming[:cap])

        await stage('katana', crawl_stage)

        async def javascript_stage():
            incoming, details = await javascript_recon(urls, job['endpoints'], scope, hosts, proxy.url, cap, cancelled)
            job['endpoints'] = merge_endpoints(job['endpoints'], incoming)
            stages[-1]['details'] = details
            return len(incoming)

        await stage('javascript', javascript_stage)

        async def screenshots():
            if os.getenv('BROWSER_URL'):
                import aiohttp
                count = 0
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=40)) as client:
                    for row in selected[:min(cap, 50)]:
                        url = next((u for u in urls if urlsplit(u).hostname == row['hostname']), None)
                        if not url:
                            continue
                        config = {**scope.config, 'name': scope.config.get('name', job['domain'])}
                        try:
                            async with client.post(os.environ['BROWSER_URL'].rstrip('/') + '/capture', json={'url': url, 'scope': config, 'hosts': sorted(hosts)}, headers={'X-Browser-Token': os.getenv('BROWSER_TOKEN', 'recon-internal')}) as response:
                                if response.status != 200:
                                    raise RuntimeError(f'Browser HTTP {response.status}')
                                content = await response.content.read(5 * 1024 * 1024 + 1)
                                if len(content) > 5 * 1024 * 1024 or not content.startswith(b'\x89PNG'):
                                    raise RuntimeError('Invalid screenshot')
                            name = hashlib.sha256(row['hostname'].encode()).hexdigest()[:20] + '.png'
                            (work / name).write_bytes(content)
                            row['screenshot'], row['screenshot_at'] = name, now()
                            count += 1
                            save(job)
                        except Exception as exc:
                            row.setdefault('errors', []).append(f'Screenshot: {type(exc).__name__}')
                if urls and not count:
                    raise RuntimeError('Browser không chụp được ảnh; xem lỗi từng hostname')
                return count
            from playwright.async_api import async_playwright
            count = 0
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH') or None, headless=True, proxy={'server': proxy.url}, args=['--disable-quic', '--disable-background-networking'])
                try:
                    for row in selected[:min(cap, 50)]:
                        url = next((u for u in urls if urlsplit(u).hostname == row['hostname']), None)
                        if not url:
                            continue
                        context = await browser.new_context(viewport={'width': 1366, 'height': 900}, service_workers='block', accept_downloads=False, extra_http_headers=scope.headers)
                        page = await context.new_page()
                        await context.route('**/*', lambda route: route.continue_() if scope.url(route.request.url) and urlsplit(route.request.url).hostname in hosts and route.request.method in ('GET', 'HEAD', 'OPTIONS') else route.abort())
                        await page.route_web_socket('**/*', lambda ws: ws.close())
                        try:
                            await page.goto(url, wait_until='domcontentloaded', timeout=18000)
                            await asyncio.sleep(1 / scope.rate)
                            name = hashlib.sha256(row['hostname'].encode()).hexdigest()[:20] + '.png'
                            await page.screenshot(path=str(work / name), full_page=False, timeout=10000)
                            row['screenshot'] = name
                            row['screenshot_at'] = now()
                            count += 1
                            save(job)
                        except Exception as exc:
                            row.setdefault('errors', []).append(f'Screenshot: {type(exc).__name__}')
                        finally:
                            await context.close()
                finally:
                    await browser.close()
            return count

        await stage('screenshots', screenshots)

        async def nuclei_stage():
            if not urls:
                return 0
            templates = ['technology.yaml'] if options.get('nuclei_profile') == 'technology' else ['technology.yaml', 'exposures.yaml']
            args = ['-l', url_file, '-silent', '-jsonl', '-duc', '-ni', '-dr', '-rl', scope.rate, '-c', '1', '-bs', '1', '-timeout', '10', '-retries', '0', '-proxy', proxy.url, *header_args(scope)]
            for name in templates:
                args += ['-t', ROOT / 'templates' / name]
            output = await run_tool('nuclei', args, timeout=options.get('timeout', 180), cwd=work)
            findings = []
            for item in json_lines(output):
                matched = scope.url(item.get('matched-at', ''))
                if matched and urlsplit(matched).hostname in hosts:
                    findings.append({'tool': 'nuclei', 'template_id': item.get('template-id'), 'url': matched, 'name': item.get('info', {}).get('name'), 'severity': item.get('info', {}).get('severity'), 'evidence': item.get('extracted-results', []), 'matcher': item.get('matcher-name'), 'status': 'needs_verification', 'template_version': 'recon-curated-v1', 'detected_at': now()})
            job['scan_findings'] = [f for f in job['scan_findings'] if f.get('tool') != 'nuclei' or urlsplit(f.get('url', '')).hostname not in hosts] + findings[:cap]
            return len(findings[:cap])

        await stage('nuclei', nuclei_stage)

        async def fuzz_stage():
            count = 0
            for url in urls[:min(cap, 20)]:
                output_file = work / 'ffuf.json'
                args = ['-u', url.rstrip('/') + '/FUZZ', '-w', ROOT / 'wordlists/paths.txt', '-s', '-ac', '-noninteractive', '-rate', scope.rate, '-t', '1', '-timeout', '10', '-maxtime', '60', '-mc', '200,204,301,302,307,401,403,405', '-x', proxy.url, '-of', 'json', '-o', output_file, *header_args(scope)]
                await run_tool('ffuf', args, timeout=75, cwd=work)
                if output_file.stat().st_size > 12 * 1024 * 1024:
                    raise RuntimeError('ffuf: output vượt 12 MiB')
                data = json.loads(output_file.read_text())
                incoming = [endpoint(item.get('url', ''), 'ffuf', scope, status=item.get('status')) for item in data.get('results', [])]
                job['endpoints'] = merge_endpoints(job['endpoints'], incoming[:cap])
                count += len([r for r in incoming if r])
            return count

        await stage('ffuf', fuzz_stage)

        async def verify_stage():
            count, skipped = await verify_endpoints(job['endpoints'], scope, hosts, proxy.url, cap, cancelled)
            stages[-1]['details'] = {'head_requests': count, 'skipped_method_or_action': skipped, 'note': 'HEAD only; redirects are not followed; no GET fallback.'}
            return count

        await stage('verify', verify_stage)

        async def arjun_stage():
            count, details = await arjun_parameters(job, urls, scope, hosts, proxy.url, work, cap, options.get('timeout', 180), cancelled)
            stages[-1]['details'] = details
            return count

        await stage('arjun', arjun_stage)

        async def triage_stage():
            return triage(job, selected)

        await stage('triage', triage_stage)
        if proxy.blocked:
            job['warnings'].append(f'Kết nối bị chặn hoặc thất bại qua scope proxy: {proxy.blocked}')
    if len(job['endpoints']) >= MAX_ENDPOINTS:
        job['warnings'].append(f'Đã chạm giới hạn {MAX_ENDPOINTS} endpoint.')


def compare(job, previous):
    old = {r['hostname']: r for r in (previous or {}).get('results', [])}
    changes = []
    for row in job['results']:
        prior = old.pop(row['hostname'], None)
        row['first_seen'] = (prior.get('first_seen') or previous['created_at']) if prior else job['created_at']
        row['last_seen'] = job['created_at']
        if not prior:
            row['change'] = 'new'
            changes.append({'hostname': row['hostname'], 'type': 'new'})
        else:
            changed = [key for key in ('status', 'ips', 'title') if prior.get(key) != row.get(key)]
            before_tech = sorted(t['name'] for t in prior.get('technologies', []))
            after_tech = sorted(t['name'] for t in row.get('technologies', []))
            if before_tech != after_tech:
                changed.append('technologies')
            row['change'] = 'changed' if changed else 'unchanged'
            if changed:
                changes.append({'hostname': row['hostname'], 'type': 'changed', 'fields': changed, 'before': {k: prior.get(k) for k in changed}, 'after': {k: row.get(k) for k in changed}})
    for host in old:
        changes.append({'hostname': host, 'type': 'not_seen', 'note': 'Không thấy trong phiên này; chưa kết luận tài sản đã bị gỡ.'})
    previous_endpoints = {r['url'] for r in (previous or {}).get('endpoints', [])}
    for row in job.get('endpoints', []):
        row['change'] = 'unchanged' if row['url'] in previous_endpoints else 'new'
    job['changes'] = changes
    job['baseline_id'] = (previous or {}).get('id')
