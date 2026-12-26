import asyncio
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from app.policy import Scope, ScopeProxy
from app.runstate import Checkpoint, PartialStage, run_batches
from app.toolrunner import VERSIONS, ToolTimeout, header_args, json_lines, run_tool
from app.advanced import arjun_parameters
from app.targets import base_url, blocked_hosts, endpoint_order, host_rank, scan_urls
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
    timeout, gap = options.get('timeout', 180), 1 / scope.rate
    checkpoint = Checkpoint(data_dir, job['id'])

    def denied():
        # Hosts the user picked by hand are always scanned.
        return blocked_hosts(job.get('results', [])) if job.get('selection') is None else set()

    async def stage(name, action, limit=None):
        """Batched stages bound each tool call themselves; pass limit for stages that run as one piece."""
        if not options.get(name):
            return
        if cancelled():
            raise asyncio.CancelledError
        # After a resume, finished stages stay and unfinished ones are replaced. Triage reads everything, so it reruns.
        if name != 'triage' and any(s['name'] == name and s['status'] == 'completed' for s in stages):
            return
        stages[:] = [s for s in stages if s['name'] != name]
        entry = {'name': name, 'status': 'running', 'started_at': now(), 'hosts': sorted(hosts), 'version': VERSIONS.get(name, 'native-v1' if name != 'screenshots' else 'playwright/chromium')}
        stages.append(entry)
        job['phase'] = name
        job['stage_progress'] = None
        save(job)
        try:
            entry['count'] = await (asyncio.wait_for(action(), max(timeout + 20, limit)) if limit else action())
            entry['status'] = 'completed'
        except asyncio.CancelledError:
            entry['status'] = 'cancelled'
            raise
        except PartialStage as exc:
            entry['status'], entry['count'], entry['error'] = 'partial', exc.count, str(exc)
            job['warnings'].append(f'{name}: {exc}')
        except Exception as exc:
            entry['status'] = 'failed'
            entry['error'] = 'Hết thời gian của bước; có thể tăng timeout' if isinstance(exc, TimeoutError) else str(exc)[:300] if isinstance(exc, (RuntimeError, ValueError)) else type(exc).__name__
            job['warnings'].append(f'{name}: {entry["error"]}')
        finally:
            entry['finished_at'] = now()
            job['stage_progress'] = None
            save(job)

    async def batches(name, items, size, action, enough=None):
        entry = stages[-1]

        def progress(done, total):
            entry['progress'] = {'done': done, 'total': total}
            job['stage_progress'] = {'name': name, 'done': done, 'total': total, 'started_at': entry['started_at'], 'offset': job['stage_progress']['offset'] if job['stage_progress'] else done}
            save(job)
        return await run_batches(name, items, size, action, checkpoint, progress, cancelled, enough)

    async def tool(apply, *args, **kwargs):
        """Apply the output of a tool call, including what it printed before a timeout."""
        try:
            output = await run_tool(*args, **kwargs)
        except ToolTimeout as exc:
            apply(exc.output)
            raise
        return apply(output)

    by_host = {row['hostname']: row for row in selected}

    def has_dns(host):
        row = by_host[host]
        record = row.get('dnsx') or {}
        return row['status'] != 'unresolved' or bool(record.get('a') or record.get('aaaa'))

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
        args = ['-silent', '-json', '-a', '-aaaa', '-cname', '-resp', '-t', '1', '-rl', str(scope.rate), '-duc']

        def budget(names):
            # Worst case: three record types, each retried against a silent resolver.
            return max(timeout, len(names) * 3 * (gap + 6))

        wildcard_ips = set()
        if random_hosts:
            try:
                output = await run_tool('dnsx', args, stdin='\n'.join(random_hosts), timeout=budget(random_hosts), cwd=work)
                for record in json_lines(output):
                    if record.get('host') in random_hosts:
                        wildcard_ips.update(record.get('a', []) + record.get('aaaa', []))
            except (RuntimeError, TimeoutError):
                job['warnings'].append('dnsx: không kiểm tra được wildcard DNS.')

        def apply(output):
            count = 0
            for record in json_lines(output):
                row = by_host.get(record.get('host'))
                if row:
                    row['dnsx'] = {key: record.get(key, []) for key in ('a', 'aaaa', 'cname')}
                    row['wildcard_candidate'] = bool(set(record.get('a', []) + record.get('aaaa', [])) & wildcard_ips)
                    count += 1
            return count

        return await batches('dnsx', sorted(hosts), max(50, min(250, scope.rate * 25)), lambda names: tool(apply, 'dnsx', args, stdin='\n'.join(names), timeout=budget(names), cwd=work))

    await stage('dnsx', dns_stage)
    await stage('ports', lambda: tcp_ports(sorted((r for r in selected if r['hostname'] not in denied()), key=host_rank), scope, cap, cancelled), limit=min(cap, 100, len(selected)) * (10 + len(scope.ports) * (gap + 3)))

    async with ScopeProxy(scope, hosts) as proxy:
        async def http_stage():
            if not hosts:
                return 0
            def command(targets):
                return ['-l', targets, '-p', ','.join(map(str, scope.ports)), '-silent', '-json', '-sc', '-title', '-td', '-location', '-cl', '-ct', '-ip', '-cname', '-cdn', '-hash', 'sha256', '-t', '1', '-rl', scope.rate, '-timeout', '10', '-retries', '0', '-proxy', proxy.url, '-duc', *header_args(scope)]

            def apply(output):
                return sum(record(item) for item in json_lines(output))

            async def probe(names):
                targets = work / 'hosts.txt'
                targets.write_text('\n'.join(names) + '\n', encoding='utf-8')
                # Worst case: every port times out over both HTTPS and HTTP.
                return await tool(apply, 'httpx', command(targets), timeout=max(timeout, len(names) * len(scope.ports) * 22 + 30), cwd=work)

            def record(item):
                url = scope.url(item.get('url', ''))
                if not url or urlsplit(url).hostname not in by_host:
                    return 0
                row = by_host[urlsplit(url).hostname]
                summary = {key: item.get(key) for key in ('url', 'title', 'status_code', 'webserver', 'content_type', 'content_length', 'location', 'tech', 'cdn_name', 'hash', 'timestamp')}
                summary['url'] = url
                row.setdefault('httpx', [])
                row['httpx'] = [r for r in row['httpx'] if base_url(r.get('url') or '') != base_url(url)] + [summary]
                row['title'] = item.get('title', '')
                for tech in item.get('tech') or []:
                    if tech not in {r['name'] for r in row.get('technologies', [])}:
                        row.setdefault('technologies', []).append({'name': tech, 'evidence': 'httpx/Wappalyzer', 'confidence': 'medium'})
                if item.get('status_code'):
                    row['status'] = 'web_alive'
                    row['http'] = [r for r in row.get('http', []) if base_url(r['url']) != base_url(url)] + [{'url': url, 'status': item['status_code'], 'redirect': item.get('location', '')}]
                return 1

            reachable = [host for host in sorted(hosts) if has_dns(host)]
            if len(reachable) < len(hosts):
                stages[-1]['details'] = {'skipped_without_dns': len(hosts) - len(reachable)}
            return await batches('httpx', reachable, max(10, min(50, scope.rate * 5)), probe)

        await stage('httpx', http_stage)
        blocked = denied()
        active = hosts - blocked
        urls = scan_urls([row for row in selected if row['hostname'] in hosts], scope, cap, blocked)
        url_file = work / 'urls.txt'

        def collector(name, targets, parse):
            """Merge endpoints as each target finishes and stop once the per-stage limit is reached."""
            finished, found = checkpoint.get(name)
            waiting = sum(target not in finished for target in targets)

            def apply(output):
                nonlocal found, waiting
                incoming = sorted(merge_endpoints([], [r for r in parse(output) if r and r['hostname'] in hosts]), key=endpoint_order)
                # Share what is left between the waiting targets, so the first big site cannot use it all.
                left = max(0, cap - found)
                kept = incoming[:min(left, max(10, -(-left // max(1, waiting))))]
                waiting -= 1
                note = f'{name}: chỉ giữ một phần endpoint do giới hạn {cap} URL/bước.'
                if len(kept) < len(incoming) and note not in job['warnings']:
                    job['warnings'].append(note)
                job['endpoints'] = merge_endpoints(job['endpoints'], kept)
                found += len(kept)
                return len(kept)
            return apply, lambda: found >= cap

        async def archive_stage():
            # gau is passive: never request the historical URLs during this stage.
            # Archives do not involve the target, so blocked hosts are still worth asking about, after the others.
            ordered = sorted(hosts, key=lambda host: (not has_dns(host), host in blocked, host_rank(by_host[host])))[:min(cap, 30)]
            apply, enough = collector('gau', ordered, lambda output: [endpoint(line, 'gau', scope) for line in output.splitlines()])
            return await batches('gau', ordered, 1, lambda names: tool(apply, 'gau', ['--providers', 'wayback,commoncrawl', '--threads', '1', '--timeout', '15', '--retries', '1', names[0]], timeout=min(timeout, 90), cwd=work), enough)

        await stage('gau', archive_stage)

        async def crawl_stage():
            if not urls:
                return 0
            seconds = min(timeout, 60)

            def parse(output):
                for item in json_lines(output):
                    request, response = item.get('request', {}), item.get('response', {})
                    yield endpoint(request.get('endpoint', ''), 'katana', scope, request.get('method', 'GET'), response.get('status_code'))
            apply, enough = collector('katana', urls, parse)

            async def crawl(batch):
                url_file.write_text('\n'.join(batch), encoding='utf-8')
                return await tool(apply, 'katana', ['-list', url_file, '-silent', '-jsonl', '-d', options.get('depth', 2), '-jc', '-cs', scope.regex(), '-dr', '-c', '1', '-p', '1', '-rl', scope.rate, '-ct', f'{seconds}s', '-timeout', '10', '-retry', '0', '-proxy', proxy.url, '-duc', *header_args(scope)], timeout=seconds + 30, cwd=work)
            return await batches('katana', urls, 1, crawl, enough)

        await stage('katana', crawl_stage)

        async def javascript_stage():
            incoming, details = await javascript_recon(urls, job['endpoints'], scope, active, proxy.url, cap, cancelled)
            job['endpoints'] = merge_endpoints(job['endpoints'], incoming)
            stages[-1]['details'] = details
            return len(incoming)

        await stage('javascript', javascript_stage, limit=min(cap, 50) * (gap + 13))

        pictured = [by_host[host] for host in dict.fromkeys(urlsplit(url).hostname for url in urls)][:min(cap, 50)]

        async def screenshots():
            if os.getenv('BROWSER_URL'):
                import aiohttp
                count = 0
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=40)) as client:
                    for row in pictured:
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
                    for row in pictured:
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

        await stage('screenshots', screenshots, limit=max(1, len(pictured)) * 42)

        async def nuclei_stage():
            if not urls:
                return 0
            templates = ['technology.yaml'] if options.get('nuclei_profile') == 'technology' else ['technology.yaml', 'exposures.yaml']
            args = ['-l', url_file, '-silent', '-jsonl', '-duc', '-ni', '-dr', '-rl', scope.rate, '-c', '1', '-bs', '1', '-timeout', '10', '-retries', '0', '-proxy', proxy.url, *header_args(scope)]
            for name in templates:
                args += ['-t', ROOT / 'templates' / name]
            fresh = not checkpoint.get('nuclei')[0]
            if fresh:
                job['scan_findings'] = [f for f in job['scan_findings'] if f.get('tool') != 'nuclei' or urlsplit(f.get('url', '')).hostname not in hosts]

            def apply(output):
                known = {(f.get('template_id'), f.get('url')) for f in job['scan_findings']}
                before = len(job['scan_findings'])
                for item in json_lines(output):
                    matched = scope.url(item.get('matched-at', ''))
                    if matched and urlsplit(matched).hostname in hosts and (item.get('template-id'), matched) not in known and len(job['scan_findings']) < MAX_ENDPOINTS:
                        job['scan_findings'].append({'tool': 'nuclei', 'template_id': item.get('template-id'), 'url': matched, 'name': item.get('info', {}).get('name'), 'severity': item.get('info', {}).get('severity'), 'evidence': item.get('extracted-results', []), 'matcher': item.get('matcher-name'), 'status': 'needs_verification', 'template_version': 'recon-curated-v1', 'detected_at': now()})
                return len(job['scan_findings']) - before

            async def scan(batch):
                url_file.write_text('\n'.join(batch), encoding='utf-8')
                return await tool(apply, 'nuclei', args, timeout=max(timeout, len(batch) * len(templates) * (gap + 11) + 30), cwd=work)
            return await batches('nuclei', urls, 20, scan)

        await stage('nuclei', nuclei_stage)

        async def fuzz_stage():
            output_file = work / 'ffuf.json'

            async def fuzz(batch):
                output_file.unlink(missing_ok=True)
                args = ['-u', batch[0].rstrip('/') + '/FUZZ', '-w', ROOT / 'wordlists/paths.txt', '-s', '-ac', '-noninteractive', '-rate', scope.rate, '-t', '1', '-timeout', '10', '-maxtime', '60', '-mc', '200,204,301,302,307,401,403,405', '-x', proxy.url, '-of', 'json', '-o', output_file, *header_args(scope)]
                await run_tool('ffuf', args, timeout=75, cwd=work)
                if output_file.stat().st_size > 12 * 1024 * 1024:
                    raise RuntimeError('ffuf: output vượt 12 MiB')
                data = json.loads(output_file.read_text())
                incoming = [endpoint(item.get('url', ''), 'ffuf', scope, status=item.get('status')) for item in data.get('results', [])]
                job['endpoints'] = merge_endpoints(job['endpoints'], incoming[:cap])
                return len([r for r in incoming if r])
            return await batches('ffuf', urls[:min(cap, 20)], 1, fuzz)

        await stage('ffuf', fuzz_stage)

        async def verify_stage():
            count, skipped = await verify_endpoints(job['endpoints'], scope, active, proxy.url, cap, cancelled)
            stages[-1]['details'] = {'head_requests': count, 'skipped_method_or_action': skipped, 'note': 'HEAD only; redirects are not followed; no GET fallback.'}
            return count

        await stage('verify', verify_stage, limit=cap * (gap + 11))

        async def arjun_stage():
            count, details = await arjun_parameters(job, urls, scope, active, proxy.url, work, cap, options.get('timeout', 180), cancelled)
            stages[-1]['details'] = details
            return count

        await stage('arjun', arjun_stage, limit=min(cap, 3) * (timeout + 10))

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
