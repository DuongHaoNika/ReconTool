"""Pinned upstream discovery tools and bounded GET parameter discovery."""
import asyncio
import json
import math
import re
from pathlib import Path
from urllib.parse import urlsplit

from app.policy import Scope
from app.research import SENSITIVE_ACTION, utcnow
from app.scanner import MAX_HOSTS, hostname, in_scope
from app.toolrunner import LIMIT, VERSIONS, run_tool

ROOT = Path(__file__).parent.resolve()


def lines(path):
    if not path.exists():
        return []
    if path.stat().st_size > LIMIT:
        raise RuntimeError('Tool output exceeds 12 MiB')
    return path.read_text(encoding='utf-8', errors='replace').splitlines()


def allowed_names(values, domain, scope):
    result = set()
    for value in values:
        try:
            host = hostname(value)
            if in_scope(host, domain) and scope.allows_host(host):
                result.add(host)
        except (ValueError, UnicodeError):
            pass
    return sorted(result)


async def asset_discovery(job, request, save, data_dir, cancelled):
    scope = Scope(job['scope'])
    work = (Path(data_dir) / 'runs' / job['id'] / 'discovery').resolve()
    work.mkdir(parents=True, exist_ok=True)
    selected = request.discovery_tools
    cap = request.max_candidates
    stages = job.setdefault('stages', [])
    by_host = {row['hostname']: row for row in job['results']}

    def add(names, source):
        for host in allowed_names(names, job['domain'], scope):
            if host not in by_host and len(by_host) >= MAX_HOSTS:
                continue
            row = by_host.setdefault(host, {'hostname': host, 'status': 'not_checked', 'sources': []})
            row['sources'] = sorted(set(row['sources']) | {source})
        job['results'] = sorted(by_host.values(), key=lambda r: r['hostname'])

    async def stage(name, action):
        if cancelled():
            raise asyncio.CancelledError
        entry = {'name': name, 'status': 'running', 'started_at': utcnow(), 'version': VERSIONS[name], 'details': {}}
        stages.append(entry)
        job['phase'] = name
        save(job)
        try:
            entry['count'] = await action(entry['details'])
            entry['status'] = 'completed'
        except asyncio.CancelledError:
            entry['status'] = 'cancelled'
            raise
        except Exception as exc:
            entry['status'] = 'failed'
            entry['error'] = 'Stage timed out; retained available output' if isinstance(exc, TimeoutError) else str(exc)[:300] if isinstance(exc, (RuntimeError, ValueError)) else type(exc).__name__
            job['warnings'].append(name + ': ' + entry['error'])
        finally:
            entry['finished_at'] = utcnow()
            save(job)

    async def amass(details):
        output = work / 'amass.txt'
        # amass stops itself at -timeout and then writes its results; killing it at the same second always lost that race.
        output.unlink(missing_ok=True)
        try:
            await run_tool('amass', ['enum', '-passive', '-d', job['domain'], '-nocolor', '-rf', ROOT / 'wordlists/resolvers.txt', '-trf', ROOT / 'wordlists/resolvers.txt', '-rqps', scope.rate, '-trqps', scope.rate, '-dns-qps', scope.rate, '-timeout', max(1, math.floor(request.timeout / 60)), '-dir', work / 'amass-db', '-o', output], timeout=request.timeout + 60, cwd=work)
        finally:
            tokens = re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+[A-Za-z]{2,63}\b', '\n'.join(lines(output)))
            names = allowed_names(tokens, job['domain'], scope)
            add(names, 'amass')
            details.update({'mode': 'passive', 'accepted': len(names), 'retained_limit': MAX_HOSTS, 'dns_rate': scope.rate, 'resolvers': lines(ROOT / 'wordlists/resolvers.txt')})
        return len(names)

    if 'amass' in request.sources:
        await stage('amass', amass)
    if 'puredns' not in selected:
        return

    seeds = allowed_names(by_host, job['domain'], scope)
    generated = set()
    candidates = set(seeds[:cap])
    for word in lines(ROOT / 'wordlists/subdomains.txt'):
        if len(candidates) >= cap:
            break
        candidates.update(allowed_names([word + '.' + job['domain']], job['domain'], scope))

    async def dnsgen(details):
        seed_file = work / 'dnsgen-seeds.txt'
        seed_file.write_text('\n'.join(seeds[:30]) + '\n', encoding='utf-8')
        output = await run_tool('dnsgen', ['-w', ROOT / 'wordlists/subdomains.txt', seed_file], timeout=request.timeout, cwd=work)
        valid = allowed_names(output.splitlines(), job['domain'], scope)
        generated.update(valid[:cap])
        # Keep half the budget for permutations when the base wordlist fills it.
        combined = list(dict.fromkeys(seeds[:max(1, cap // 4)] + valid[:max(1, cap // 2)] + sorted(candidates)))[:cap]
        candidates.clear()
        candidates.update(combined)
        details.update({'seeds': min(len(seeds), 30), 'generated': len(valid), 'candidates_retained': len(candidates), 'limit': cap, 'mode': 'offline permutations'})
        return len(valid)

    if 'dnsgen' in selected:
        await stage('dnsgen', dnsgen)

    async def puredns(details):
        candidate_file = work / 'candidates.txt'
        candidate_file.write_text('\n'.join(sorted(candidates)[:cap]) + '\n', encoding='utf-8')
        output, wildcards = work / 'resolved.txt', work / 'wildcards.txt'
        output.unlink(missing_ok=True)
        wildcards.unlink(missing_ok=True)
        details.update({'candidates': len(candidates), 'limit': cap, 'dns_rate': scope.rate, 'resolvers': ['1.1.1.1', '8.8.8.8']})
        if not candidates:
            return 0
        try:
            await run_tool('puredns', ['resolve', candidate_file, '--resolvers', ROOT / 'wordlists/resolvers.txt', '--resolvers-trusted', ROOT / 'wordlists/resolvers.txt', '--rate-limit', scope.rate, '--rate-limit-trusted', scope.rate, '--threads', '1', '--wildcard-tests', '2', '--write', output, '--write-wildcards', wildcards], timeout=max(request.timeout, len(candidates) * 3 / scope.rate + 60), cwd=work)
        finally:
            resolved = sorted(set(allowed_names(lines(output), job['domain'], scope)) & candidates)
            add(resolved, 'puredns')
            add(set(resolved) & generated, 'dnsgen')
            for host in resolved:
                by_host[host]['puredns'] = {'resolved': True, 'checked_at': utcnow(), 'wildcard_filtered': True}
            details.update({'resolved': len(resolved), 'wildcard_roots': lines(wildcards)[:100]})
        return len(resolved)

    await stage('puredns', puredns)


async def arjun_parameters(job, urls, scope, hosts, proxy, work, cap, timeout, cancelled):
    eligible = []
    # Prefer GET endpoints already observed; test one URL per origin/path.
    candidates = [r['url'] for r in job.get('endpoints', []) if r.get('method', 'GET') == 'GET' and (r.get('verified') or (r.get('verification') or {}).get('state') == 'responded')] + urls
    keys = set()
    for raw in candidates:
        url = scope.url(raw)
        if not url:
            continue
        part = urlsplit(url)
        key = (part.scheme, part.netloc, part.path)
        if part.hostname not in hosts or key in keys or SENSITIVE_ACTION.search(part.path) or part.path.endswith(('.js', '.css', '.png', '.jpg', '.svg', '.woff', '.pdf')):
            continue
        keys.add(key)
        eligible.append(url)
    count, details = 0, []
    for index, url in enumerate(eligible[:min(cap, 3)]):
        if cancelled():
            raise asyncio.CancelledError
        run_dir = Path(work) / f'arjun-{index}'
        run_dir.mkdir(exist_ok=True)
        output = run_dir / 'result.json'
        output.unlink(missing_ok=True)
        args = ['-u', url, '-m', 'GET', '-t', '1', '-d', str(1 / scope.rate), '--rate-limit', scope.rate, '-T', '10', '-c', '20', '-w', ROOT / 'wordlists/parameters.txt', '--disable-redirects', '-oJ', output]
        if scope.headers:
            args += ['--headers', '\n'.join(f'{k}: {v}' for k, v in scope.headers.items())]
        log, failed = '', True
        budget_file = run_dir / 'arjun-budget.json'
        budget_file.unlink(missing_ok=True)
        try:
            log = await run_tool('arjun', args, timeout=timeout, cwd=run_dir, proxy=proxy)
            failed = False
        finally:
            budget = json.loads('\n'.join(lines(budget_file))) if budget_file.exists() else {}
            details.append({'url': url, **budget})
            raw = json.loads('\n'.join(lines(output))) if output.exists() else {}
            names = sorted({str(name)[:100] for target, value in raw.items() if scope.url(target) == url and isinstance(value, dict) for name in value.get('params', []) if isinstance(name, str)})[:100]
            host = urlsplit(url).hostname
            asset = next(r for r in job['results'] if r['hostname'] == host)
            asset.setdefault('hidden_parameters', [])
            asset['hidden_parameters'] = [r for r in asset['hidden_parameters'] if r.get('tool') != 'arjun' or r['url'] != url]
            status = 'partial_or_failed' if failed or budget.get('exhausted') else 'skipped' if 'Skipped ' in log else 'needs_verification' if names else 'no_parameters_detected'
            asset['hidden_parameters'].append({'tool': 'arjun', 'url': url, 'method': 'GET', 'parameters': names, 'status': status, 'checked_at': utcnow(), 'budget': budget})
        count += len(names)
        if budget.get('exhausted'):
            job['warnings'].append('Arjun reached its 80-request budget for one URL; results may be partial.')
    return count, {'targets': details, 'eligible': len(eligible), 'target_limit': min(cap, 3), 'wordlist': 'curated 40 names', 'method': 'GET'}
