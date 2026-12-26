"""Which hosts and URLs deserve the limited active-scan budget, and which are only a WAF saying no."""
import re
from urllib.parse import urlsplit

from app.scanner import MAX_HOSTS

REDIRECTS = {301, 302, 303, 307, 308}
DENIED = {403, 429}
# Names worth a look first when responses are otherwise equal. The review score itself lives in static/insights.js.
NAMES = re.compile(r'(?:^|[^a-z])(admin|internal|intranet|login|sso|auth|vpn|api|apis|graphql|gateway|dev|test|uat|sit|stage|staging|qa|demo|beta|sandbox|jenkins|gitlab|grafana|kibana)(?:$|[^a-z])')
STATIC = re.compile(r'\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|webp|pdf)$', re.I)


def base_url(url):
    """https://x and https://x/ are the same page."""
    parts = urlsplit(url)
    return url.rstrip('/') if parts.path in ('', '/') and not parts.query else url


def answers(row):
    """Unique (url, status, redirect) per host, without redirects that only move to the same host's front page over HTTPS."""
    seen = {}
    for item in row.get('http', []):
        seen[base_url(item['url'])] = (item.get('status'), item.get('redirect') or '')
    secure = any(url.startswith('https:') for url in seen)
    return [(url, status, location) for url, (status, location) in seen.items()
            if not (secure and status in REDIRECTS and url.startswith('http:') and location.startswith('https:') and urlsplit(location).hostname == row['hostname'])]


def blocked_hosts(rows):
    """Hosts that only answer 403/429, but only when that is so common that the scanner itself is likely blocked."""
    web, denied = 0, set()
    for row in rows:
        statuses = {status for _, status, _ in answers(row)}
        web += bool(statuses)
        if statuses and statuses <= DENIED:
            denied.add(row['hostname'])
    return denied if len(denied) >= 10 and len(denied) >= web * .3 else set()


def session_warnings(job):
    """Stored warnings plus the ones that follow from the results, so older sessions get them too."""
    warnings, rows = list(job.get('warnings', [])), job.get('results', [])
    blocked = blocked_hosts(rows)
    if blocked:
        web = sum(bool(row.get('http')) for row in rows)
        warnings.insert(0, f'{len(blocked)}/{web} host web chỉ trả 403/429: nhiều khả năng WAF đang chặn máy quét, nên kết quả của các host này chưa phản ánh thực tế. Quét sâu sẽ bỏ qua chúng, trừ khi bạn tự chọn từng host.')
    if len(rows) >= MAX_HOSTS and not any('giới hạn' in w and 'hostname' in w for w in warnings):
        warnings.append(f'Đã chạm giới hạn {MAX_HOSTS} hostname; kết quả có thể chưa đầy đủ.')
    return warnings


def host_rank(row):
    """Lower is better: real content, then odd answers, then hosts that only redirect or are silent."""
    best = 4
    for _, status, location in answers(row):
        if not status:
            continue
        if 200 <= status < 300:
            tier = 0
        elif status == 401 or status in REDIRECTS and (urlsplit(location).hostname or row['hostname']) == row['hostname']:
            tier = 1
        elif status in REDIRECTS:
            tier = 3
        else:
            tier = 2
        best = min(best, tier)
    return best, not NAMES.search(row['hostname']), row['hostname']


def scan_urls(rows, scope, limit, skip=frozenset()):
    """Best hosts first, one URL each before any host gets a second one."""
    queues = []
    for row in sorted((r for r in rows if r['hostname'] not in skip), key=host_rank):
        urls = [base_url(url) for url, _, _ in sorted(answers(row), key=lambda a: (not 200 <= (a[1] or 0) < 300, not a[0].startswith('https:')))]
        queues.append([url for url in urls if scope.url(url)])
    picked = []
    for turn in range(max(map(len, queues), default=0)):
        picked += [urls[turn] for urls in queues if len(urls) > turn]
    return list(dict.fromkeys(picked))[:limit]


def endpoint_order(row):
    """Endpoints with input first, images and styles last."""
    return bool(STATIC.search(urlsplit(row['url']).path)), not row.get('parameters')
