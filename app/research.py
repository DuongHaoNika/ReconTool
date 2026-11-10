"""Bounded recon helpers. Heuristics produce research leads, never vulnerability claims."""
import asyncio
import re
from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import aiohttp

from app.policy import public_addresses

NATIVE_TOOLS = ('ports', 'javascript', 'verify', 'triage')
BODY_LIMIT = 262144
ROUTE = re.compile(r'''["'`]((?:https?://|/|\./|\.\./)[^\s"'`<>\\]{1,500})["'`]''')
SENSITIVE_ACTION = re.compile(r'(?:^|[/_.-])(logout|signout|delete|remove|unsubscribe|destroy|revoke)(?:$|[/_.-])', re.I)


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def classify(url):
    parts = urlsplit(url)
    path = parts.path.lower()
    tags = []
    for name, pattern in [('api', r'/(api|graphql|v[1-9])(?:/|\.|$)'), ('auth', r'/(login|signin|oauth|sso|auth|reset|register)(?:/|\.|$)'), ('admin', r'/(admin|dashboard|manage|console)(?:/|\.|$)'), ('upload', r'/(upload|import|attachment)(?:/|\.|$)'), ('docs', r'(swagger|openapi|api-docs)'), ('javascript', r'\.(?:js|mjs)$')]:
        if re.search(pattern, path):
            tags.append(name)
    if parts.query:
        tags.append('parameters')
    return tags


def route_key(url, method='GET'):
    parts = urlsplit(url)
    path = re.sub(r'(?<=/)(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,})(?=/|$)', '{id}', parts.path, flags=re.I)
    query = urlencode([(k, '') for k in sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})])
    return method + ' ' + urlunsplit((parts.scheme, parts.netloc, path, query, ''))


class PageLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts, self.forms, self.inline = [], [], []
        self.form, self.in_script = None, False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'script':
            self.in_script = True
            if attrs.get('src'):
                self.scripts.append(attrs['src'])
        elif tag == 'form':
            self.form = {'action': attrs.get('action', ''), 'method': attrs.get('method', 'GET').upper(), 'parameters': []}
            self.forms.append(self.form)
        elif tag in ('input', 'select', 'textarea') and self.form is not None and attrs.get('name'):
            self.form['parameters'].append(attrs['name'][:100])

    def handle_endtag(self, tag):
        if tag == 'script':
            self.in_script = False
        elif tag == 'form':
            self.form = None

    def handle_data(self, value):
        if self.in_script:
            self.inline.append(value)


def extract_links(body, base, scope, hosts, html=False):
    """Static candidates only; relative JS URLs are resolved to the document URL."""
    page = PageLinks()
    if html:
        page.feed(body)
    candidates = [(u, 'javascript', 'GET', []) for u in page.scripts]
    candidates += [(f['action'] or base, 'form', f['method'], f['parameters']) for f in page.forms]
    script = '\n'.join(page.inline) if html else body
    candidates += [(m.group(1), 'javascript', 'GET', []) for m in ROUTE.finditer(script)]
    out = []
    for value, kind, method, parameters in candidates[:2000]:
        if any(c in value for c in ('{', '}', '$')) or method not in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'):
            continue
        url = scope.url(urljoin(base, value))
        if url and urlsplit(url).hostname in hosts:
            out.append({'url': url, 'hostname': urlsplit(url).hostname, 'method': method, 'parameters': sorted(set(parameters) | {k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}), 'sources': [kind], 'status': None, 'verified': False, 'discovered_at': utcnow(), 'evidence_url': base, 'tags': classify(url)})
    return out


async def read_url(session, url, scope, proxy, method='GET'):
    await asyncio.sleep(1 / scope.rate)
    async with session.request(method, url, proxy=proxy, allow_redirects=False, headers={'User-Agent': 'ReconTool/3.0', **scope.headers}) as response:
        body = await response.content.read(BODY_LIMIT + 1) if method == 'GET' else b''
        return {'status': response.status, 'content_type': response.headers.get('Content-Type', ''), 'location': response.headers.get('Location', '')[:1000], 'truncated': len(body) > BODY_LIMIT, 'body': body[:BODY_LIMIT].decode(errors='replace')}


async def javascript_recon(urls, endpoints, scope, hosts, proxy, cap, cancelled):
    incoming, errors, visited = [], [], set()
    # Only fetch live seed pages and known JS files; never submit forms or probe extracted routes.
    queue = [(url, url) for url in urls]
    queue += [(r['url'], r['url']) for r in endpoints if 'javascript' in classify(r['url']) and r.get('hostname') in hosts]
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12), trust_env=False) as session:
        while queue and len(visited) < min(cap, 50):
            if cancelled():
                raise asyncio.CancelledError
            url, document = queue.pop(0)
            url = scope.url(url)
            if not url or urlsplit(url).hostname not in hosts or url in visited or SENSITIVE_ACTION.search(urlsplit(url).path):
                continue
            visited.add(url)
            try:
                result = await read_url(session, url, scope, proxy)
                if not 200 <= result['status'] < 300:
                    continue
                html = 'html' in result['content_type'].lower()
                if not html and not ('javascript' in result['content_type'].lower() or 'ecmascript' in result['content_type'].lower()):
                    continue
                links = extract_links(result['body'], document, scope, hosts, html)
                # Record which file supplied the static evidence; JS relative URLs use its document.
                for row in links:
                    row['evidence_url'] = url
                incoming.extend(links[:max(0, cap - len(incoming))])
                if html:
                    queue.extend((r['url'], url) for r in links if 'javascript' in r['tags'])
                if result['truncated']:
                    errors.append({'url': url, 'error': 'body_truncated_256KiB'})
            except (aiohttp.ClientError, TimeoutError):
                errors.append({'url': url, 'error': 'fetch_failed'})
            if len(incoming) >= cap:
                break
    return incoming, {'fetched': len(visited), 'errors': errors, 'remaining': len(queue)}


async def verify_endpoints(rows, scope, hosts, proxy, cap, cancelled):
    count, skipped = 0, 0
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10), trust_env=False) as session:
        for row in rows:
            if cancelled():
                raise asyncio.CancelledError
            url = scope.url(row['url'])
            if not url or urlsplit(url).hostname not in hosts:
                continue
            if row.get('method', 'GET') not in ('GET', 'HEAD') or SENSITIVE_ACTION.search(urlsplit(url).path):
                skipped += 1
                continue
            if count >= cap:
                break
            count += 1
            row['verification'] = {'method': 'HEAD', 'checked_at': utcnow()}
            try:
                result = await read_url(session, url, scope, proxy, method='HEAD')
                row['verification'].update({k: result[k] for k in ('status', 'content_type', 'location')})
                row['verification']['state'] = 'method_not_supported' if result['status'] in (405, 501) else 'responded'
                # HEAD response is an observation, not proof of GET behavior or endpoint validity.
            except (aiohttp.ClientError, TimeoutError):
                row['verification']['state'] = 'failed'
    return count, skipped


async def tcp_ports(rows, scope, cap, cancelled):
    count = 0
    for row in rows[:min(cap, 100)]:
        if cancelled():
            raise asyncio.CancelledError
        host = row['hostname']
        if not scope.allows_host(host) or row.get('status') in ('blocked_private_ip', 'out_of_scope'):
            continue
        observations = []
        try:
            addresses = await public_addresses(host)
        except (OSError, ValueError, TimeoutError):
            row['port_scan'] = {'checked_at': utcnow(), 'error': 'dns_unavailable_or_non_public', 'ports': []}
            continue
        for port in scope.ports:
            if cancelled():
                raise asyncio.CancelledError
            await asyncio.sleep(1 / scope.rate)
            # Pin the checked public address; never dial the hostname a second time.
            state, writer = 'closed_or_filtered', None
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(addresses[0], port), 2)
                state = 'open'
                count += 1
            except (OSError, TimeoutError):
                pass
            finally:
                if writer:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass
            observations.append({'port': port, 'transport': 'tcp', 'state': state, 'ip': addresses[0]})
        row['port_scan'] = {'checked_at': utcnow(), 'ports': observations, 'attribution': 'TCP reachability of one public IP; shared/CDN services may not belong to this hostname.'}
    return count


def triage(job, selected):
    for asset in selected:
        host = asset['hostname']
        endpoints = [r for r in job.get('endpoints', []) if urlsplit(r['url']).hostname == host]
        groups, parameters, categories = {}, Counter(), Counter()
        for row in endpoints:
            row['tags'] = classify(row['url'])
            row['route_group'] = route_key(row['url'], row.get('method', 'GET'))
            groups[row['route_group']] = groups.get(row['route_group'], 0) + 1
            parameters.update(set(row.get('parameters', [])))
            categories.update(row['tags'])
        reasons = []
        for tag, label in [('api', 'API/GraphQL'), ('auth', 'Authentication'), ('admin', 'Admin/console'), ('upload', 'Upload/import'), ('docs', 'API documentation')]:
            if categories[tag]:
                reasons.append({'signal': tag, 'detail': label, 'count': categories[tag]})
        if parameters:
            reasons.append({'signal': 'parameters', 'detail': 'Observed input names', 'count': len(parameters)})
        weight = {'api': 15, 'auth': 15, 'admin': 15, 'upload': 20, 'docs': 10, 'parameters': 10}
        score = min(100, sum(weight.get(r['signal'], 0) for r in reasons))
        asset['research'] = {'generated_at': utcnow(), 'priority_score': score, 'priority': 'high' if score >= 50 else 'medium' if score >= 20 else 'low', 'reasons': reasons, 'endpoint_count': len(endpoints), 'route_groups': [{'route': k, 'variants': v} for k, v in sorted(groups.items())[:200]], 'parameters': [{'name': k, 'endpoints': v} for k, v in parameters.most_common(100)], 'categories': dict(categories), 'head_checked': sum(bool(r.get('verification')) for r in endpoints), 'note': 'Heuristic research priority, not severity or confirmed vulnerability. Static routes and forms may be stale or incomplete.'}
    return len(selected)
