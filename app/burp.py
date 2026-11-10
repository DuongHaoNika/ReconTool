"""Offline Burp issue exchange for Param Miner workflows, without raw traffic."""
import hashlib
import re
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlsplit

from app.policy import Scope
from app.research import utcnow

MAX_IMPORT = 2 * 1024 * 1024


def import_issues(job, content, host=None):
    if len(content) > MAX_IMPORT:
        raise ValueError('Báo cáo tối đa 2 MiB')
    try:
        text = content.decode('utf-8-sig')
        # Burp's internal ELEMENT DTD is accepted; entities and external DTDs are not.
        if '\x00' in text or '<!ENTITY' in text.upper() or re.search(r'<!DOCTYPE[^>]*(?:SYSTEM|PUBLIC)', text, re.I):
            raise ValueError('XML entity/external DTD không được hỗ trợ')
        root = ET.fromstring(text)
    except (ET.ParseError, UnicodeError):
        raise ValueError('Báo cáo phải là Burp issues XML UTF-8 hợp lệ')
    if root.tag != 'issues':
        raise ValueError('Cần xuất Burp Scanner issues dưới dạng XML')
    issues = root.findall('issue')
    if len(issues) > 1000:
        raise ValueError('Tối đa 1000 issue mỗi lần nhập')
    scope = Scope(job['scope'])
    assets = {r['hostname']: r for r in job['results'] if host is None or r['hostname'] == host}
    existing = job.setdefault('scan_findings', [])
    identifiers = {(f.get('tool'), f.get('template_id'), f.get('url')) for f in existing}
    accepted, skipped, duplicates = 0, 0, 0
    for issue in issues:
        base = (issue.findtext('host') or '').strip()
        path = (issue.findtext('path') or issue.findtext('location') or '/').strip()
        url = scope.url(urljoin(base.rstrip('/') + '/', path))
        if not url or urlsplit(url).hostname not in assets:
            skipped += 1
            continue
        name = re.sub('<[^>]+>', '', issue.findtext('name') or 'Imported Burp issue').strip()[:180]
        issue_id = 'burp-' + hashlib.sha256((name + '\n' + url).encode()).hexdigest()[:20]
        key = ('burp', issue_id, url)
        if key in identifiers:
            duplicates += 1
            continue
        severity = (issue.findtext('severity') or 'info').lower()
        severity = {'information': 'info'}.get(severity, severity)
        if severity not in ('info', 'low', 'medium', 'high', 'critical'):
            severity = 'info'
        existing.append({'tool': 'burp', 'template_id': issue_id, 'url': url, 'name': name, 'severity': severity, 'evidence': ['Externally reported Burp issue; raw requests, responses and issueDetail were not imported.'], 'status': 'needs_verification', 'confidence': (issue.findtext('confidence') or 'Unknown')[:40], 'detected_at': utcnow()})
        match = re.search(r'(?:secret input|hidden parameter|unkeyed input)\s*[:\-]\s*([\w-]{1,100})', name, re.I)
        if match:
            assets[urlsplit(url).hostname].setdefault('hidden_parameters', []).append({'tool': 'param_miner_import', 'url': url, 'method': 'external', 'parameters': [match.group(1)], 'status': 'needs_verification', 'checked_at': utcnow()})
        identifiers.add(key)
        accepted += 1
    return {'imported': accepted, 'skipped_outside_scope_or_host': skipped, 'duplicates': duplicates, 'source': 'Burp issues XML; run Param Miner in Burp, then export issues'}


def burp_targets(job, host=None):
    scope = Scope(job['scope'])
    known = {r['hostname'] for r in job['results'] if host is None or r['hostname'] == host}
    urls = {url for row in job.get('endpoints', []) if row.get('method', 'GET') == 'GET' and (url := scope.url(row['url'])) and urlsplit(url).hostname in known}
    for asset in job['results']:
        if asset['hostname'] in known:
            urls.update(url for row in asset.get('http', []) if (url := scope.url(row['url'])))
    return '\n'.join(sorted(urls)) + ('\n' if urls else '')
