"""Dashboard metrics from stored observations, without issuing network requests."""
from collections import Counter
from datetime import datetime, timedelta, timezone


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return datetime.min.replace(tzinfo=timezone.utc)


def build_dashboard(jobs, days=30, program_count=0, schedule_count=0, now=None):
    now = now or datetime.now(timezone.utc)
    ordered = sorted(jobs, key=lambda j: timestamp(j.get('created_at')), reverse=True)
    snapshots, first_seen = {}, {}
    for job in ordered:
        if job['status'] not in ('completed', 'partial'):
            continue
        snapshots.setdefault((job['domain'], job.get('program_id')), job)
        for row in job.get('results', []):
            date = timestamp(row.get('first_seen') or job['created_at'])
            host = row['hostname']
            first_seen[host] = min(first_seen.get(host, date), date)

    assets, endpoints, findings = {}, set(), {}
    for job in snapshots.values():
        for row in job.get('results', []):
            host = row['hostname']
            observed = timestamp(row.get('checked_at') or row.get('last_seen') or job['created_at'])
            if host not in assets or observed > assets[host][0]:
                assets[host] = (observed, row)
        for row in job.get('endpoints', []):
            endpoints.add((row.get('method', 'GET'), row['url']))
        for row in job.get('scan_findings', []):
            key = (row.get('tool', 'nuclei'), row.get('template_id', row.get('name', '')), row.get('url', ''))
            findings[key] = row
    status = Counter(row.get('status', 'not_checked') for _, row in assets.values())
    tech, tech_names = Counter(), {}
    for _, row in assets.values():
        names = set()
        for item in row.get('technologies', []):
            name = str(item.get('name', '')).strip()
            if name:
                key = name.casefold()
                names.add(key)
                tech_names.setdefault(key, name)
        tech.update(names)
    severity = Counter(str(row.get('severity', 'info')).lower() for row in findings.values())
    start = now.date() - timedelta(days=days - 1)
    activity = {(start + timedelta(days=i)).isoformat(): {'date': (start + timedelta(days=i)).isoformat(), 'jobs': 0, 'new_assets': 0} for i in range(days)}
    for job in ordered:
        day = timestamp(job.get('created_at')).date().isoformat()
        if day in activity:
            activity[day]['jobs'] += 1
    for date in first_seen.values():
        day = date.date().isoformat()
        if day in activity:
            activity[day]['new_assets'] += 1
    job_states = Counter(j['status'] for j in ordered)
    recent = [{**{k: j[k] for k in ('id', 'domain', 'created_at', 'status', 'phase') if k in j}, 'result_count': len(j.get('results', [])), 'endpoint_count': len(j.get('endpoints', []))} for j in ordered[:6]]
    return {'generated_at': now.isoformat(), 'days': days, 'timezone': 'UTC', 'inventory_basis': 'Latest completed/partial snapshot per domain and program; hostname and endpoint deduplicated.',
            'totals': {'jobs': len(ordered), 'programs': program_count, 'domains': len({j['domain'] for j in ordered}), 'schedules': schedule_count, 'assets': len(assets), 'web_alive': status.get('web_alive', 0), 'endpoints': len(endpoints), 'findings': len(findings), 'running': job_states.get('running', 0), 'queued': job_states.get('queued', 0)},
            'asset_status': dict(status), 'job_status': dict(job_states), 'severity': dict(severity), 'activity': list(activity.values()),
            'technologies': [{'name': tech_names[key], 'hosts': count} for key, count in tech.most_common(7)], 'recent_jobs': recent}
