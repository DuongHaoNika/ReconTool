import asyncio
import csv
import io
import json
import os
import secrets
import sqlite3
import time
import uuid
import shutil
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, Query
from fastapi.responses import FileResponse, Response, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator, model_validator

from app.targets import blocked_hosts, session_warnings
from app.scanner import MAX_HOSTS, discover, hostname, in_scope, inspect_host
from app.policy import Program, Scope
from app.pipeline import compare, run_pipeline
from app.runstate import DEFAULT_SCOPE, Checkpoint, estimate
from app.toolrunner import capabilities
from app.dashboard import build_dashboard
from app.research import triage
from app.advanced import asset_discovery
from app import telegram
from app.burp import MAX_IMPORT, import_issues, burp_targets
from app.exporting import REVIEW_FIELDS, REVIEW_LABELS, STATUSES, STATUS_LABELS, LABELS, DEFAULT_FIELDS, filter_status, sorted_rows

DATA = Path(os.getenv('DATA_DIR', 'data'))
DATA.mkdir(parents=True, exist_ok=True)
DB = DATA / 'recon.db'
tasks = set()
scan_lock = asyncio.Lock()
active_tasks = {}


def init_db():
    with connection() as conn:
        conn.execute('CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, body TEXT NOT NULL)')
        conn.execute('CREATE TABLE IF NOT EXISTS programs (id TEXT PRIMARY KEY, body TEXT NOT NULL)')
        conn.execute('CREATE TABLE IF NOT EXISTS schedules (id TEXT PRIMARY KEY, body TEXT NOT NULL)')
        conn.execute('CREATE TABLE IF NOT EXISTS controls (id TEXT PRIMARY KEY)')
        # Keyed by hostname, not by session: marks and notes outlive rescans and deleted sessions.
        conn.execute('CREATE TABLE IF NOT EXISTS reviews (hostname TEXT PRIMARY KEY, body TEXT NOT NULL)')


def is_cancelled(job_id):
    with connection() as conn:
        return bool(conn.execute('SELECT 1 FROM controls WHERE id=?', (job_id,)).fetchone())


def record(table, record_id):
    if table not in ('programs', 'schedules'):
        raise ValueError('Invalid table')
    with connection() as conn:
        row = conn.execute(f'SELECT body FROM {table} WHERE id=?', (record_id,)).fetchone()
    if not row:
        raise HTTPException(404, 'Không tìm thấy bản ghi')
    return json.loads(row[0])


def persist(table, item):
    if table not in ('programs', 'schedules'):
        raise ValueError('Invalid table')
    with connection() as conn:
        conn.execute(f'INSERT OR REPLACE INTO {table} VALUES (?,?)', (item['id'], json.dumps(item, ensure_ascii=False)))


@contextmanager
def connection():
    conn = sqlite3.connect(DB, timeout=15)
    try:
        conn.execute('PRAGMA journal_mode=WAL')
        with conn:
            yield conn
    finally:
        conn.close()


def save(job):
    with connection() as conn:
        conn.execute('INSERT OR REPLACE INTO jobs VALUES (?, ?)', (job['id'], json.dumps(job, ensure_ascii=False)))


def get_job(job_id):
    with connection() as conn:
        row = conn.execute('SELECT body FROM jobs WHERE id=?', (job_id,)).fetchone()
    if not row:
        raise HTTPException(404, 'Không tìm thấy job')
    return json.loads(row[0])


@asynccontextmanager
async def lifespan(app):
    init_db()
    with connection() as conn:
        conn.execute('CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, body TEXT NOT NULL)')
        rows = conn.execute('SELECT body FROM jobs').fetchall()
    for row in rows:
        job = json.loads(row[0])
        if os.getenv('WORKER_MODE') != 'external' and job['status'] in ('queued', 'running'):
            job['status'] = 'interrupted'
            job['warnings'].append('Tiến trình đã khởi động lại. Có thể kiểm tra lại những hostname đã lưu.')
            save(job)
    yield
    for task in list(tasks):
        task.cancel()
    await asyncio.gather(*list(tasks), return_exceptions=True)


app = FastAPI(title='ReconTool', lifespan=lifespan)
app.mount('/static', StaticFiles(directory=Path(__file__).parent / 'static'), name='static')


@app.middleware('http')
async def auth(request: Request, call_next):
    token = os.getenv('APP_TOKEN', '')
    if request.url.path.startswith('/api/') and token:
        provided = request.headers.get('Authorization', '').removeprefix('Bearer ')
        if not secrets.compare_digest(provided, token):
            return Response('Unauthorized', status_code=401)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    if request.url.path == '/' or request.url.path.startswith(('/static/', '/home', '/subdomains', '/history', '/connections', '/results/')):
        response.headers['Cache-Control'] = 'no-cache'
    response.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"
    return response


class ScanRequest(BaseModel):
    domain: str
    sources: list[Literal['securitytrails', 'subfinder', 'crtsh', 'amass']] = Field(default_factory=lambda: ['crtsh', 'subfinder'])
    discovery_tools: list[Literal['puredns', 'dnsgen']] = Field(default_factory=list)
    max_candidates: int = Field(default=100, ge=1, le=5000)
    manual_hosts: list[str] = Field(default_factory=list, max_length=MAX_HOSTS)
    check_alive: bool = True
    shodan: bool = False
    program_id: str | None = None
    tools: list[Literal['dnsx', 'httpx', 'screenshots', 'katana', 'gau', 'nuclei', 'ffuf', 'ports', 'javascript', 'verify', 'triage', 'arjun']] = Field(default_factory=list)
    depth: int = Field(default=2, ge=1, le=4)
    max_urls: int = Field(default=100, ge=1, le=1000)
    timeout: int = Field(default=180, ge=30, le=600)
    nuclei_profile: Literal['technology', 'exposures'] = 'technology'

    @field_validator('domain')
    @classmethod
    def validate_domain(cls, value):
        return hostname(value)

    @model_validator(mode='after')
    def permutation_requires_validation(self):
        if 'dnsgen' in self.discovery_tools and 'puredns' not in self.discovery_tools:
            raise ValueError('dnsgen cần puredns để xác minh các hostname được sinh ra')
        return self


class CheckRequest(BaseModel):
    hosts: list[str] | None = Field(default=None, max_length=MAX_HOSTS)
    shodan: bool = False
    tools: list[Literal['dnsx', 'httpx', 'screenshots', 'katana', 'gau', 'nuclei', 'ffuf', 'ports', 'javascript', 'verify', 'triage', 'arjun']] = Field(default_factory=list)
    nuclei_profile: Literal['technology', 'exposures'] = 'technology'
    depth: int | None = Field(default=None, ge=1, le=4)
    max_urls: int | None = Field(default=None, ge=1, le=1000)
    timeout: int | None = Field(default=None, ge=30, le=600)


class ScheduleRequest(BaseModel):
    scan: ScanRequest
    interval_hours: int = Field(default=24, ge=1, le=720)


def previous_job(job):
    with connection() as conn:
        row = conn.execute("SELECT body FROM jobs WHERE id != ? AND json_extract(body,'$.domain')=? AND json_extract(body,'$.program_id') IS ? AND json_extract(body,'$.status')='completed' AND json_extract(body,'$.created_at') < ? ORDER BY json_extract(body,'$.created_at') DESC LIMIT 1", (job['id'], job['domain'], job.get('program_id'), job['created_at'])).fetchone()
    return json.loads(row[0]) if row else None


def validate_scope_request(body):
    config = record('programs', body.program_id) if body.program_id else {'include': [body.domain, '*.' + body.domain], 'exclude': [], 'rate': 2, 'ports': [80, 443], 'headers': {}}
    scope = Scope(config)
    if not any(scope.allows_host(h) for h in [body.domain, *body.manual_hosts, 'scope-check.' + body.domain]) and not any(r.removeprefix('*.').endswith('.' + body.domain) for r in config['include']):
        raise HTTPException(422, 'Tên miền không nằm trong phạm vi chương trình')
    for value in body.manual_hosts:
        try:
            h = hostname(value)
        except (ValueError, UnicodeError):
            raise HTTPException(422, 'Hostname nhập thêm không hợp lệ')
        if not in_scope(h, body.domain) or not scope.allows_host(h):
            raise HTTPException(422, 'Hostname nhập thêm nằm ngoài scope hoặc thuộc danh sách loại trừ')
    return config


def schedule(coro):
    task = asyncio.create_task(coro)
    tasks.add(task)
    task.add_done_callback(tasks.discard)


async def execute(job, discover_request=None, hosts=None, shodan=False):
    async with scan_lock:
        try:
            job['status'] = 'running'
            resuming = bool(job.pop('resume', False)) and bool(job.get('run'))
            if not resuming:
                job['run'] = {'started_at': datetime.now(timezone.utc).isoformat(), 'discovered': not discover_request}
                Checkpoint(DATA, job['id']).reset()
            discovering = discover_request and not job['run']['discovered']
            job['phase'] = 'discovery' if discovering else 'check'
            save(job)
            previous = previous_job(job)
            if job.get('program_id'):
                job['scope'] = record('programs', job['program_id'])
            scope = Scope(job['scope']) if job.get('scope') else None
            if discovering:
                # Discovery is quick and passive, so an interrupted one simply starts over.
                job['stages'] = []
                rows, warnings = await discover(job['domain'], [s for s in discover_request.sources if s != 'amass'])
                by_name = {r['hostname']: r for r in rows}
                for h in discover_request.manual_hosts:
                    by_name.setdefault(h, {'hostname': h, 'sources': ['manual'], 'status': 'not_checked'})
                job['results'] = sorted(by_name.values(), key=lambda r: r['hostname'])[:MAX_HOSTS]
                if scope:
                    for row in job['results']:
                        if not scope.allows_host(row['hostname']):
                            row['status'] = 'out_of_scope'
                if len(by_name) > MAX_HOSTS:
                    warnings.append('Đã cắt bớt hostname theo MAX_HOSTS.')
                job['warnings'].extend(warnings)
                save(job)
                if scope and ('amass' in discover_request.sources or discover_request.discovery_tools):
                    await asset_discovery(job, discover_request, save, DATA, lambda: is_cancelled(job['id']))
                job['run']['discovered'] = True
            should_check = not discover_request or discover_request.check_alive
            selected = set(hosts) if hosts is not None else {r['hostname'] for r in job['results']}
            targets = [(i, row) for i, row in enumerate(job['results']) if row['hostname'] in selected and (not scope or scope.allows_host(row['hostname']))] if should_check else []
            done_before = [i for i, row in targets if resuming and row.get('checked_at') and row['checked_at'] >= job['run']['started_at']]
            job['progress'] = {'done': len(done_before), 'total': len(targets)}
            job['check_started_at'], job['check_offset'] = datetime.now(timezone.utc).isoformat(), len(done_before)
            job['estimate'] = estimate(len(targets) or len(selected), job.get('options', {}), job.get('scope') or DEFAULT_SCOPE, check=bool(targets))
            skip = set(done_before)
            job['phase'] = 'check'
            save(job)
            sem = asyncio.Semaphore(1 if scope else max(1, min(50, int(os.getenv('CONCURRENCY', '10')))))
            cache, saved_at = {}, 0

            async def check(i, row):
                nonlocal saved_at
                async with sem:
                    try:
                        job['results'][i] = await inspect_host(row, shodan, cache, scope) if scope else await inspect_host(row, shodan, cache)
                    except Exception as exc:
                        job['results'][i] = {**row, 'status': 'error', 'errors': [type(exc).__name__]}
                    job['progress']['done'] += 1
                    # Each save writes the whole session, so do it on a timer instead of once per host.
                    if time.monotonic() - saved_at >= 2:
                        save(job)
                        saved_at = time.monotonic()

            await asyncio.gather(*(check(i, row) for i, row in targets if i not in skip))
            if targets:
                live = sum(job['results'][i]['status'] in ('web_alive', 'dns_only') for i, _ in targets)
                job['estimate'] = estimate(len(targets), job.get('options', {}), job.get('scope') or DEFAULT_SCOPE, live=live)
            save(job)
            if scope and any(job.get('options', {}).get(name) for name in ('dnsx', 'httpx', 'gau', 'katana', 'screenshots', 'nuclei', 'ffuf', 'ports', 'javascript', 'verify', 'triage', 'arjun')):
                await run_pipeline(job, [r for r in job['results'] if r['hostname'] in selected], save, DATA, lambda: is_cancelled(job['id']))
            compare(job, previous)
            job['status'] = 'partial' if any(s['status'] in ('failed', 'partial') for s in job.get('stages', [])) else 'completed'
            job['phase'] = 'finished'
        except asyncio.CancelledError:
            job['status'] = 'cancelled' if is_cancelled(job['id']) else 'interrupted'
            raise
        except Exception as exc:
            job['status'] = 'failed'
            job['warnings'].append(f'Lỗi xử lý: {type(exc).__name__}')
        finally:
            save(job)


@app.get('/')
def root():
    return RedirectResponse('/home', status_code=307)


@app.get('/home')
@app.get('/subdomains')
@app.get('/history')
@app.get('/connections')
@app.get('/results/{job_id}')
@app.get('/results/{job_id}/map')
@app.get('/results/{job_id}/gallery')
@app.get('/results/{job_id}/endpoints')
@app.get('/results/{job_id}/findings')
@app.get('/results/{job_id}/changes')
@app.get('/results/{job_id}/subdomains/{host}')
def home():
    return FileResponse(Path(__file__).parent / 'static/index.html')


@app.get('/health')
def health():
    return {'status': 'ok'}


@app.get('/api/config')
def config():
    heartbeat = DATA / 'worker-heartbeat'
    import time
    return {'telegram': {'token': bool(telegram.token()), 'chat': bool(telegram.chat_id())}, 'securitytrails': bool(os.getenv('SECURITYTRAILS_API_KEY')), 'shodan': bool(os.getenv('SHODAN_API_KEY')), 'max_hosts': MAX_HOSTS, 'tools': capabilities(), 'screenshots': bool(os.getenv('BROWSER_URL') or shutil.which('chromium') or os.getenv('CHROMIUM_PATH')), 'worker_mode': os.getenv('WORKER_MODE', 'embedded'), 'worker_online': os.getenv('WORKER_MODE') != 'external' or heartbeat.exists() and time.time() - heartbeat.stat().st_mtime < 20}


@app.get('/api/jobs')
def jobs():
    with connection() as conn:
        rows = conn.execute('SELECT body FROM jobs ORDER BY rowid DESC LIMIT 100').fetchall()
    summaries = []
    for row in rows:
        job = json.loads(row[0])
        summaries.append({**{k: v for k, v in job.items() if k in ('id', 'domain', 'created_at', 'status', 'progress', 'program_id', 'phase')}, 'result_count': len(job['results']), 'endpoint_count': len(job.get('endpoints', []))})
    return summaries


@app.get('/api/dashboard')
def dashboard(days: int = Query(default=30, ge=7, le=90)):
    with connection() as conn:
        stored = [json.loads(row[0]) for row in conn.execute('SELECT body FROM jobs')]
        programs = conn.execute('SELECT COUNT(*) FROM programs').fetchone()[0]
        schedules = conn.execute("SELECT COUNT(*) FROM schedules WHERE json_extract(body,'$.enabled')=1").fetchone()[0]
    data = build_dashboard(stored, days, programs, schedules)
    state = config()
    data['services'] = {key: state[key] for key in ('worker_mode', 'worker_online', 'screenshots', 'securitytrails', 'shodan')}
    return data


@app.post('/api/jobs', status_code=202)
async def create_job(body: ScanRequest):
    manual = []
    for value in body.manual_hosts:
        try:
            h = hostname(value)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        if not in_scope(h, body.domain):
            raise HTTPException(422, f'{h} không thuộc {body.domain}')
        manual.append(h)
    body.manual_hosts = manual
    scope = validate_scope_request(body)
    if sum(get_job_status()) >= 10:
        raise HTTPException(429, 'Hàng đợi đầy, vui lòng đợi job hiện tại.')
    options = {name: name in body.tools for name in ('dnsx', 'httpx', 'screenshots', 'katana', 'gau', 'nuclei', 'ffuf', 'ports', 'javascript', 'verify', 'triage', 'arjun')}
    options.update(depth=body.depth, max_urls=body.max_urls, timeout=body.timeout, nuclei_profile=body.nuclei_profile)
    job = {'id': uuid.uuid4().hex, 'domain': body.domain, 'created_at': datetime.now(timezone.utc).isoformat(), 'status': 'queued', 'warnings': [], 'results': [], 'progress': {'done': 0, 'total': 0}, 'scope': scope, 'program_id': body.program_id, 'options': options, 'request': body.model_dump(), 'action': 'discover', 'stages': [], 'endpoints': [], 'scan_findings': [], 'changes': []}
    save(job)
    if os.getenv('WORKER_MODE') != 'external':
        schedule(drive(job, body, shodan=body.shodan))
    return job


def get_job_status():
    with connection() as conn:
        rows = conn.execute('SELECT body FROM jobs').fetchall()
    return [json.loads(r[0])['status'] in ('queued', 'running') for r in rows]


class ReviewRequest(BaseModel):
    hosts: list[str] = Field(min_length=1, max_length=MAX_HOSTS)
    status: Literal['new', 'reviewing', 'issue', 'skipped'] | None = None
    note: str | None = Field(default=None, max_length=4000)

    @field_validator('hosts')
    @classmethod
    def valid_hosts(cls, values):
        return list(dict.fromkeys(hostname(value) for value in values))

    @model_validator(mode='after')
    def one_change(self):
        if self.status is None and self.note is None:
            raise ValueError('Cần trạng thái hoặc ghi chú')
        if self.note is not None and len(self.hosts) > 1:
            raise ValueError('Ghi chú chỉ lưu cho từng host')
        return self


def reviews_for(domain):
    with connection() as conn:
        return {host: json.loads(body) for host, body in conn.execute('SELECT hostname, body FROM reviews') if in_scope(host, domain)}


@app.put('/api/reviews')
def save_reviews(body: ReviewRequest):
    change = {k: v for k, v in (('status', body.status), ('note', body.note)) if v is not None}
    saved = {}
    with connection() as conn:
        conn.execute('BEGIN IMMEDIATE')
        for host in body.hosts:
            row = conn.execute('SELECT body FROM reviews WHERE hostname=?', (host,)).fetchone()
            saved[host] = {'status': 'new', 'note': '', **(json.loads(row[0]) if row else {}), **change, 'updated_at': datetime.now(timezone.utc).isoformat()}
            conn.execute('INSERT OR REPLACE INTO reviews VALUES (?,?)', (host, json.dumps(saved[host], ensure_ascii=False)))
    return saved


def present(job):
    """A session as the UI needs it; the additions are never stored in the job."""
    return {**job, 'warnings': session_warnings(job), 'blocked_hosts': sorted(blocked_hosts(job['results'])), 'reviews': reviews_for(job['domain'])}


@app.get('/api/jobs/{job_id}')
def job_detail(job_id: str):
    return present(get_job(job_id))


@app.post('/api/jobs/{job_id}/check', status_code=202)
async def check_job(job_id: str, body: CheckRequest):
    job = get_job(job_id)
    if job['status'] in ('queued', 'running'):
        raise HTTPException(409, 'Job đang chạy')
    known = {r['hostname'] for r in job['results']}
    if body.hosts is not None and (not body.hosts or not set(body.hosts) <= known):
        raise HTTPException(422, 'Chọn ít nhất một hostname đã có trong job')
    if sum(get_job_status()) >= 10:
        raise HTTPException(429, 'Hàng đợi đầy')
    with connection() as conn:
        conn.execute('DELETE FROM controls WHERE id=?', (job_id,))
    job['scope'] = job.get('scope') or {'include': [job['domain'], '*.' + job['domain']], 'exclude': [], 'rate': 2, 'ports': [80, 443], 'headers': {}}
    job['options'] = {**job.get('options', {}), **{name: name in body.tools for name in ('dnsx', 'httpx', 'screenshots', 'katana', 'gau', 'nuclei', 'ffuf', 'ports', 'javascript', 'verify', 'triage', 'arjun')}, 'nuclei_profile': body.nuclei_profile}
    job['action'], job['selection'], job['check_shodan'] = 'check', body.hosts, body.shodan
    job['options'].update({key: getattr(body, key) for key in ('depth', 'max_urls', 'timeout') if getattr(body, key) is not None})
    job['stages'] = []
    job['status'] = 'queued'
    save(job)
    if os.getenv('WORKER_MODE') != 'external':
        schedule(drive(job, hosts=body.hosts, shodan=body.shodan))
    return present(job)


@app.post('/api/jobs/{job_id}/research')
async def analyze_saved_job(job_id: str, body: CheckRequest):
    """Offline analysis of persisted endpoints; no queue or target requests."""
    job = get_job(job_id)
    if job['status'] in ('queued', 'running'):
        raise HTTPException(409, 'Đợi phiên hoàn tất trước khi phân tích dữ liệu đã lưu')
    known = {row['hostname'] for row in job['results']}
    if body.hosts is not None and (not body.hosts or not set(body.hosts) <= known):
        raise HTTPException(422, 'Chọn hostname có trong phiên')
    selected = [row for row in job['results'] if body.hosts is None or row['hostname'] in body.hosts]
    triage(job, selected)
    save(job)
    return job


@app.get('/api/jobs/{job_id}/burp/targets')
def export_burp_targets(job_id: str, host: str | None = None):
    job = get_job(job_id)
    job['scope'] = record('programs', job['program_id']) if job.get('program_id') else job.get('scope') or {'include': [job['domain'], '*.' + job['domain']], 'ports': [80, 443]}
    if host is not None:
        host = host_report(job, host)['export_host']
    return Response(burp_targets(job, host), media_type='text/plain', headers={'Content-Disposition': 'attachment; filename="burp-targets.txt"'})


@app.post('/api/jobs/{job_id}/burp/import')
async def import_burp_report(job_id: str, request: Request, host: str | None = None):
    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > MAX_IMPORT:
            raise HTTPException(413, 'Báo cáo tối đa 2 MiB')
        content.extend(chunk)
    # Read state after upload so a queued/running job cannot be overwritten.
    job = get_job(job_id)
    if job['status'] in ('queued', 'running'):
        raise HTTPException(409, 'Đợi phiên hoàn tất trước khi nhập báo cáo')
    job['scope'] = record('programs', job['program_id']) if job.get('program_id') else job.get('scope') or {'include': [job['domain'], '*.' + job['domain']], 'ports': [80, 443]}
    if host is not None:
        host = host_report(job, host)['export_host']
    try:
        summary = import_issues(job, bytes(content), host)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    save(job)
    return summary


async def drive(job, discover_request=None, hosts=None, shodan=False):
    task = asyncio.create_task(execute(job, discover_request, hosts, shodan))
    active_tasks[job['id']] = task
    try:
        while not task.done():
            if is_cancelled(job['id']):
                task.cancel()
            await asyncio.wait({task}, timeout=.5)
        await task
    except asyncio.CancelledError:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        job['status'] = 'cancelled' if is_cancelled(job['id']) else 'interrupted'
        save(job)
        if job['status'] == 'interrupted':
            job['resume_on_start'] = True
            save(job)
            raise
    finally:
        active_tasks.pop(job['id'], None)
    await telegram.notify_job(job)


def kept_warnings(job):
    """Warnings that still hold after a resume: everything except what the repeated work will report again."""
    if not (job.get('run') or {}).get('discovered', bool(job['results'])):
        return []
    repeated = tuple(s['name'] + ':' for s in job.get('stages', []) if s['status'] != 'completed' and job.get('options', {}).get(s['name']))
    return [w for w in job.get('warnings', []) if not w.startswith((*repeated, 'Lỗi xử lý:', 'Worker:'))]


def prepare_resume(job):
    """Queue a stopped job so execute() skips discovery, hosts and stages that already finished."""
    if not job.get('request') and job.get('action') != 'check':
        job['action'], job['selection'] = 'check', None
    if not job.get('run'):
        # Sessions from before checkpoints: keep every host that was ever checked.
        job['run'] = {'started_at': '', 'discovered': bool(job['results'])}
        Checkpoint(DATA, job['id']).reset()
    job['scope'] = job.get('scope') or {'include': [job['domain'], '*.' + job['domain']], **DEFAULT_SCOPE}
    job['resume'], job['status'], job['warnings'], job['stage_progress'] = True, 'queued', kept_warnings(job), None
    job.pop('resume_on_start', None)


@app.post('/api/jobs/{job_id}/resume', status_code=202)
async def resume_job(job_id: str):
    job = get_job(job_id)
    if job['status'] not in ('interrupted', 'cancelled', 'failed', 'partial'):
        raise HTTPException(409, 'Chỉ chạy tiếp được phiên bị dừng, gián đoạn, lỗi hoặc hoàn tất một phần')
    if sum(get_job_status()) >= 10:
        raise HTTPException(429, 'Hàng đợi đầy')
    with connection() as conn:
        conn.execute('DELETE FROM controls WHERE id=?', (job_id,))
    prepare_resume(job)
    job['auto_resumes'] = 0
    save(job)
    if os.getenv('WORKER_MODE') != 'external':
        request = ScanRequest(**job['request']) if job.get('action') != 'check' else None
        schedule(drive(job, request, job.get('selection'), job.get('check_shodan', (job.get('request') or {}).get('shodan', False))))
    return job


@app.post('/api/telegram/test')
async def test_telegram():
    if not telegram.configured():
        raise HTTPException(422, 'Cần TELEGRAM_BOT_TOKEN và TELEGRAM_CHAT_ID trong .env')
    try:
        await telegram.send('✅ ReconTool đã kết nối Telegram.', attempts=1)
    except telegram.TelegramError as exc:
        raise HTTPException(502, f'Telegram: {exc}')
    return {'sent': True}


@app.get('/api/estimate')
def estimate_scan(hosts: int = Query(default=100, ge=1, le=MAX_HOSTS), tools: str = '', max_urls: int = Query(default=100, ge=1, le=1000), nuclei_profile: str = 'technology', check: bool = True, program_id: str | None = None):
    scope = record('programs', program_id) if program_id else DEFAULT_SCOPE
    return estimate(hosts, {**{name: True for name in tools.split(',') if name}, 'max_urls': max_urls, 'nuclei_profile': nuclei_profile}, scope, check)


@app.delete('/api/jobs/{job_id}', status_code=204)
def delete_job(job_id: str):
    get_job(job_id)
    with connection() as conn:
        # Checked inside the DELETE so a scan that starts meanwhile is never removed under the worker.
        removed = conn.execute("DELETE FROM jobs WHERE id=? AND json_extract(body,'$.status') NOT IN ('queued','running')", (job_id,)).rowcount
        if removed:
            conn.execute('DELETE FROM controls WHERE id=?', (job_id,))
    if not removed:
        raise HTTPException(409, 'Phiên đang chạy hoặc đang đợi. Bấm Dừng trước khi xóa.')
    runs = (DATA / 'runs').resolve()
    folder = (runs / job_id).resolve()
    if folder.parent == runs:
        shutil.rmtree(folder, ignore_errors=True)


@app.post('/api/jobs/{job_id}/cancel')
async def cancel_job(job_id: str):
    job = get_job(job_id)
    if job['status'] not in ('queued', 'running'):
        return job
    with connection() as conn:
        conn.execute('INSERT OR IGNORE INTO controls VALUES (?)', (job_id,))
    if job['status'] == 'queued':
        job['status'] = 'cancelled'
        save(job)
    return {'id': job_id, 'status': 'cancel_requested'}


@app.get('/api/programs')
def list_programs():
    with connection() as conn:
        return [json.loads(row[0]) for row in conn.execute('SELECT body FROM programs ORDER BY rowid DESC')]


@app.post('/api/programs', status_code=201)
def create_program(body: Program):
    item = {**body.model_dump(), 'id': uuid.uuid4().hex}
    persist('programs', item)
    return item


@app.put('/api/programs/{program_id}')
def edit_program(program_id: str, body: Program):
    record('programs', program_id)
    item = {**body.model_dump(), 'id': program_id}
    persist('programs', item)
    # Scope edits revoke pending/in-flight runs instead of continuing with stale rules.
    with connection() as conn:
        rows = conn.execute('SELECT body FROM jobs').fetchall()
        for row in rows:
            job = json.loads(row[0])
            if job.get('program_id') == program_id and job['status'] in ('queued', 'running'):
                conn.execute('INSERT OR IGNORE INTO controls VALUES (?)', (job['id'],))
                if job['status'] == 'queued':
                    job['status'] = 'cancelled'
                    job['warnings'].append('Scope chương trình đã thay đổi; tạo phiên mới để dùng cấu hình mới.')
                    conn.execute('UPDATE jobs SET body=? WHERE id=?', (json.dumps(job, ensure_ascii=False), job['id']))
    return item


@app.post('/api/schedules', status_code=201)
def create_schedule(body: ScheduleRequest):
    if not body.scan.program_id:
        raise HTTPException(422, 'Chọn chương trình có scope trước khi đặt lịch')
    record('programs', body.scan.program_id)
    validate_scope_request(body.scan)
    if any(t in body.scan.tools for t in ('nuclei', 'ffuf', 'arjun')):
        raise HTTPException(422, 'Lịch tự động chỉ hỗ trợ recon; Nuclei/ffuf/Arjun chạy theo lựa chọn thủ công')
    if os.getenv('WORKER_MODE') != 'external':
        raise HTTPException(409, 'Đặt lịch cần worker Docker đang chạy')
    from datetime import timedelta
    item = {**body.model_dump(), 'id': uuid.uuid4().hex, 'enabled': True, 'next_run': (datetime.now(timezone.utc) + timedelta(hours=body.interval_hours)).isoformat()}
    persist('schedules', item)
    return item


@app.get('/api/schedules')
def list_schedules():
    with connection() as conn:
        return [json.loads(row[0]) for row in conn.execute('SELECT body FROM schedules')]


@app.delete('/api/schedules/{schedule_id}', status_code=204)
def delete_schedule(schedule_id: str):
    with connection() as conn:
        conn.execute('DELETE FROM schedules WHERE id=?', (schedule_id,))
    return Response(status_code=204)


@app.get('/api/jobs/{job_id}/screenshots/{name}')
def screenshot(job_id: str, name: str):
    job = get_job(job_id)
    if name not in {r.get('screenshot') for r in job['results']}:
        raise HTTPException(404, 'Không tìm thấy ảnh')
    path = (DATA / 'runs' / job_id / name).resolve()
    root = (DATA / 'runs').resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise HTTPException(404, 'Không tìm thấy ảnh')
    return FileResponse(path, media_type='image/png')


def export_rows(job):
    rows = []
    for row in job['results']:
        rows.append({'hostname': row['hostname'], 'status': row['status'], 'ips': ', '.join(row.get('ips', [])), 'sources': ', '.join(row['sources']), 'http': json.dumps(row.get('http', []), ensure_ascii=False), 'technologies': json.dumps(row.get('technologies', []), ensure_ascii=False), 'findings': json.dumps(row.get('findings', []), ensure_ascii=False), 'shodan': json.dumps(row.get('shodan', []), ensure_ascii=False), 'errors': '; '.join(row.get('errors', [])), 'checked_at': row.get('checked_at', ''), 'title': row.get('title', ''), 'dnsx': json.dumps(row.get('dnsx', {}), ensure_ascii=False), 'wildcard_candidate': str(row.get('wildcard_candidate', False)), 'httpx': json.dumps(row.get('httpx', []), ensure_ascii=False), 'first_seen': row.get('first_seen', ''), 'last_seen': row.get('last_seen', ''), 'change': row.get('change', ''), 'screenshot': row.get('screenshot', ''), 'port_scan': json.dumps(row.get('port_scan', {}), ensure_ascii=False), 'research': json.dumps(row.get('research', {}), ensure_ascii=False), 'hidden_parameters': json.dumps(row.get('hidden_parameters', []), ensure_ascii=False), 'puredns': json.dumps(row.get('puredns', {}), ensure_ascii=False)})
    return rows


def flat_rows(rows):
    keys = list(dict.fromkeys(k for row in rows for k in row))
    return [{k: json.dumps(row.get(k), ensure_ascii=False) if isinstance(row.get(k), (dict, list)) else str(row.get(k, '')) for k in keys} for row in rows]


def host_report(job, host):
    try:
        host = hostname(host)
    except (ValueError, UnicodeError):
        raise HTTPException(422, 'Hostname không hợp lệ')
    selected = [r for r in job['results'] if r['hostname'] == host]
    if not selected:
        raise HTTPException(404, 'Subdomain không có trong phiên này')

    def belongs(item):
        try:
            target = urlsplit(item['url']).hostname if item.get('url') else item.get('hostname', '')
            return hostname(target or '') == host
        except (ValueError, UnicodeError):
            return False

    # Global stage counts, other selections, scope headers and warnings are not
    # hostname-specific evidence. Do not include them in a single-host report.
    return {**{k: job[k] for k in ('id', 'domain', 'created_at', 'status', 'baseline_id') if k in job}, 'export_host': host, 'warnings': [], 'results': selected, 'endpoints': [r for r in job.get('endpoints', []) if belongs(r)], 'scan_findings': [r for r in job.get('scan_findings', []) if belongs(r)], 'changes': [r for r in job.get('changes', []) if r.get('hostname') == host]}


def export_schema(job, dataset):
    if dataset == 'assets':
        return list(export_rows({'results': [{'hostname': '', 'status': '', 'sources': []}]})[0]) + list(REVIEW_FIELDS)
    else:
        rows = job.get('scan_findings' if dataset == 'findings' else dataset, [])
        fallback = DEFAULT_FIELDS[dataset]
    return list(dict.fromkeys(k for row in rows for k in row)) if rows else fallback


@app.get('/api/jobs/{job_id}/export-fields')
def export_fields(job_id: str, dataset: Literal['assets', 'endpoints', 'findings', 'changes'] = 'assets', host: str | None = None):
    job = get_job(job_id)
    if host is not None:
        job = host_report(job, host)
    return {'fields': [{'key': key, 'label': LABELS.get(key, key)} for key in export_schema(job, dataset)], 'statuses': [{'value': status, 'label': STATUS_LABELS[status], 'count': sum(r['status'] == status for r in job['results'])} for status in STATUSES], 'total': len(job['results'])}


@app.get('/api/jobs/{job_id}/export/{fmt}')
def export(job_id: str, fmt: Literal['xlsx', 'txt', 'pdf', 'json', 'csv'], dataset: Literal['assets', 'endpoints', 'findings', 'changes'] = 'assets', host: str | None = None, columns: str | None = Query(default=None, max_length=2000), status: Literal['web_alive', 'dns_only', 'not_checked', 'unresolved', 'dns_error', 'blocked_private_ip', 'out_of_scope', 'error'] | None = None, sort: Literal['hostname', 'status_asc', 'status_desc'] | None = None):
    job = get_job(job_id)
    if host is not None:
        job = host_report(job, host)
    fields = export_schema(job, dataset)
    selected_columns = list(dict.fromkeys(k.strip() for k in columns.split(','))) if columns is not None else None
    if selected_columns is not None and (not all(k in fields for k in selected_columns) or not selected_columns):
        raise HTTPException(422, 'Chọn ít nhất một cột hợp lệ cho dữ liệu xuất')
    job = filter_status(job, status)
    job = {**job, 'results': sorted_rows(job['results'], job['results'], sort)}
    datasets = {'assets': export_rows(job), 'endpoints': flat_rows(job.get('endpoints', [])), 'findings': flat_rows(job.get('scan_findings', [])), 'changes': flat_rows(job.get('changes', []))}
    rows = sorted_rows(datasets[dataset], job['results'], sort)
    # Notes are private working notes: exported only when their column is chosen, never in the full report.
    marks = {}
    if dataset == 'assets' and set(selected_columns or ()) & set(REVIEW_FIELDS):
        marks = {name: {'review': REVIEW_LABELS[r['status']], 'review_note': r['note']} for name, r in reviews_for(job['domain']).items()}
    unmarked = {'review': REVIEW_LABELS['new'], 'review_note': ''}

    def project(row):
        extra = marks.get(row.get('hostname'), unmarked) if dataset == 'assets' else {}
        return {key: {**row, **extra}.get(key, '') for key in selected_columns}
    if selected_columns is not None:
        rows = [project(row) for row in rows]
    headers = selected_columns or (list(rows[0]) if rows else fields)
    report_name = job.get('export_host', job['domain'])
    output = io.BytesIO()
    if fmt == 'json':
        raw_rows = sorted_rows(job.get('results' if dataset == 'assets' else 'scan_findings' if dataset == 'findings' else dataset, []), job['results'], sort)
        payload = [project(row) for row in raw_rows] if selected_columns is not None else job if dataset == 'assets' else raw_rows
        data, mime = json.dumps(payload, ensure_ascii=False, indent=2).encode(), 'application/json'
    elif fmt in ('txt', 'csv'):
        if host is not None and dataset == 'assets' and selected_columns is None:
            rows = [{**row, 'endpoints': json.dumps(job['endpoints'], ensure_ascii=False), 'pipeline_findings': json.dumps(job['scan_findings'], ensure_ascii=False), 'changes': json.dumps(job['changes'], ensure_ascii=False)} for row in rows]
            if rows:
                headers = list(rows[0])
        text = io.StringIO()
        writer = csv.DictWriter(text, fieldnames=headers, delimiter='\t' if fmt == 'txt' else ',')
        writer.writeheader()
        # Neutralize spreadsheet formula injection, including CSV opened with Excel.
        for row in rows:
            writer.writerow({k: "'" + str(v) if str(v).startswith(('=', '+', '-', '@', '\t', '\r')) else v for k, v in row.items()})
        data, mime = text.getvalue().encode('utf-8-sig'), 'text/plain' if fmt == 'txt' else 'text/csv'
    elif fmt == 'xlsx':
        from openpyxl import Workbook
        book = Workbook()
        sheet = book.active
        sheet.title = 'Subdomains' if dataset == 'assets' else dataset.title()
        sheet.append(headers)
        for row in rows:
            sheet.append(list(row.values()))
            for cell in sheet[sheet.max_row]:
                cell.data_type = 's'
        sheet.freeze_panes = 'A2'
        sheet.auto_filter.ref = sheet.dimensions
        for column in sheet.columns:
            sheet.column_dimensions[column[0].column_letter].width = 28
        for name, items in ({**datasets, 'stages': flat_rows(job.get('stages', []))} if selected_columns is None else {}).items():
            if name == dataset or not items:
                continue
            extra = book.create_sheet(name.title())
            extra.append(list(items[0]))
            for item in items:
                extra.append(list(item.values()))
                for cell in extra[extra.max_row]:
                    cell.data_type = 's'
            extra.freeze_panes = 'A2'
        if selected_columns is None:
            notes = book.create_sheet('Metadata')
            notes.append(['Domain', job['domain']])
            if host is not None:
                notes.append(['Export hostname', report_name])
            notes.append(['Status', job['status']])
            notes.append(['Warnings', '; '.join(session_warnings(job))])
            notes.append(['CVE attribution', 'Shodan CVEs are IP-level and unverified for hostname.'])
        book.save(output)
        data, mime = output.getvalue(), 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    else:
        from html import escape
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        fonts = ['/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', 'C:/Windows/Fonts/arial.ttf']
        font = next((p for p in fonts if Path(p).exists()), None)
        if font:
            pdfmetrics.registerFont(TTFont('ReportFont', font))
        styles = getSampleStyleSheet()
        for style in styles.byName.values():
            style.fontName = 'ReportFont' if font else 'Helvetica'
            style.wordWrap = 'CJK'
        story = [Paragraph(escape(f"ReconTool — {report_name}"), styles['Title']), Paragraph(escape(f"Status: {job['status']} | {job['created_at']}"), styles['Normal']), Paragraph('Shodan CVEs are IP-level leads, not confirmed hostname vulnerabilities.', styles['Normal'])]
        if selected_columns is not None:
            story = story[:1] + [Paragraph(escape('Columns: ' + ', '.join(selected_columns)), styles['Normal'])]
        if status:
            story.append(Paragraph(escape('Asset filter: ' + status), styles['Normal']))
        if not rows:
            story.append(Paragraph('No matching rows.', styles['Normal']))
        for warning in session_warnings(job) if selected_columns is None else []:
            story.append(Paragraph(escape(warning), styles['Normal']))
        for row in rows:
            story.extend([Spacer(1, 12), Paragraph(escape(row.get('hostname', row.get('url', dataset))), styles['Heading2'])])
            for key, value in row.items():
                if key != 'hostname':
                    story.append(Paragraph(escape(f'{key}: {value}'), styles['Normal']))
        if host is not None and dataset == 'assets' and selected_columns is None:
            for name in ('endpoints', 'findings', 'changes'):
                story.extend([Spacer(1, 12), Paragraph(name.title(), styles['Heading2'])])
                for item in datasets[name]:
                    for key, value in item.items():
                        story.append(Paragraph(escape(f'{key}: {value}'), styles['Normal']))
                    story.append(Spacer(1, 8))
        SimpleDocTemplate(output).build(story)
        data, mime = output.getvalue(), 'application/pdf'
    return Response(data, media_type=mime, headers={'Content-Disposition': f'attachment; filename="{report_name}-{dataset}-{job_id[:8]}.{fmt}"'})
