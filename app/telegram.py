"""Telegram alerts and read-only commands. Disabled unless TELEGRAM_BOT_TOKEN is set."""
import asyncio
import os
from html import escape

import aiohttp

from app.targets import blocked_hosts

API = 'https://api.telegram.org'
STATUS = {'completed': '✅ Hoàn tất', 'partial': '⚠️ Hoàn tất một phần', 'failed': '❌ Lỗi', 'running': '▶️ Đang chạy', 'queued': '⏳ Đang đợi', 'cancelled': '⏹ Đã dừng', 'interrupted': '⏸ Gián đoạn'}
HOST_STATUS = {'web_alive': 'web phản hồi', 'dns_only': 'chỉ DNS', 'unresolved': 'không phân giải', 'blocked_private_ip': 'IP nội bộ', 'dns_error': 'lỗi DNS', 'not_checked': 'chưa kiểm tra', 'out_of_scope': 'ngoài scope', 'error': 'lỗi kiểm tra'}
HELP = '<b>ReconTool</b>\n/status – phiên đang chạy và hàng đợi\n/sessions – 5 phiên gần nhất\n/help – danh sách lệnh\n\nBot chỉ đọc dữ liệu. Tạo hoặc dừng phiên trong giao diện web.'
LIMIT = 4096


class TelegramError(Exception):
    pass


def token():
    return os.getenv('TELEGRAM_BOT_TOKEN', '').strip()


def chat_id():
    return os.getenv('TELEGRAM_CHAT_ID', '').strip()


def configured():
    return bool(token() and chat_id())


def link(job):
    base = os.getenv('PUBLIC_URL', '').strip() or f"http://localhost:{os.getenv('RECON_PORT', '').strip() or 8000}"
    return f"{base.rstrip('/')}/results/{job['id']}"


async def call(method, payload, timeout=15):
    """One Bot API call. Errors never include the URL, because it contains the token."""
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout), trust_env=False) as session:
            async with session.post(f'{API}/bot{token()}/{method}', json=payload) as response:
                data = await response.json(content_type=None)
    except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
        raise TelegramError(f'không kết nối được Telegram ({type(exc).__name__})') from None
    if not isinstance(data, dict) or not data.get('ok'):
        data = data if isinstance(data, dict) else {}
        error = TelegramError(str(data.get('description', 'phản hồi không hợp lệ'))[:200])
        error.code = data.get('error_code')
        error.retry_after = (data.get('parameters') or {}).get('retry_after')
        raise error
    return data['result']


async def send(text, chat=None, attempts=3):
    # Drop whole lines so an HTML tag is never cut in half.
    while len(text) > LIMIT and '\n' in text:
        text = text.rsplit('\n', 1)[0]
    payload = {'chat_id': chat or chat_id(), 'text': text, 'parse_mode': 'HTML', 'link_preview_options': {'is_disabled': True}}
    for attempt in range(attempts):
        try:
            return await call('sendMessage', payload)
        except TelegramError as exc:
            code = getattr(exc, 'code', None)
            # A 4xx other than rate limiting means bad token, chat or text; retrying cannot help.
            if attempt == attempts - 1 or (code and 400 <= code < 500 and code != 429):
                raise
            await asyncio.sleep(min(30, getattr(exc, 'retry_after', None) or 2 * (attempt + 1)))


def notable_changes(job):
    """Changes worth an alert. The first scan has no baseline, and IP-only changes are usually CDN rotation."""
    if not job.get('baseline_id'):
        return [], []
    changes = job.get('changes', [])
    new = [c['hostname'] for c in changes if c['type'] == 'new']
    changed = [c for c in changes if c['type'] == 'changed' and set(c.get('fields', [])) - {'ips'}]
    return new, changed


def should_notify(job):
    if job['status'] not in ('completed', 'partial', 'failed'):
        return False
    if job.get('schedule_id'):
        new, changed = notable_changes(job)
        return bool(new or changed or job.get('scan_findings')) or job['status'] == 'failed'
    # Checking a few hand-picked hosts happens while the user is watching the page.
    return job.get('action') != 'check' or job.get('selection') is None


def report(job):
    rows = job.get('results', [])
    by_host = {r['hostname']: r for r in rows}
    web = sum(r['status'] == 'web_alive' for r in rows)
    lines = [f"{STATUS[job['status']]} · <b>{escape(job['domain'])}</b>" + (' (theo lịch)' if job.get('schedule_id') else ''),
             f"{len(rows)} hostname · {web} web · {len(job.get('endpoints', []))} endpoint · {len(job.get('scan_findings', []))} finding"]
    if blocked := len(blocked_hosts(rows)):
        lines.append(f'⚠️ {blocked} host chỉ trả 403/429, có thể WAF đang chặn máy quét.')
    new, changed = notable_changes(job)
    if not job.get('baseline_id'):
        lines.append('Chưa có phiên hoàn tất trước đó để so sánh.')
    elif not new and not changed:
        lines.append('Không có thay đổi đáng kể.')
    if new:
        lines += ['', f'<b>{len(new)} host mới</b>']
        # Hosts that answer first: those are the ones to look at.
        order = sorted(new, key=lambda h: (by_host.get(h, {}).get('status') != 'web_alive', h))
        lines += [f"• <code>{escape(h)}</code> – {HOST_STATUS.get(by_host.get(h, {}).get('status'), 'không rõ')}" for h in order[:8]]
        if len(new) > 8:
            lines.append(f'… và {len(new) - 8} host khác')
    if changed:
        names = {'status': 'trạng thái', 'title': 'tiêu đề', 'technologies': 'công nghệ'}
        lines += ['', f'<b>{len(changed)} host thay đổi</b>']
        lines += [f"• <code>{escape(c['hostname'])}</code> – {', '.join(names[f] for f in c['fields'] if f in names)}" for c in changed[:5]]
        if len(changed) > 5:
            lines.append(f'… và {len(changed) - 5} host khác')
    if job.get('scan_findings'):
        lines += ['', '<b>Findings · cần xác minh</b>']
        lines += [f"• {escape(str(f.get('name'))[:80])} ({escape(str(f.get('severity')))})" for f in job['scan_findings'][:5]]
    unfinished = [s['name'] for s in job.get('stages', []) if s['status'] in ('failed', 'partial')]
    if unfinished:
        lines += ['', f"Bước chưa xong: {escape(', '.join(unfinished))}. Mở phiên và bấm Chạy tiếp."]
    return '\n'.join([*lines, '', escape(link(job))])


async def notify(text):
    """Best effort: a Telegram outage must never affect a scan."""
    if not configured():
        return False
    try:
        await send(text)
        return True
    except TelegramError as exc:
        print(f'Telegram: {exc}', flush=True)
        return False


async def notify_job(job):
    return await notify(report(job)) if configured() and should_notify(job) else False


def answer(command, jobs):
    """Reply to a command. jobs is newest first."""
    if command == '/status':
        active = [j for j in jobs if j['status'] in ('running', 'queued')]
        if not active:
            return 'Không có phiên nào đang chạy.'
        lines = []
        for job in active:
            step = job.get('stage_progress') or {'name': job.get('phase', ''), **job.get('progress', {})}
            detail = f" · {escape(str(step.get('name', '')))} {step.get('done', 0)}/{step.get('total', 0)}" if job['status'] == 'running' else ''
            lines.append(f"{STATUS[job['status']]} · <b>{escape(job['domain'])}</b>{detail}")
        return '\n'.join(lines)
    if command == '/sessions':
        return '\n\n'.join(f"{STATUS.get(j['status'], escape(j['status']))} · <b>{escape(j['domain'])}</b>\n{j['created_at'][:16].replace('T', ' ')} UTC · {len(j.get('results', []))} hostname\n{escape(link(j))}" for j in jobs[:5]) or 'Chưa có phiên nào.'
    return HELP


async def handle(update, load_jobs):
    message = update.get('message') or {}
    text, chat = message.get('text') or '', str((message.get('chat') or {}).get('id', ''))
    if not text.startswith('/') or not chat:
        return
    command = text.split()[0].split('@')[0].lower()
    if not chat_id():
        # Setup only: tell the user which ID to put in .env. Nothing about scans is revealed.
        if command == '/start':
            await send(f'Chat ID: <code>{chat}</code>\nĐặt <code>TELEGRAM_CHAT_ID={chat}</code> trong .env rồi chạy <code>docker compose up -d</code>.', chat)
        return
    if chat != chat_id():
        return
    await send(answer(command, load_jobs()), chat)


async def poll(load_jobs):
    """Long-poll for commands. Runs in the worker, which is the only consumer of getUpdates."""
    offset, last_error = None, ''
    while token():
        try:
            updates = await call('getUpdates', {'timeout': 25, 'allowed_updates': ['message'], **({'offset': offset} if offset else {})}, timeout=40)
            last_error = ''
            for update in updates:
                offset = update['update_id'] + 1
                await handle(update, load_jobs)
        except TelegramError as exc:
            if str(exc) != last_error:
                last_error = str(exc)
                print(f'Telegram: {exc}', flush=True)
            await asyncio.sleep(60 if getattr(exc, 'code', None) in (401, 404, 409) else 10)
        except (KeyError, TypeError, ValueError) as exc:
            print(f'Telegram: bỏ qua tin nhắn lỗi ({type(exc).__name__})', flush=True)
