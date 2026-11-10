"""Single durable worker; SQLite queue is shared with the API container."""
import asyncio
import json
import os
import signal
from datetime import datetime, timedelta, timezone

from app import main


async def tick_schedules():
    for item in main.list_schedules():
        if not item['enabled'] or item['next_run'] > datetime.now(timezone.utc).isoformat():
            continue
        # At most one pending run per schedule, never replay a backlog after downtime.
        with main.connection() as conn:
            pending = [json.loads(r[0]) for r in conn.execute('SELECT body FROM jobs')]
        if any(j.get('schedule_id') == item['id'] and j['status'] in ('queued', 'running') for j in pending):
            continue
        try:
            job = await main.create_job(main.ScanRequest(**item['scan']))
            job['schedule_id'] = item['id']
            main.save(job)
            item['last_job_id'] = job['id']
            item.pop('error', None)
        except Exception as exc:
            item['error'] = str(getattr(exc, 'detail', type(exc).__name__))[:300]
        item['next_run'] = (datetime.now(timezone.utc) + timedelta(hours=item['interval_hours'])).isoformat()
        main.persist('schedules', item)


async def serve():
    os.environ['WORKER_MODE'] = 'external'
    main.init_db()
    with main.connection() as conn:
        old = conn.execute('SELECT body FROM jobs').fetchall()
    for row in old:
        job = json.loads(row[0])
        if job['status'] == 'running' or (job['status'] == 'queued' and not job.get('request') and job.get('action') != 'check'):
            job['status'] = 'interrupted'
            job['warnings'].append('Worker khởi động lại; giữ kết quả đã lưu.')
            main.save(job)
    running = asyncio.current_task()
    loop = asyncio.get_running_loop()
    async def heartbeat():
        while True:
            (main.DATA / 'worker-heartbeat').touch()
            await asyncio.sleep(5)
    pulse = asyncio.create_task(heartbeat())
    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(signum, running.cancel)
        except (NotImplementedError, ValueError):
            pass
    try:
        while True:
            await tick_schedules()
            with main.connection() as conn:
                rows = conn.execute('SELECT body FROM jobs ORDER BY rowid').fetchall()
            job = next((j for row in rows if (j := json.loads(row[0]))['status'] == 'queued'), None)
            if not job:
                await asyncio.sleep(1)
                continue
            if main.is_cancelled(job['id']):
                job['status'] = 'cancelled'
                main.save(job)
                continue
            try:
                request = main.ScanRequest(**job['request']) if job.get('action') != 'check' else None
                await main.drive(job, request, job.get('selection'), job.get('check_shodan', (job.get('request') or {}).get('shodan', False)))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                job['status'] = 'failed'
                job['warnings'].append('Worker: ' + type(exc).__name__)
                main.save(job)
    except asyncio.CancelledError:
        pass
    finally:
        pulse.cancel()
        await asyncio.gather(pulse, return_exceptions=True)


if __name__ == '__main__':
    asyncio.run(serve())
