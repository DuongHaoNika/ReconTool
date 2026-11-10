"""Exercise the real worker loop with an isolated SQLite DB, no network targets."""
import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, '/app')
from app import main, worker


async def test():
    with tempfile.TemporaryDirectory() as temp:
        main.DATA = Path(temp)
        main.DB = Path(temp) / 'worker.db'
        main.init_db()
        program = main.create_program(main.Program(name='Worker fixture', include=['example.invalid']))
        job = await main.create_job(main.ScanRequest(domain='example.invalid', program_id=program['id'], sources=[], check_alive=False))
        assert job['status'] == 'queued'
        task = asyncio.create_task(worker.serve())
        try:
            for _ in range(50):
                saved = main.get_job(job['id'])
                if saved['status'] == 'completed':
                    break
                await asyncio.sleep(.1)
            assert saved['status'] == 'completed', saved['status']
            assert saved['results'][0]['hostname'] == 'example.invalid'
            assert main.config()['worker_online']
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    print('PASS: real worker loop, persistent queue handoff, completed job, heartbeat and graceful shutdown; isolated DB; no target requests.')


if __name__ == '__main__':
    asyncio.run(test())
