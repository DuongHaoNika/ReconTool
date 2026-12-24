"""Batching, checkpoints and time budgets, so long scans keep what they finish and can resume."""
import asyncio
import json
import math
import os
from pathlib import Path

DEFAULT_SCOPE = {'exclude': [], 'rate': 2, 'ports': [80, 443], 'headers': {}}


class PartialStage(Exception):
    """Some batches of a stage failed; the results of the others are kept."""
    def __init__(self, count, message):
        super().__init__(message)
        self.count = count


class Checkpoint:
    """Finished items per stage, stored beside the run's files rather than in the job body."""
    def __init__(self, data_dir, job_id):
        self.path = Path(data_dir) / 'runs' / job_id / 'checkpoint.json'
        try:
            self.data = json.loads(self.path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            self.data = {}

    def reset(self):
        self.data = {}
        self.path.unlink(missing_ok=True)

    def get(self, stage):
        entry = self.data.get(stage, {})
        return set(entry.get('done', [])), entry.get('count', 0)

    def put(self, stage, done, count):
        self.data[stage] = {'done': sorted(done), 'count': count}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix('.tmp')
        temporary.write_text(json.dumps(self.data), encoding='utf-8')
        os.replace(temporary, self.path)


def describe(exc):
    if isinstance(exc, TimeoutError):
        return 'hết thời gian'
    return str(exc)[:200] if isinstance(exc, (RuntimeError, ValueError)) else type(exc).__name__


async def run_batches(name, items, size, action, checkpoint, progress, cancelled, enough=None):
    """Run action(batch) over items not finished yet. Failed batches stay pending for a resume."""
    items = list(dict.fromkeys(items))
    done, count = checkpoint.get(name)
    pending = [item for item in items if item not in done]
    attempted = len(items) - len(pending)
    failures, streak, succeeded = [], 0, attempted > 0
    progress(attempted, len(items))
    for start in range(0, len(pending), size):
        if cancelled():
            raise asyncio.CancelledError
        if enough and enough():
            break
        batch = pending[start:start + size]
        try:
            count += await action(batch)
            done.update(batch)
            succeeded, streak = True, 0
        except (RuntimeError, ValueError, OSError, TimeoutError) as exc:
            failures.append((exc, len(batch)))
            streak += 1
        attempted += len(batch)
        # Save results first: a crash in between only repeats one batch, and merging is idempotent.
        progress(attempted, len(items))
        checkpoint.put(name, done, count)
        if streak >= 3:
            break
    if failures:
        if not succeeded:
            raise failures[0][0]
        missing = sum(item not in done for item in items)
        raise PartialStage(count, f'{missing}/{len(items)} mục chưa xong ({describe(failures[0][0])}); bấm Chạy tiếp để làm phần còn lại')
    return count


def estimate(hosts, options, scope, check=True, live=None):
    """Typical seconds per stage. A guide for the user, never used as a limit.

    live is the number of hosts that resolve; before a check it is assumed to be 40%.
    """
    live = math.ceil(hosts * .4) if live is None else live
    rate, ports, cap = max(1, scope.get('rate', 2)), len(scope.get('ports', [80, 443])), options.get('max_urls', 100)
    gap, urls = 1 / rate, min(cap, live * 2)
    costs = {
        'dnsx': 3 * hosts * gap, 'ports': min(cap, 100, hosts) * ports * (gap + .5), 'httpx': live * ports * 1.5 * gap,
        'gau': min(cap, 30, hosts) * 8, 'katana': urls * 10, 'javascript': min(cap, 50, urls) * (gap + .5), 'screenshots': min(cap, 50, live) * 5,
        'nuclei': urls * (1 if options.get('nuclei_profile', 'technology') == 'technology' else 2) * gap, 'ffuf': min(cap, 20, urls) * 25 * gap,
        'verify': cap * (gap + .5), 'arjun': min(cap, 3) * 80 * gap, 'triage': 1,
    }
    stages = {name: round(cost) for name, cost in costs.items() if options.get(name)}
    if check:
        stages = {'check': round(hosts * .5 + live * (2 * gap + 1)), **stages}
    return {'hosts': hosts, 'stages': stages, 'total': sum(stages.values())}
