"""Run upstream Arjun with a mandatory proxy, bounded bodies and request budget."""
import json
import os
from pathlib import Path
import runpy
import threading

import requests

proxy = os.environ['RECON_SCOPE_PROXY']
original = requests.sessions.Session.request
lock = threading.Lock()
used = 0
limit = 80


class BudgetExceeded(BaseException):
    pass


def bounded(self, method, url, **kwargs):
    global used
    with lock:
        if used >= limit:
            raise BudgetExceeded()
        used += 1
        Path('arjun-budget.json').write_text(json.dumps({'requests': used, 'limit': limit, 'exhausted': False}))
    if method.upper() not in ('GET', 'HEAD', 'OPTIONS'):
        raise BudgetExceeded()
    self.trust_env = False
    kwargs.update(proxies={'http': proxy, 'https': proxy}, allow_redirects=False, stream=True, timeout=10)
    response = original(self, method, url, **kwargs)
    chunks, size = [], 0
    try:
        for chunk in response.iter_content(16384):
            size += len(chunk)
            if size > 262144:
                raise requests.RequestException('Response exceeds 256 KiB')
            chunks.append(chunk)
        response._content = b''.join(chunks)
        response._content_consumed = True
        return response
    finally:
        response.close()


requests.sessions.Session.request = bounded
exhausted = False
try:
    runpy.run_module('arjun', run_name='__main__')
except BudgetExceeded:
    exhausted = True
finally:
    Path('arjun-budget.json').write_text(json.dumps({'requests': used, 'limit': limit, 'exhausted': exhausted}))
