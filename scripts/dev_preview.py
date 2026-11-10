"""Development-only preview while Docker images are building."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ['DATA_DIR'] = 'artifacts/preview-data'
env = Path('.env')
if env.exists():
    for line in env.read_text(encoding='utf-8-sig').splitlines():
        if line.startswith('APP_TOKEN='):
            os.environ['APP_TOKEN'] = line.split('=', 1)[1].strip().strip('\"\'')
import uvicorn
uvicorn.run('app.main:app', host='127.0.0.1', port=8002, log_level='warning')
