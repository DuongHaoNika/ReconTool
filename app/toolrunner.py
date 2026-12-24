import asyncio
import json
import os
import shutil
import re
import signal
import sys
from pathlib import Path
from app.research import NATIVE_TOOLS
from app.scanner import SECRETS

VERSIONS = {'subfinder': '2.6.8', 'dnsx': '1.2.1', 'httpx': '1.6.10', 'katana': '1.1.2', 'gau': '2.2.4', 'nuclei': '3.3.10', 'ffuf': '2.1.0', 'amass': '4.2.0', 'puredns': '2.1.1', 'massdns': '1.1.0', 'dnsgen': '1.0.4', 'arjun': '2.2.7'}
LIMIT = 12 * 1024 * 1024


class ToolTimeout(TimeoutError):
    """Carries whatever the tool printed before it was stopped."""
    def __init__(self, output=''):
        super().__init__('tool timeout')
        self.output = output


async def run_tool(tool, args, stdin='', timeout=120, cwd=None, proxy=None):
    if not shutil.which(tool):
        raise RuntimeError(f'{tool}: chưa cài binary; dùng image Docker mới')
    args = list(args)
    if tool == 'httpx':
        args += ['-rstr', '262144', '-rsts', '262144']
    elif tool == 'katana':
        args += ['-mrs', '262144']
    elif tool == 'nuclei':
        args += ['-rsr', '262144', '-rss', '262144']
    # No shell, no user-supplied flags or template paths.
    env = {k: v for k, v in os.environ.items() if k not in SECRETS and 'PROXY' not in k.upper()}
    env['DISABLE_TELEMETRY'] = 'true'
    command = [tool]
    if tool == 'dnsgen':
        command = [sys.executable, str(Path(__file__).with_name('dnsgen_entry.py'))]
    if tool == 'arjun':
        from urllib.parse import urlsplit
        parsed = urlsplit(proxy or '')
        if parsed.scheme != 'http' or parsed.hostname != '127.0.0.1' or not parsed.port:
            raise ValueError('Arjun requires the local scope proxy')
        env['RECON_SCOPE_PROXY'] = proxy
        command = [sys.executable, str(Path(__file__).with_name('arjun_entry.py'))]
    process = await asyncio.create_subprocess_exec(*command, *[str(a) for a in args], stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, cwd=cwd, env=env, start_new_session=os.name != 'nt')

    captured = []

    async def read(stream, chunks):
        size = 0
        while chunk := await stream.read(65536):
            size += len(chunk)
            if size > LIMIT:
                raise RuntimeError(f'{tool}: output vượt 12 MiB')
            chunks.append(chunk)
        return b''.join(chunks)

    async def collect():
        async def feed():
            try:
                process.stdin.write(stdin.encode())
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                process.stdin.close()
        out, err, _ = await asyncio.gather(read(process.stdout, captured), read(process.stderr, []), feed())
        await process.wait()
        if process.returncode:
            detail = re.sub(r'\x1b\[[0-9;]*m', '', err.decode(errors='replace'))
            for index, arg in enumerate(args):
                if str(arg) in ('-H', '--headers') and index + 1 < len(args):
                    header = str(args[index + 1])
                    detail = detail.replace(header, '[header redacted]')
                    if ':' in header:
                        value = header.split(':', 1)[1].strip()
                        if value:
                            detail = detail.replace(value, '[redacted]')
            detail = detail[-700:].strip()
            raise RuntimeError(f'{tool}: exit {process.returncode}: {detail or "không có chi tiết lỗi"}')
        return out.decode(errors='replace')
    try:
        return await asyncio.wait_for(collect(), timeout)
    except TimeoutError:
        raise ToolTimeout(b''.join(captured).decode(errors='replace')) from None
    finally:
        if process.returncode is None:
            if os.name != 'nt':
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                process.kill()
            await process.wait()


def json_lines(output):
    result = []
    for line in output.splitlines():
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                result.append(value)
        except ValueError:
            pass
    return result


def capabilities():
    result = {**{name: {'installed': bool(shutil.which(name)), 'version': version} for name, version in VERSIONS.items()}, **{name: {'installed': True, 'version': 'native-v1'} for name in NATIVE_TOOLS}}
    result['puredns']['installed'] &= result['massdns']['installed']
    result['param_miner'] = {'installed': False, 'version': 'Burp extension', 'mode': 'export/import'}
    return result


def header_args(scope, flag='-H'):
    return [arg for name, value in scope.headers.items() for arg in (flag, f'{name}: {value}')]
