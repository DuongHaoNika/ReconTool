"""Telegram alerts and commands against a local fake Bot API; nothing leaves the machine."""
import asyncio

import pytest
from aiohttp import web
from fastapi.testclient import TestClient

from app import main, telegram, toolrunner

TOKEN = '123:secret-token'


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv('TELEGRAM_BOT_TOKEN', TOKEN)
    monkeypatch.setenv('TELEGRAM_CHAT_ID', '42')
    monkeypatch.setenv('PUBLIC_URL', 'https://recon.test/')


@pytest.fixture
def sent(monkeypatch):
    messages = []

    async def send(text, chat=None, attempts=3):
        messages.append((chat or telegram.chat_id(), text))
    monkeypatch.setattr(telegram, 'send', send)
    return messages


def job(**extra):
    return {'id': 'abc', 'domain': 'example.com', 'status': 'completed', 'created_at': '2026-01-02T03:04:05+00:00', 'action': 'discover', 'baseline_id': 'old', 'changes': [],
            'results': [{'hostname': 'new.example.com', 'status': 'web_alive'}, {'hostname': 'www.example.com', 'status': 'web_alive'}], **extra}


NEW = {'hostname': 'new.example.com', 'type': 'new'}
IP_ONLY = {'hostname': 'www.example.com', 'type': 'changed', 'fields': ['ips']}


def with_api(handler, action, monkeypatch):
    async def go():
        app = web.Application()
        app.router.add_post('/bot{token}/{method}', handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        monkeypatch.setattr(telegram, 'API', f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}')
        try:
            return await action()
        finally:
            await runner.cleanup()
    return asyncio.run(go())


def test_scheduled_scans_alert_only_on_meaningful_changes():
    assert not telegram.should_notify(job(schedule_id='s'))
    assert not telegram.should_notify(job(schedule_id='s', changes=[IP_ONLY]))
    assert not telegram.should_notify(job(schedule_id='s', changes=[NEW], baseline_id=None))
    assert telegram.should_notify(job(schedule_id='s', changes=[NEW]))
    assert telegram.should_notify(job(schedule_id='s', changes=[{**IP_ONLY, 'fields': ['ips', 'status']}]))
    assert telegram.should_notify(job(schedule_id='s', status='failed'))


def test_manual_scans_alert_when_finished_but_not_when_stopped_or_hand_picked():
    assert telegram.should_notify(job())
    assert not telegram.should_notify(job(status='cancelled'))
    assert not telegram.should_notify(job(action='check', selection=['a.example.com']))
    assert telegram.should_notify(job(action='check', selection=None))


def test_report_escapes_scanned_content(configured):
    text = telegram.report(job(changes=[NEW], scan_findings=[{'name': '<b>x</b> & y', 'severity': 'low'}], stages=[{'name': 'httpx', 'status': 'partial'}]))
    assert '1 host mới' in text and '<code>new.example.com</code>' in text
    assert '&lt;b&gt;x&lt;/b&gt; &amp; y' in text and 'Bước chưa xong: httpx' in text
    assert text.endswith('https://recon.test/results/abc')


def test_send_retries_rate_limit_and_trims_on_line_boundaries(configured, monkeypatch):
    calls, delays = [], []

    async def handler(request):
        calls.append(await request.json())
        if len(calls) == 1:
            return web.json_response({'ok': False, 'error_code': 429, 'description': 'slow down', 'parameters': {'retry_after': 7}}, status=429)
        return web.json_response({'ok': True, 'result': {}})

    real_sleep = asyncio.sleep
    monkeypatch.setattr(telegram.asyncio, 'sleep', lambda seconds: delays.append(seconds) or real_sleep(0))
    with_api(handler, lambda: telegram.send('\n'.join(['<b>' + 'x' * 500 + '</b>'] * 20)), monkeypatch)
    assert len(calls) == 2 and 7 in delays
    assert len(calls[1]['text']) <= 4096 and calls[1]['text'].endswith('</b>')
    assert calls[1]['chat_id'] == '42'


def test_errors_never_contain_the_token(configured, monkeypatch, capsys):
    monkeypatch.setattr(telegram, 'API', 'http://127.0.0.1:1')
    real_sleep = asyncio.sleep
    monkeypatch.setattr(telegram.asyncio, 'sleep', lambda seconds: real_sleep(0))
    assert asyncio.run(telegram.notify('hi')) is False
    output = capsys.readouterr().out
    assert 'Telegram:' in output and TOKEN not in output


def test_commands_answer_only_the_configured_chat(configured, sent):
    jobs = [job(status='running', stage_progress={'name': 'httpx', 'done': 5, 'total': 9})]

    def message(text, chat):
        return {'message': {'text': text, 'chat': {'id': chat}}}
    asyncio.run(telegram.handle(message('/status', 7), lambda: jobs))
    asyncio.run(telegram.handle(message('hello', 42), lambda: jobs))
    asyncio.run(telegram.handle({'edited_message': {}}, lambda: jobs))
    assert sent == []
    asyncio.run(telegram.handle(message('/status@my_bot', 42), lambda: jobs))
    asyncio.run(telegram.handle(message('/sessions', 42), lambda: jobs))
    assert 'httpx 5/9' in sent[0][1] and 'example.com' in sent[1][1]


def test_start_reveals_only_the_chat_id_during_setup(configured, sent, monkeypatch):
    monkeypatch.setenv('TELEGRAM_CHAT_ID', '')
    update = {'message': {'text': '/start', 'chat': {'id': -100}}}
    asyncio.run(telegram.handle(update, lambda: pytest.fail('must not read sessions')))
    asyncio.run(telegram.handle({'message': {'text': '/status', 'chat': {'id': -100}}}, lambda: pytest.fail('must not read sessions')))
    assert len(sent) == 1 and sent[0][0] == '-100' and 'TELEGRAM_CHAT_ID=-100' in sent[0][1]


def test_poll_acknowledges_updates_and_survives_bad_ones(configured, sent, monkeypatch):
    offsets = []

    async def handler(request):
        offsets.append((await request.json()).get('offset'))
        if len(offsets) == 1:
            return web.json_response({'ok': True, 'result': [{'update_id': 8, 'message': {'text': '/help', 'chat': {'id': 42}}}]})
        if len(offsets) == 3:
            monkeypatch.setenv('TELEGRAM_BOT_TOKEN', '')
        return web.json_response({'ok': True, 'result': [{'update_id': 9, 'message': {'text': '/sessions', 'chat': {'id': 42}}}] if len(offsets) == 2 else []})

    with_api(handler, lambda: asyncio.wait_for(telegram.poll(lambda: [{}]), 10), monkeypatch)
    assert offsets == [None, 9, 10]
    assert len(sent) == 1


def test_finished_scan_sends_one_alert_and_api_hides_secrets(configured, sent, tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DATA', tmp_path)
    monkeypatch.setattr(main, 'DB', tmp_path / 'recon.db')
    monkeypatch.setenv('WORKER_MODE', 'external')
    monkeypatch.delenv('APP_TOKEN', raising=False)
    with TestClient(main.app) as client:
        created = client.post('/api/jobs', json={'domain': 'example.com', 'sources': [], 'check_alive': False}).json()
        asyncio.run(main.drive(created, main.ScanRequest(**created['request'])))
        assert len(sent) == 1 and 'Hoàn tất' in sent[0][1]
        assert client.post('/api/telegram/test').json() == {'sent': True}
        response = client.get('/api/config')
        assert response.json()['telegram'] == {'token': True, 'chat': True}
        assert TOKEN not in response.text
        monkeypatch.setenv('TELEGRAM_CHAT_ID', '')
        assert client.post('/api/telegram/test').status_code == 422
    assert {'TELEGRAM_BOT_TOKEN', 'SHODAN_API_KEY'} <= set(toolrunner.SECRETS)
