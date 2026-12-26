"""Marks and notes belong to hostnames, so they outlive sessions, and never leave in a report unasked."""
import csv
import io

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DATA', tmp_path)
    monkeypatch.setattr(main, 'DB', tmp_path / 'recon.db')
    monkeypatch.setenv('WORKER_MODE', 'external')
    monkeypatch.delenv('APP_TOKEN', raising=False)
    with TestClient(main.app) as value:
        for job_id in ('one', 'two'):
            main.save({'id': job_id, 'domain': 'example.com', 'created_at': '2026-01-01', 'status': 'completed', 'warnings': [], 'results': [{'hostname': h, 'status': 'web_alive', 'sources': ['manual']} for h in ('a.example.com', 'b.example.com')]})
        yield value


def put(client, **body):
    return client.put('/api/reviews', json=body)


def test_marks_merge_and_survive_session_changes(client):
    assert put(client, hosts=['A.example.com'], note='thử /admin').status_code == 200
    assert put(client, hosts=['a.example.com', 'b.example.com'], status='issue').status_code == 200
    assert put(client, hosts=['a.other.test'], status='skipped').status_code == 200
    # A worker rewriting the session must not touch them, and they are not stored in it.
    main.save(main.get_job('one'))
    assert client.delete('/api/jobs/one').status_code == 204
    reviews = client.get('/api/jobs/two').json()['reviews']
    assert set(reviews) == {'a.example.com', 'b.example.com'}
    assert reviews['a.example.com']['note'] == 'thử /admin' and reviews['a.example.com']['status'] == 'issue'
    assert 'reviews' not in main.get_job('two')
    assert put(client, hosts=['a.example.com'], note='').json()['a.example.com']['status'] == 'issue'


@pytest.mark.parametrize('body', [{'hosts': [], 'status': 'issue'}, {'hosts': ['a.example.com']}, {'hosts': ['a.example.com'], 'status': 'done'}, {'hosts': ['not a host'], 'status': 'issue'},
                                  {'hosts': ['a.example.com', 'b.example.com'], 'note': 'x'}, {'hosts': ['a.example.com'], 'note': 'x' * 4001}])
def test_invalid_reviews_are_rejected(client, body):
    assert put(client, **body).status_code == 422


def test_notes_are_exported_only_when_chosen(client):
    put(client, hosts=['a.example.com'], status='issue', note='=ghi chú riêng')
    keys = [f['key'] for f in client.get('/api/jobs/one/export-fields').json()['fields']]
    assert 'review' in keys and 'review_note' in keys
    for url in ('csv', 'json', 'csv?columns=hostname,status'):
        assert 'ghi chú riêng' not in client.get('/api/jobs/one/export/' + url).content.decode('utf-8-sig')
    text = client.get('/api/jobs/one/export/csv?columns=hostname,review,review_note').content.decode('utf-8-sig')
    assert list(csv.reader(io.StringIO(text)))[1:] == [['a.example.com', 'Có lỗi', "'=ghi chú riêng"], ['b.example.com', 'Chưa xem', '']]
    assert client.get('/api/jobs/one/export/json?columns=hostname,review').json()[0] == {'hostname': 'a.example.com', 'review': 'Có lỗi'}


def test_reviews_need_the_access_token(client, monkeypatch):
    monkeypatch.setenv('APP_TOKEN', 'secret')
    assert put(client, hosts=['a.example.com'], status='issue').status_code == 401
