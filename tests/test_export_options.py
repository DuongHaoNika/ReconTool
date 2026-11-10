import csv
import io

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from app import main


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DB', tmp_path / 'recon.db')
    monkeypatch.setenv('APP_TOKEN', '')
    monkeypatch.setenv('WORKER_MODE', 'external')
    with TestClient(main.app) as client:
        hosts = [('a-dns.example.com', 'dns_only'), ('z-alive.example.com', 'web_alive'), ('b-alive.example.com', 'web_alive'), ('c-error.example.com', 'error')]
        main.save({'id': 'export-options', 'domain': 'example.com', 'created_at': '2026-11-10', 'status': 'completed', 'warnings': ['do-not-export-warning a-dns.example.com'], 'scope': {'headers': {'X-Researcher': 'do-not-export-metadata'}}, 'stages': [{'name': 'all-hosts'}],
                   'results': [{'hostname': host, 'status': status, 'sources': ['manual'], 'ips': ['8.8.8.8'], 'title': 'do-not-export-title'} for host, status in hosts],
                   'endpoints': [{'url': 'https://' + host + '/api', 'method': 'GET', 'sources': ['gau'], 'status': None} for host, _ in hosts],
                   'scan_findings': [{'url': 'https://' + host + '/', 'name': host, 'severity': 'info'} for host, _ in hosts],
                   'changes': [{'hostname': host, 'type': 'new'} for host, _ in hosts]})
        yield client


BASE = '/api/jobs/export-options/export/'


def test_field_choices_and_counts_are_host_scoped_and_authenticated(client, monkeypatch):
    fields = client.get('/api/jobs/export-options/export-fields').json()
    assert {'hostname', 'status', 'ips', 'hidden_parameters'} <= {f['key'] for f in fields['fields']}
    assert next(s['count'] for s in fields['statuses'] if s['value'] == 'web_alive') == 2
    host = client.get('/api/jobs/export-options/export-fields?host=a-dns.example.com').json()
    assert host['total'] == 1
    assert next(s['count'] for s in host['statuses'] if s['value'] == 'web_alive') == 0
    monkeypatch.setenv('APP_TOKEN', 'test-token')
    assert client.get('/api/jobs/export-options/export-fields').status_code == 401


@pytest.mark.parametrize('fmt,delimiter', [('csv', ','), ('txt', '\t')])
def test_selected_columns_and_alive_filter_in_text_formats(client, fmt, delimiter):
    response = client.get(BASE + fmt + '?columns=status,hostname&status=web_alive&sort=hostname')
    records = list(csv.DictReader(io.StringIO(response.content.decode('utf-8-sig')), delimiter=delimiter))
    assert len(records) == 2
    assert list(records[0]) == ['status', 'hostname']
    assert [r['hostname'] for r in records] == ['b-alive.example.com', 'z-alive.example.com']
    assert all(r['status'] == 'web_alive' for r in records)
    assert 'do-not-export' not in response.text


def test_selected_excel_has_only_selected_sheet_and_columns(client):
    response = client.get(BASE + 'xlsx?columns=hostname,status&status=web_alive')
    book = load_workbook(io.BytesIO(response.content))
    assert book.sheetnames == ['Subdomains']
    rows = list(book['Subdomains'].values)
    assert rows[0] == ('hostname', 'status') and len(rows) == 3
    assert {row[0] for row in rows[1:]} == {'b-alive.example.com', 'z-alive.example.com'}


def test_json_projection_keeps_native_types_and_deduplicates_columns(client):
    response = client.get(BASE + 'json?columns=status,hostname,ips,status&status=web_alive')
    rows = response.json()
    assert len(rows) == 2 and list(rows[0]) == ['status', 'hostname', 'ips']
    assert rows[0]['ips'] == ['8.8.8.8']
    assert 'do-not-export' not in response.text


def test_host_export_projection_does_not_append_unselected_datasets(client):
    for fmt in ('json', 'csv', 'txt'):
        response = client.get(BASE + fmt + '?host=b-alive.example.com&columns=hostname,status')
        assert response.status_code == 200
        assert 'b-alive.example.com' in response.text
        assert '/api' not in response.text and 'pipeline_findings' not in response.text
        assert 'do-not-export' not in response.text


def test_full_report_filter_applies_to_all_datasets(client):
    response = client.get(BASE + 'json?status=web_alive')
    report = response.json()
    for name in ('results', 'endpoints', 'scan_findings', 'changes'):
        assert len(report[name]) == 2
    assert 'a-dns.example.com' not in response.text and 'c-error.example.com' not in response.text
    assert 'do-not-export-warning' not in response.text and 'do-not-export-metadata' not in response.text and 'stages' not in report


def test_related_endpoint_filter_uses_asset_status(client):
    rows = client.get(BASE + 'json?dataset=endpoints&columns=url,status&status=web_alive').json()
    assert len(rows) == 2 and all(row['status'] is None for row in rows)
    assert all('alive.example.com' in row['url'] for row in rows)


@pytest.mark.parametrize('query', ['columns=', 'columns=hostname,,status', 'columns=scope', 'dataset=endpoints&columns=ips', 'status=invalid', 'sort=invalid'])
def test_invalid_export_options_rejected(client, query):
    assert client.get(BASE + 'json?' + query).status_code == 422


def test_empty_filtered_exports_keep_column_headers(client):
    query = '?columns=hostname,status&status=unresolved'
    assert client.get(BASE + 'json' + query).json() == []
    assert client.get(BASE + 'csv' + query).content.decode('utf-8-sig').strip() == 'hostname,status'
    book = load_workbook(io.BytesIO(client.get(BASE + 'xlsx' + query).content))
    assert list(book['Subdomains'].values) == [('hostname', 'status')]


def test_status_sort_and_hostname_ties(client):
    assert [r['hostname'] for r in client.get(BASE + 'json?columns=hostname&sort=status_asc').json()] == ['b-alive.example.com', 'z-alive.example.com', 'a-dns.example.com', 'c-error.example.com']
    assert [r['hostname'] for r in client.get(BASE + 'json?columns=hostname&sort=status_desc').json()] == ['c-error.example.com', 'a-dns.example.com', 'b-alive.example.com', 'z-alive.example.com']
    assert [r['hostname'] for r in client.get('/api/jobs/export-options').json()['results']] == ['a-dns.example.com', 'z-alive.example.com', 'b-alive.example.com', 'c-error.example.com']


def test_pdf_respects_projection_and_filter(client, monkeypatch):
    import reportlab.platypus
    original = reportlab.platypus.SimpleDocTemplate
    monkeypatch.setattr(reportlab.platypus, 'SimpleDocTemplate', lambda *args, **kwargs: original(*args, pageCompression=0, **kwargs))
    response = client.get(BASE + 'pdf?columns=hostname,status&status=web_alive')
    assert response.content.startswith(b'%PDF')
    assert b'b-alive.example.com' in response.content and b'z-alive.example.com' in response.content
    assert b'a-dns.example.com' not in response.content and b'c-error.example.com' not in response.content
    assert b'do-not-export' not in response.content
