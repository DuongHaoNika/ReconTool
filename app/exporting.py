"""Export filtering/projection shared by every format."""
from urllib.parse import urlsplit

STATUSES = ['web_alive', 'dns_only', 'not_checked', 'unresolved', 'dns_error', 'blocked_private_ip', 'out_of_scope', 'error']
STATUS_LABELS = dict(zip(STATUSES, ['Web phản hồi', 'Chỉ DNS', 'Chưa kiểm tra', 'Không phân giải', 'Lỗi DNS', 'IP bị chặn', 'Ngoài scope', 'Lỗi kiểm tra']))
REVIEW_LABELS = {'new': 'Chưa xem', 'reviewing': 'Đang xem', 'issue': 'Có lỗi', 'skipped': 'Bỏ qua'}
REVIEW_FIELDS = ('review', 'review_note')
LABELS = {'review': 'Đánh dấu', 'review_note': 'Ghi chú của bạn', 'hostname': 'Subdomain', 'status': 'Trạng thái', 'ips': 'Địa chỉ IP', 'sources': 'Nguồn dữ liệu', 'http': 'HTTP / HTTPS', 'technologies': 'Công nghệ', 'findings': 'Lưu ý bảo mật', 'shodan': 'Shodan', 'errors': 'Lỗi', 'checked_at': 'Thời gian kiểm tra', 'title': 'Tiêu đề', 'dnsx': 'DNS / CNAME', 'wildcard_candidate': 'Nghi ngờ wildcard', 'httpx': 'Chi tiết httpx', 'first_seen': 'Xuất hiện lần đầu', 'last_seen': 'Ghi nhận lần cuối', 'change': 'Thay đổi', 'screenshot': 'Ảnh chụp', 'port_scan': 'Cổng TCP', 'research': 'Ưu tiên nghiên cứu', 'hidden_parameters': 'Tham số ẩn', 'puredns': 'Xác minh DNS', 'url': 'URL', 'method': 'Method', 'parameters': 'Tham số', 'verified': 'Đã quan sát HTTP', 'discovered_at': 'Thời gian phát hiện', 'verification': 'Kiểm tra HEAD', 'evidence_url': 'URL bằng chứng', 'tags': 'Phân loại', 'route_group': 'Nhóm route', 'name': 'Tên phát hiện', 'tool': 'Công cụ', 'severity': 'Mức độ', 'evidence': 'Bằng chứng', 'template_id': 'Template', 'type': 'Loại thay đổi', 'note': 'Ghi chú'}
DEFAULT_FIELDS = {'endpoints': ['url', 'hostname', 'method', 'parameters', 'sources', 'status', 'verified'], 'findings': ['name', 'url', 'tool', 'severity', 'evidence', 'status'], 'changes': ['hostname', 'type', 'fields', 'before', 'after', 'note']}


def item_host(item):
    try:
        return urlsplit(item['url']).hostname if item.get('url') else item.get('hostname', '')
    except ValueError:
        return ''


def filter_status(job, status):
    if not status:
        return job
    assets = [r for r in job['results'] if r['status'] == status]
    hosts = {r['hostname'] for r in assets}
    # Global metadata may mention unrelated hosts; retain only report identity.
    return {**{k: job[k] for k in ('id', 'domain', 'created_at', 'status', 'baseline_id', 'export_host') if k in job}, 'export_filter': status, 'warnings': [], 'results': assets, 'endpoints': [r for r in job.get('endpoints', []) if item_host(r) in hosts], 'scan_findings': [r for r in job.get('scan_findings', []) if item_host(r) in hosts], 'changes': [r for r in job.get('changes', []) if r.get('hostname') in hosts]}


def sorted_rows(rows, assets, order):
    if not order:
        return rows
    ranks = {r['hostname']: STATUSES.index(r['status']) if r['status'] in STATUSES else len(STATUSES) for r in assets}
    direction = -1 if order == 'status_desc' else 1
    return sorted(rows, key=lambda r: ((ranks.get(item_host(r), len(STATUSES)) * direction) if order.startswith('status_') else 0, (item_host(r) or '').lower(), r.get('url', '')))
