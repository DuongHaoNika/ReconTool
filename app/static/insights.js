// Turns stored observations into review signals and chart facets. Pure functions, no DOM.
// Signals are hints about where to look first, not confirmed vulnerabilities.
export const SIGNALS = {
  finding: {short: 'Finding', label: 'Finding tự động', weight: 45, why: 'Công cụ quét báo có phát hiện', next: 'Mở kết quả và xác minh bằng chứng.'},
  takeover: {short: 'CNAME treo', label: 'CNAME treo', weight: 40, why: 'CNAME trỏ tới dịch vụ cho phép đăng ký lại tên, và tên đó không còn phân giải', next: 'Kiểm tra dịch vụ đích còn được sở hữu không.'},
  cve: {short: 'CVE', label: 'CVE theo IP', weight: 30, why: 'Shodan ghi nhận CVE ở IP này', next: 'Đối chiếu phiên bản thật; CVE thuộc IP, chưa chắc thuộc host.'},
  internal: {short: 'IP nội bộ', label: 'Lộ IP nội bộ', weight: 25, why: 'DNS trả về IP không công khai', next: 'Xem bản ghi DNS có để lộ sơ đồ mạng nội bộ không.'},
  admin: {short: 'Quản trị', label: 'Quản trị / nội bộ', weight: 20, why: 'Tên gợi ý trang quản trị, đăng nhập hoặc công cụ nội bộ', next: 'Xem trang có yêu cầu đăng nhập đúng cách không.'},
  nonprod: {short: 'Thử nghiệm', label: 'Môi trường thử nghiệm', weight: 20, why: 'Tên gợi ý dev, test, staging hoặc tương tự', next: 'Tìm chế độ debug, dữ liệu mẫu, cấu hình lỏng hơn bản chính.'},
  input: {short: 'Tham số', label: 'Có tham số', weight: 15, why: 'Có endpoint nhận tham số', next: 'Xem nhóm route và tham số trong kết quả host.'},
  restricted: {short: '401/403', label: 'Chặn truy cập 401/403', weight: 15, why: 'Máy chủ từ chối truy cập', next: 'Xác định đây là ứng dụng thật hay chỉ là WAF/CDN chặn.'},
  error5xx: {short: '5xx', label: 'Lỗi máy chủ 5xx', weight: 15, why: 'Máy chủ trả lỗi', next: 'Xem trang lỗi có lộ thông tin hay cấu hình hỏng không.'},
  stale: {short: 'CNAME hỏng', label: 'CNAME hỏng', weight: 15, why: 'CNAME trỏ ra tên miền ngoài không còn phân giải', next: 'Kiểm tra tên miền đích đã hết hạn chưa, và ai đang quản lý dịch vụ đó.'},
  fresh: {short: 'Mới', label: 'Mới xuất hiện', weight: 15, why: 'Chưa có trong phiên trước', next: 'Tài sản mới thường ít được rà soát hơn.'},
  plain: {short: 'Chỉ HTTP', label: 'Chỉ có HTTP', weight: 10, why: 'Trả nội dung qua HTTP, không thấy HTTPS', next: 'Xem có trang đăng nhập hoặc dữ liệu nhạy cảm qua HTTP không.'}
};
const set = text => new Set(text.split(' '));
const NONPROD = set('dev devel development test testing tst staging stage stg uat sit integ int qa sandbox beta alpha canary demo preprod nonprod preview');
const ADMIN = set('admin administrator internal intranet jenkins git gitlab github grafana kibana prometheus vpn sso auth idp login db database mysql postgres redis elastic jira confluence backup console phpmyadmin cpanel argocd vault sonar nexus registry');
const NAMES = [
  ['Quản trị / nội bộ', ADMIN], ['Thử nghiệm', NONPROD],
  ['API', set('api apis graphql rest gateway gw websocket ws rpc')],
  ['Email', set('mail email smtp imap pop mx webmail exchange autodiscover')],
  ['CDN / tệp tĩnh', set('cdn static assets images img media files download edge')]
];
const HTTP_TEXT = {200: 'Thành công', 204: 'Không nội dung', 301: 'Chuyển hướng', 302: 'Chuyển hướng', 303: 'Chuyển hướng', 307: 'Chuyển hướng', 308: 'Chuyển hướng', 400: 'Yêu cầu sai', 401: 'Cần đăng nhập', 403: 'Bị từ chối', 404: 'Không tìm thấy', 410: 'Đã gỡ', 500: 'Lỗi máy chủ', 501: 'Chưa hỗ trợ', 502: 'Lỗi gateway', 503: 'Tạm ngưng', 504: 'Quá thời gian', 525: 'Lỗi TLS'};

function words(host, domain) {
  const name = host.toLowerCase();
  const prefix = name === domain ? '' : name.endsWith('.' + domain) ? name.slice(0, -domain.length - 1) : name;
  return prefix.split(/[^a-z]+/).filter(Boolean);
}
// Tools report the same product with different casing (cloudflare, Cloudflare); keep the first spelling seen.
const spelling = new Map();
function techName(name) {
  const key = String(name).toLowerCase();
  if (!spelling.has(key)) spelling.set(key, String(name));
  return spelling.get(key);
}
// Services where anyone can register a released name, so an unresolved target may be claimable.
const CLAIMABLE = /(^|\.)(azurewebsites\.net|cloudapp\.net|cloudapp\.azure\.com|trafficmanager\.net|azureedge\.net|azure-api\.net|azurecontainer\.io|azurecr\.io|azurehdinsight\.net|(blob\.core|database|search|servicebus|redis\.cache)\.windows\.net|elasticbeanstalk\.com)$/;
// Names here are assigned by the provider or tied to a contract; a dead one is leftover DNS, not a lead.
const ASSIGNED = /(^|\.)(edgekey(-staging)?\.net|edgesuite(-staging)?\.net|akamai[a-z-]*\.net|cloudfront\.net|amazonaws\.com|lync\.com|outlook\.com|office\.com)$/;
function danglingCname(row, domain) {
  if (!['unresolved', 'dns_error'].includes(row.status)) return null;
  const chain = (row.dnsx?.cname || []).map(name => name.toLowerCase().replace(/\.$/, '')).filter(name => name !== domain && !name.endsWith('.' + domain));
  if (chain.some(name => CLAIMABLE.test(name))) return 'takeover';
  return !chain.length || ASSIGNED.test(chain.at(-1)) ? null : 'stale';
}
const any = (list, wanted) => list.some(word => wanted.has(word));

export function analyse(host, job) {
  const row = host.row, domain = (job.domain || '').toLowerCase(), tokens = words(host.id, domain);
  const responses = [...(row.http || []), ...(row.httpx || [])].map(h => ({url: String(h.url || ''), code: Number(h.status_code ?? h.status)})).filter(h => h.code);
  const codes = [...new Set(responses.map(h => h.code))], dangling = danglingCname(row, domain);
  const web = row.status === 'web_alive';
  const resolved = web || ['dns_only', 'blocked_private_ip'].includes(row.status) || !!row.ips?.length;
  const found = {
    finding: host.findings.length > 0,
    takeover: dangling === 'takeover',
    stale: dangling === 'stale',
    cve: (row.shodan || []).some(s => s.cves?.length),
    internal: row.status === 'blocked_private_ip',
    admin: resolved && any(tokens, ADMIN),
    nonprod: resolved && any(tokens, NONPROD),
    input: host.parameterised > 0,
    // When a WAF refuses the scanner everywhere, a 403 says nothing about this host.
    restricted: !host.blocked && codes.some(c => c === 401 || c === 403),
    error5xx: codes.some(c => c >= 500),
    // The first scan of a domain marks every host as new, which says nothing.
    fresh: !!job.baseline_id && row.change === 'new',
    plain: web && responses.length > 0 && responses.every(h => h.url.startsWith('http:')) && codes.some(c => c < 300)
  };
  const signals = Object.keys(SIGNALS).filter(id => found[id]);
  const score = Math.min(100, signals.reduce((sum, id) => sum + SIGNALS[id].weight, 0));
  const stages = ['found', ...(resolved ? ['dns'] : []), ...(web ? ['web'] : []), ...(codes.some(c => c >= 200 && c < 300) ? ['ok'] : [])];
  return {
    signals, score, level: score >= 35 ? 'high' : score >= 15 ? 'medium' : score ? 'low' : 'none',
    noise: row.status === 'unresolved' && !signals.length,
    facets: {
      review: [host.review || 'new'], signal: signals, stage: stages, http: codes.map(String), ip: row.ips?.length ? [row.ips[0]] : [],
      name: resolved ? [NAMES.find(([, wanted]) => any(tokens, wanted))?.[0] || 'Khác'] : [],
      source: [[...(row.sources || [])].sort().join(' + ')].filter(Boolean),
      tech: [...new Set((row.technologies || []).map(t => techName(t.name)))]
    }
  };
}

const matches = (host, filters, skip) => Object.entries(filters).every(([dim, value]) => dim === skip || host.facets[dim].includes(value));
export const applyFilters = (hosts, filters) => hosts.filter(host => matches(host, filters));

export const CHARTS = [
  {dim: 'stage', title: 'Phễu khám phá', note: 'Còn lại bao nhiêu host sau mỗi bước', labels: {found: 'Tìm thấy', dns: 'Có bản ghi DNS', web: 'Web phản hồi', ok: 'Trả nội dung 2xx'}, fixed: ['found', 'dns', 'web', 'ok'], share: true},
  {dim: 'http', title: 'Mã phản hồi HTTP', note: 'Một host có thể trả nhiều mã', label: code => `${code} ${HTTP_TEXT[code] || ''}`.trim()},
  {dim: 'name', title: 'Loại host theo tên', note: 'Suy từ hostname, chỉ tính host có DNS'},
  {dim: 'ip', title: 'IP dùng chung nhiều nhất', note: 'Số hostname, tính theo IP đầu tiên', mono: true},
  {dim: 'tech', title: 'Công nghệ', note: 'Nhận diện từ phản hồi web'},
  {dim: 'source', title: 'Nguồn tìm ra host', note: 'Tổ hợp nguồn cho biết nguồn nào thật sự bổ sung'}
];

// Each chart ignores its own filter, so the selected bar stays comparable with its siblings.
export function chartRows(chart, hosts, filters, limit = 7) {
  const counts = new Map();
  let total = 0;
  for (const host of hosts) {
    if (!matches(host, filters, chart.dim)) continue;
    total++;
    for (const value of host.facets[chart.dim]) counts.set(value, (counts.get(value) || 0) + 1);
  }
  const entries = chart.fixed ? chart.fixed.map(v => [v, counts.get(v) || 0]) : [...counts].sort((a, b) => (a[0] === 'Khác') - (b[0] === 'Khác') || b[1] - a[1] || (a[0] > b[0] ? 1 : -1));
  const kept = entries.slice(0, limit), chosen = filters[chart.dim];
  if (chosen && !kept.some(([v]) => v === chosen)) kept.push([chosen, counts.get(chosen) || 0]);
  return {total, hidden: Math.max(0, entries.length - kept.length), rows: kept.map(([value, count]) => ({value, count, label: chart.labels?.[value] || chart.label?.(value) || value}))};
}

export function signalRows(hosts, filters) {
  const rows = Object.keys(SIGNALS).map(id => ({id, ...SIGNALS[id], count: 0}));
  for (const host of hosts) if (matches(host, filters, 'signal')) for (const row of rows) if (host.signals.includes(row.id)) row.count++;
  return rows.filter(row => row.count || filters.signal === row.id);
}
