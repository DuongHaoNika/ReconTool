// Pure data model and layout for the asset map. No DOM or WebGL here, so it can be tested in Node.
import {SIGNALS, analyse} from './insights.js';

export const STATUS = {
  web_alive: ['Web phản hồi', '--dash-green'], dns_only: ['Chỉ DNS', '--dash-blue'],
  unresolved: ['Không phân giải', '--dash-gray'], not_checked: ['Chưa kiểm tra', '--dash-purple'],
  dns_error: ['Lỗi DNS', '--dash-red'], error: ['Lỗi kiểm tra', '--dash-red'],
  blocked_private_ip: ['IP bị chặn', '--dash-gold'], out_of_scope: ['Ngoài scope', '--dash-slate']
};
export const GROUPS = {
  priority: {label: 'lý do', missing: 'không có tín hiệu đáng chú ý'},
  ip: {label: 'IP', missing: 'chưa có IP'},
  cname: {label: 'CNAME', missing: 'không có CNAME'},
  tech: {label: 'Công nghệ', missing: 'chưa nhận diện công nghệ'}
};
const GOLDEN = Math.PI * (3 - Math.sqrt(5));

function clusterKey(host, group) {
  const row = host.row;
  if (group === 'priority') return host.signals.length ? SIGNALS[host.signals[0]].label : null;
  if (group === 'cname') {
    const name = row.dnsx?.cname?.[0];
    return name ? name.toLowerCase().replace(/\.$/, '').split('.').slice(-2).join('.') : null;
  }
  if (group === 'tech') return row.technologies?.[0]?.name || null;
  return row.ips?.[0] || null;
}

function itemHost(item) {
  if (item.hostname) return item.hostname;
  try { return new URL(item.url).hostname.toLowerCase(); } catch (_) { return null; }
}

export function buildModel(job, group = 'priority', showNoise = false) {
  const endpoints = new Map(), findings = new Map(), parameterised = new Map();
  for (const item of job.endpoints || []) { const h = itemHost(item); endpoints.set(h, (endpoints.get(h) || 0) + 1); if (item.parameters?.length) parameterised.set(h, (parameterised.get(h) || 0) + 1); }
  for (const item of job.scan_findings || []) { const h = itemHost(item); findings.set(h, [...(findings.get(h) || []), item]); }
  const clusters = new Map(), loose = [], blocked = new Set(job.blocked_hosts || []);
  const all = (job.results || []).map(row => {
    const host = {
      id: row.hostname, row, status: row.status, blocked: blocked.has(row.hostname), review: job.reviews?.[row.hostname]?.status || 'new', note: job.reviews?.[row.hostname]?.note || '', isNew: !!job.baseline_id && row.change === 'new',
      endpoints: endpoints.get(row.hostname) || 0, findings: findings.get(row.hostname) || [], parameterised: parameterised.get(row.hostname) || 0
    };
    return Object.assign(host, analyse(host, job));
  });
  const hosts = showNoise ? all : all.filter(host => !host.noise);
  for (const host of hosts) {
    host.key = clusterKey(host, group);
    if (host.key === null) loose.push(host);
    else if (clusters.has(host.key)) clusters.get(host.key).hosts.push(host);
    else clusters.set(host.key, {key: host.key, hosts: [host]});
  }
  const ordered = [...clusters.values()].sort((a, b) => b.hosts.length - a.hosts.length || (a.key > b.key ? 1 : -1));
  return {domain: job.domain, group, all, hosts, clusters: ordered, loose};
}

export function signature(model) {
  return model.group + '|' + model.hosts.map(h => h.id + '>' + h.key + (model.group === 'priority' ? h.score : '')).join('|');
}

function fibonacci(i, n) {
  const y = 1 - 2 * (i + .5) / n, r = Math.sqrt(1 - y * y), a = GOLDEN * i;
  return [Math.cos(a) * r, y, Math.sin(a) * r];
}

const gcd = (a, b) => b ? gcd(b, a % b) : a;

// Priority view: one sector per reason. Height and closeness to the centre both mean "look here first".
function priorityLayout(model) {
  const positions = new Map(), anchors = new Map(), hubs = [], order = Object.values(SIGNALS).map(s => s.label);
  const clusters = [...model.clusters].sort((a, b) => order.indexOf(a.key) - order.indexOf(b.key));
  const total = clusters.reduce((sum, c) => sum + Math.sqrt(c.hosts.length), 0);
  let start = 0, outer = 6;
  for (const cluster of clusters) {
    const sweep = 2 * Math.PI * Math.sqrt(cluster.hosts.length) / total, width = Math.max(sweep * .5, sweep - .3), middle = start + sweep / 2;
    const hosts = [...cluster.hosts].sort((a, b) => b.score - a.score || (a.id > b.id ? 1 : -1));
    let index = 0, radius = 5;
    while (index < hosts.length) {
      const slots = Math.min(hosts.length - index, Math.max(1, Math.floor(width * radius / 2)));
      for (let i = 0; i < slots; i++) {
        const host = hosts[index + i], angle = middle + width * ((i + .5) / slots - .5), x = Math.cos(angle) * radius, z = Math.sin(angle) * radius;
        anchors.set(host.id, [x, 0, z]);
        positions.set(host.id, [x, host.score * .09, z]);
      }
      index += slots; radius += 2;
    }
    hubs.push({key: cluster.key, count: hosts.length, r: Math.max(3, radius / 2.4), pos: [Math.cos(middle) * (radius + .6), 0, Math.sin(middle) * (radius + .6)]});
    outer = Math.max(outer, radius + .6); start += sweep;
  }
  // Quiet hosts are context here, so they pack tightly and do not push the camera away.
  const plan = addRing(model, {positions, anchors, hubs}, outer, .95);
  return {...plan, radius: hubs.length ? Math.min(plan.radius, outer * 1.45) : plan.radius};
}

// Clusters sit on a sphere around the domain; hosts without a cluster key form an outer ring.
export function layout(model) {
  if (model.group === 'priority') return priorityLayout(model);
  const items = model.clusters.map(c => ({key: c.key, hosts: c.hosts, r: c.hosts.length === 1 ? .5 : 1.5 * Math.cbrt(c.hosts.length) + .4}));
  const n = items.length, biggest = items[0]?.r || 0;
  const shell = Math.max(6 + biggest, Math.sqrt(items.reduce((sum, c) => sum + (c.r + .9) ** 2, 0) * .4));
  // Stride through the sphere so the largest clusters are not neighbours.
  let stride = Math.max(1, Math.round(n * .618));
  while (gcd(stride, n) !== 1 && n > 1) stride++;
  items.forEach((c, i) => { c.pos = fibonacci(n ? (i * stride) % n : 0, n).map(v => v * shell); });
  for (let pass = 0; pass < 14; pass++) {
    let touched = false;
    for (let i = 0; i < Math.min(n, 250); i++) for (let j = i + 1; j < n; j++) {
      const a = items[i], b = items[j], d = [0, 1, 2].map(k => b.pos[k] - a.pos[k]);
      const length = Math.hypot(...d) || .01, overlap = a.r + b.r + 1 - length;
      if (overlap <= 0) continue;
      touched = true;
      const share = b.r / (a.r + b.r);
      for (let k = 0; k < 3; k++) { a.pos[k] -= d[k] / length * overlap * share; b.pos[k] += d[k] / length * overlap * (1 - share); }
    }
    if (!touched) break;
  }
  const positions = new Map(), hubs = [];
  let outer = 6;
  for (const c of items) {
    outer = Math.max(outer, Math.hypot(...c.pos) + c.r);
    if (c.hosts.length > 1) hubs.push({key: c.key, pos: c.pos, r: c.r, count: c.hosts.length});
    c.hosts.forEach((host, i) => {
      const count = c.hosts.length, spread = count === 1 ? 0 : c.r * Math.cbrt((i + 1) / count), dir = fibonacci(i, count);
      positions.set(host.id, c.pos.map((v, k) => v + dir[k] * spread));
    });
  }
  return addRing(model, {positions, hubs}, outer);
}

function addRing(model, plan, outer, gap = 1.7) {
  const {positions} = plan, ring = model.loose.length ? outer + 2 : 0;
  let radius = ring || outer, index = 0;
  while (index < model.loose.length) {
    const slots = Math.min(model.loose.length - index, Math.floor(2 * Math.PI * radius / gap));
    for (let i = 0; i < slots; i++) {
      const angle = 2 * Math.PI * i / slots + radius;
      positions.set(model.loose[index + i].id, [Math.cos(angle) * radius, Math.sin(angle * 3) * .5, Math.sin(angle) * radius]);
    }
    index += slots; radius += gap;
  }
  return {...plan, ring, radius: radius + .5};
}
