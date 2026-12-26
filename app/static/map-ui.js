// Session analysis: signals, map controls, side panel, cross-filtering charts, and the home preview.
import {STATUS, GROUPS, buildModel} from './map-model.js';
import {SIGNALS, CHARTS, applyFilters, chartRows, signalRows} from './insights.js';
import {matrixHtml, blocksHtml, tipHtml} from './flat-views.js';

const $ = id => document.getElementById(id);
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const number = value => Number(value || 0).toLocaleString('vi-VN');
const statusOf = status => STATUS[status] || [status, '--dash-gray'];
const swatch = status => `<i style="background:var(${statusOf(status)[1]})"></i>`;
const byScore = hosts => [...hosts].sort((a, b) => b.score - a.score || (a.id > b.id ? 1 : -1));
let engine, map = null, starting = false, failed = false;
// base: hosts passing the page search and status filter. visible: ids left after chart filters.
let job = null, model = null, base = [], visible = new Set(), rowIds = new Set(), filters = {}, selection = null;
const painted = new Map();
const VIEWS = ['matrix', 'blocks', '3d'], VIEW_KEY = 'recon-map-view', PAGE = 200;
let view = 'matrix', limit = PAGE, quiet = false;
try { const saved = localStorage.getItem(VIEW_KEY); if (VIEWS.includes(saved)) view = saved; } catch (_) { /* storage blocked: use the default */ }
// Camera calls only matter while the 3D view is open; opening it syncs the selection.
const camera = () => view === '3d' ? map : null;
const group = () => view === 'matrix' ? 'priority' : $('map-group').value;

const loadEngine = () => engine ||= import('./asset-map.js').catch(error => { engine = null; throw error; });

function fallback(text) { $('map-fallback').textContent = text; $('map-fallback').hidden = !text; }

// Polling re-renders every two seconds: only touch the DOM on change, and keep focus on the same button.
function paint(id, html) {
  if (painted.get(id) === html) return;
  painted.set(id, html);
  const root = $(id), active = root.contains(document.activeElement) ? {...document.activeElement.dataset} : null;
  window.Reviews.keepTyping(root, () => { root.innerHTML = html; });
  const keys = Object.entries(active || {});
  if (keys.length) [...root.querySelectorAll('button')].find(b => keys.every(([key, value]) => b.dataset[key] === value))?.focus({preventScroll: true});
}

async function start() {
  if (map || starting || failed) return;
  starting = true; fallback('Đang tải bản đồ 3D…');
  let created = null;
  try {
    const {createAssetMap} = await loadEngine();
    created = createAssetMap($('map-canvas'), {
      onSelect: value => { selection = value; panel(); },
      onRotate: on => $('map-rotate').setAttribute('aria-pressed', String(on)),
      onLost: () => fallback('Trình duyệt đã dừng đồ họa 3D. Tải lại trang để mở lại bản đồ.')
    });
    $('map-rotate').setAttribute('aria-pressed', String(!matchMedia('(prefers-reduced-motion: reduce)').matches));
  } catch (error) {
    console.warn('Asset map unavailable:', error);
    failed = true; setView('matrix', false);
  } finally { starting = false; }
  // Outside the try: a drawing bug must surface as an error, not pass for missing 3D support.
  if (created) { map = created; if (view === '3d') open3d(); }
}

function draw() {
  if (!model) return;
  if (view === '3d' && !map) { start(); return; }
  fallback(model.hosts.length ? '' : 'Chưa có host nào để hiển thị.');
  if (view === '3d') map.update(model, visible); else flat();
}
function flat() {
  const box = $('map-flat');
  if (view === 'matrix') paint('map-flat', model.hosts.length ? matrixHtml({hosts: model.hosts.filter(h => visible.has(h.id)), columnsFrom: base, filters, selection, limit, quiet}) : '');
  else if (box.clientWidth && box.clientHeight) paint('map-flat', blocksHtml({model, visible, selection}, box.clientWidth, box.clientHeight));
}
function open3d() {
  draw();
  if (selection?.type === 'host') map.selectHost(selection.id); else if (selection) map.selectCluster(selection.id); else map.reset();
}
function showView() {
  for (const b of $('map-views').children) {
    b.setAttribute('aria-pressed', String(b.dataset.view === view));
    if (b.dataset.view === '3d' && failed) { b.disabled = true; b.title = 'Trình duyệt này không hỗ trợ đồ họa 3D'; }
  }
  $('map-panel').dataset.mode = view;
  $('map-canvas').hidden = $('map-tools').hidden = view !== '3d';
  $('map-flat').hidden = view === '3d'; $('map-group-label').hidden = view === 'matrix';
  $('map-tip').hidden = true;
}
function setView(next, remember = true) {
  if (next === '3d' && failed) next = 'matrix';
  view = next; showView();
  if (remember) try { localStorage.setItem(VIEW_KEY, view); } catch (_) { /* storage blocked: applies to this page only */ }
  $('map-flat').scrollTop = 0;
  if (!job) return;
  refresh();
  if (view === '3d' && map) open3d();
}
// The matrix already lists hosts, so "back" returns to the overview there.
const parentOf = host => view !== 'matrix' && model.clusters.find(c => c.key === host.key && c.hosts.length > 1);

const hostButton = host => `<button type="button" class="map-row" data-map-host="${esc(host.id)}">${swatch(host.status)}<span>${esc(host.id)}</span>${host.score ? `<small title="Điểm gợi ý ưu tiên">${host.score}</small>` : ''}${host.signals.length ? `<em>${esc(host.signals.map(id => SIGNALS[id].label).join(' · '))}</em>` : ''}</button>`;

function hostPanel(host) {
  const row = host.row, http = (row.http || []).map(h => `${h.url.startsWith('https:') ? 'HTTPS' : 'HTTP'} ${h.status}`).join(' · ');
  const facts = [['IP', (row.ips || []).join(', ')], ['CNAME', (row.dnsx?.cname || []).join(', ')], ['HTTP', http], ['Tiêu đề', row.title], ['Endpoints', number(host.endpoints)], ['Nguồn', (row.sources || []).join(', ')]];
  const parent = parentOf(host);
  return `<button type="button" class="map-back" data-map-back>← ${parent ? esc(host.key) : 'Danh sách'}</button>
    <h3 class="map-host">${esc(host.id)}</h3><p class="map-state">${swatch(host.status)}${esc(statusOf(host.status)[0])}${host.isNew ? '<span class="tag">Mới</span>' : ''}</p>
    ${window.Reviews.slot(host.id)}
    ${host.blocked ? '<p>Chỉ trả 403/429 như nhiều host khác: có thể WAF đang chặn máy quét. Thử mở bằng trình duyệt.</p>' : ''}${host.signals.length ? `<h4>Vì sao nên xem · ${host.score}/100</h4><ul class="map-reasons">${host.signals.map(id => `<li>${esc(SIGNALS[id].why)}.<small>${esc(SIGNALS[id].next)}</small></li>`).join('')}</ul>` : '<p>Chưa có tín hiệu đáng chú ý.</p>'}
    ${host.findings.length ? `<h4>Findings · cần xác minh</h4><ul>${host.findings.slice(0, 5).map(f => `<li>${esc(f.name)} <small>${esc(f.severity)}</small></li>`).join('')}</ul>` : ''}
    <dl>${facts.filter(([, value]) => value).map(([name, value]) => `<div><dt>${name}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>
    ${row.technologies?.length ? `<div>${row.technologies.map(t => `<span class="tech-chip">${esc(t.name)}</span>`).join('')}</div>` : ''}
    <a data-route class="button primary" href="${esc(window.AppRouter.hostURL(job.id, host.id))}">Mở kết quả đầy đủ</a>`;
}
function clusterPanel(cluster) {
  const hosts = byScore(cluster.hosts.filter(h => visible.has(h.id)));
  return `<button type="button" class="map-back" data-map-back>← Danh sách</button><h3 class="map-host">${esc(cluster.key)}</h3><p>${number(hosts.length)} hostname</p>${hosts.slice(0, 150).map(hostButton).join('')}${hosts.length > 150 ? `<p>Còn ${number(hosts.length - 150)} hostname. Dùng ô tìm kiếm để thu hẹp.</p>` : ''}`;
}
function overviewPanel() {
  const shown = byScore(model.hosts.filter(h => visible.has(h.id))), matrix = view === 'matrix';
  if (!matrix && Object.keys(filters).length) return `<h3>${number(shown.length)} host khớp bộ lọc</h3>${shown.slice(0, 150).map(hostButton).join('')}${shown.length > 150 ? `<p>Còn ${number(shown.length - 150)} host.</p>` : ''}`;
  const top = shown.filter(h => h.score >= 15).slice(0, 12), loose = model.loose.filter(h => visible.has(h.id)).length;
  const clusters = model.clusters.map(c => ({key: c.key, count: c.hosts.filter(h => visible.has(h.id)).length, total: c.hosts.length})).filter(c => c.count && (c.total > 1 || model.group === 'priority')).sort((a, b) => b.count - a.count);
  return `${matrix ? `<h3>${number(shown.length)} host${Object.keys(filters).length ? ' khớp bộ lọc' : ''}</h3><p>Chọn một hàng để xem lý do và bước tiếp theo. Bấm tên cột để lọc theo tín hiệu.</p>` : `<h3>Nên xem trước</h3>${top.map(hostButton).join('') || '<p>Chưa có host nào có tín hiệu đáng chú ý.</p>'}`}
    <h3>${model.group === 'priority' ? 'Nhóm theo' : 'Cụm theo'} ${esc(GROUPS[model.group].label)}</h3>${clusters.slice(0, 40).map(c => `<button type="button" class="map-row" data-map-cluster="${esc(c.key)}"><span>${esc(c.key)}</span><small>${number(c.count)} host</small></button>`).join('') || '<p>Chưa có nhóm nào.</p>'}
    ${loose && !matrix ? `<p>${number(loose)} hostname ${esc(GROUPS[model.group].missing)}${view === '3d' ? ', nằm ở vành ngoài' : ''}.</p>` : ''}`;
}
function panel() {
  if (!model) return;
  let html = '';
  if (selection?.type === 'host') { const host = model.hosts.find(h => h.id === selection.id); if (host) html = hostPanel(host); }
  if (selection?.type === 'cluster') { const cluster = model.clusters.find(c => c.key === selection.id); if (cluster) html = clusterPanel(cluster); }
  if (!html) { selection = null; html = overviewPanel(); }
  paint('map-side', html);
}
function legend() {
  const present = [...new Set(model.hosts.map(h => h.status))];
  paint('map-legend', present.map(s => `<span>${swatch(s)}${esc(statusOf(s)[0])}</span>`).join('')
    + (view !== 'matrix' && model.hosts.some(h => h.level === 'high') ? '<span><i class="ring"></i>Ưu tiên cao</span>' : '')
    + (view === '3d' ? `<span>${model.group === 'priority' ? 'Cao, to và gần tâm' : 'Điểm to'}: nên xem trước</span>` : view === 'blocks' ? '<span>Mỗi ô là một host</span>' : '')
    + (view === '3d' && model.hosts.some(h => h.isNew) ? '<span>Nhấp nháy: mới so với phiên trước</span>' : ''));
}
function filterLabel(dim, value) {
  if (dim === 'signal') return SIGNALS[value].label;
  if (dim === 'review') return `Đánh dấu: ${window.Reviews.STATES[value]}`;
  const chart = CHARTS.find(c => c.dim === dim);
  return `${chart.title}: ${chart.labels?.[value] || chart.label?.(value) || value}`;
}
function strip() {
  const rows = signalRows(base, filters), chips = Object.entries(filters);
  paint('signal-strip', `<div class="signal-heading"><h3>Tín hiệu đáng chú ý</h3><p>Gợi ý thứ tự xem, chưa phải lỗ hổng đã xác nhận.</p></div>`
    + (rows.length ? `<div class="signal-list">${rows.map(r => `<button type="button" data-dim="signal" data-value="${r.id}" aria-pressed="${filters.signal === r.id}" title="${esc(r.why)}"><strong>${number(r.count)}</strong><span>${esc(r.label)}</span></button>`).join('')}</div>` : '<p>Phiên này chưa có tín hiệu nào. Bật kiểm tra hoạt động, httpx hoặc Katana để có thêm dữ liệu.</p>'));
  $('map-filters').hidden = !chips.length;
  paint('map-filters', chips.map(([dim, value]) => `<button type="button" data-dim="${dim}" data-value="${esc(value)}" aria-label="Bỏ lọc ${esc(filterLabel(dim, value))}">${esc(filterLabel(dim, value))} ×</button>`).join('') + `<span>${number(visible.size)} host khớp</span><button type="button" data-clear-filters>Bỏ lọc</button>`);
}
function charts() {
  paint('insight-charts', CHARTS.map(chart => {
    const {rows, total, hidden} = chartRows(chart, base, filters), max = Math.max(1, ...rows.map(r => r.count)), chosen = filters[chart.dim];
    const percent = count => total ? Math.round(count / total * 100) : 0;
    const bars = rows.map(r => `<button type="button" class="bar-row${chart.mono ? ' mono' : ''}" data-dim="${chart.dim}" data-value="${esc(r.value)}" aria-pressed="${chosen === r.value}" title="${esc(r.label)}: ${number(r.count)} host, ${percent(r.count)}% của ${number(total)}"><span>${esc(r.label)}</span><b>${number(r.count)}${chart.share ? `<small>${percent(r.count)}%</small>` : ''}</b><i><u style="width:${r.count / max * 100}%"></u></i></button>`).join('');
    return `<article class="insight-chart${chosen ? ' has-choice' : ''}"><h3>${chart.title}</h3><p>${chart.note}</p>${total && bars ? bars : '<p>Chưa có dữ liệu phù hợp.</p>'}${hidden ? `<p>Và ${number(hidden)} giá trị khác.</p>` : ''}</article>`;
  }).join(''));
}

function refresh() {
  const showNoise = $('map-noise').checked || $('filter').value === 'unresolved' || (filters.review && filters.review !== 'new');
  model = buildModel(job, group(), showNoise);
  // Skipped hosts are done with: leave them out of lists and counts until asked for.
  base = model.all.filter(h => rowIds.has(h.id) && (h.review !== 'skipped' || filters.review === 'skipped'));
  const marks = {}; for (const h of model.all) marks[h.review] = (marks[h.review] || 0) + 1;
  paint('map-review', `<option value="">Tất cả, trừ bỏ qua</option>${Object.entries(window.Reviews.STATES).map(([id, label]) => `<option value="${id}">${label} (${number(marks[id])})</option>`).join('')}`);
  $('map-review').value = filters.review || '';
  visible = new Set(applyFilters(base, filters).filter(h => showNoise || !h.noise).map(h => h.id));
  const noise = model.all.filter(h => h.noise).length;
  $('map-noise-label').hidden = !noise;
  $('map-noise-label').querySelector('span').textContent = `Hiện ${number(noise)} host không phân giải`;
  // Panel first: it drops a selection that no longer exists.
  legend(); strip(); charts(); panel(); draw();
}
function render(current, rows) {
  if (window.ReconPanel.tab() !== 'map' || window.AppRouter.current()?.page !== 'results' || !current) return;
  if (job?.id !== current.id) { selection = null; filters = {}; limit = PAGE; quiet = false; camera()?.reset(); $('map-flat').scrollTop = 0; }
  job = current; rowIds = new Set(rows.map(r => r.hostname));
  refresh();
}

let preview = null, previewKey = '';
async function home(jobs, api) {
  const usable = jobs.filter(j => j.result_count > 0);
  // A cancelled scan has nothing checked yet, so prefer the newest one with real results.
  const latest = usable.find(j => ['completed', 'partial'].includes(j.status)) || usable[0], title = $('home-map-title'), caption = $('home-map-caption'), card = $('home-map-card');
  if (!latest) { card.href = '/subdomains'; title.textContent = 'Chưa có bản đồ tài sản'; caption.textContent = 'Quét tên miền đầu tiên để dựng bản đồ'; return; }
  const key = [latest.id, latest.status, latest.result_count].join();
  if (key === previewKey) return;
  previewKey = key;
  card.href = window.AppRouter.resultURL(latest.id, 'map'); title.textContent = latest.domain;
  caption.textContent = `${number(latest.result_count)} hostname · xem phân tích`;
  try {
    const detail = await api('jobs/' + encodeURIComponent(latest.id));
    if (key !== previewKey) return;
    const summary = buildModel(detail), urgent = summary.all.filter(h => h.level === 'high').length;
    if (urgent) caption.textContent = `${number(latest.result_count)} hostname · ${number(urgent)} host ưu tiên cao`;
    const {createAssetMap} = await loadEngine();
    preview ||= createAssetMap($('home-map-canvas'), {mini: true});
    preview.update(summary, null);
  } catch (error) { console.warn('Map preview unavailable:', error); card.classList.add('no-webgl'); }
}

$('map-side').addEventListener('click', event => {
  if (event.target.closest('.review-editor')) return;
  const target = event.target.closest('button'); if (!target) return;
  if (target.dataset.mapHost) { selection = {type: 'host', id: target.dataset.mapHost}; camera()?.selectHost(selection.id); }
  else if (target.dataset.mapCluster) { selection = {type: 'cluster', id: target.dataset.mapCluster}; camera()?.selectCluster(selection.id); }
  else {
    const host = selection?.type === 'host' && model.hosts.find(h => h.id === selection.id);
    const parent = host && parentOf(host);
    selection = parent ? {type: 'cluster', id: parent.key} : null;
    if (parent) camera()?.selectCluster(parent.key); else camera()?.reset();
  }
  panel(); if (view !== '3d') flat(); $('map-side').scrollTop = 0; $('map-side').querySelector('button')?.focus({preventScroll: true});
});
$('map-flat').addEventListener('click', event => {
  if (event.target.closest('[data-more]')) { limit += PAGE; flat(); return; }
  if (event.target.closest('[data-quiet]')) { quiet = true; flat(); return; }
  const id = event.target.closest('[data-host]')?.dataset.host, key = event.target.closest('[data-map-cluster]')?.dataset.mapCluster;
  if (id === undefined && key === undefined) return;
  const next = id !== undefined ? {type: 'host', id} : {type: 'cluster', id: key};
  selection = selection?.type === next.type && selection.id === next.id ? null : next;
  panel(); flat();
  const side = $('map-side'); side.scrollTop = 0;
  // Narrow screens stack the details below the view.
  if (selection && side.getBoundingClientRect().top > innerHeight - 120) side.scrollIntoView({block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'});
});
$('map-flat').addEventListener('pointermove', event => {
  const tip = $('map-tip'), id = event.pointerType !== 'touch' && view === 'blocks' && event.target.closest('i[data-host]')?.dataset.host;
  const host = id && model.hosts.find(h => h.id === id);
  tip.hidden = !host; if (!host) return;
  paint('map-tip', tipHtml(host));
  const box = $('map-flat').getBoundingClientRect(), x = event.clientX - box.left, y = event.clientY - box.top;
  tip.style.left = Math.max(4, Math.min(x + 14, box.width - tip.offsetWidth - 4)) + 'px';
  tip.style.top = (y + tip.offsetHeight + 24 > box.height ? Math.max(4, y - tip.offsetHeight - 10) : y + 16) + 'px';
});
$('map-flat').addEventListener('pointerleave', () => { $('map-tip').hidden = true; });
$('map-views').addEventListener('click', event => { const next = event.target.closest('button')?.dataset.view; if (next && next !== view) setView(next); });
new ResizeObserver(() => { if (view === 'blocks' && model) flat(); }).observe($('map-flat'));
showView();
$('analysis-panel').addEventListener('click', event => {
  const target = event.target.closest('[data-dim],[data-clear-filters]'); if (!target || !job) return;
  const {dim, value} = target.dataset;
  if (!dim) filters = {};
  else if (filters[dim] === value || (dim === 'stage' && value === 'found')) delete filters[dim];
  else filters[dim] = value;
  limit = PAGE;
  if (selection) { selection = null; camera()?.reset(); }
  refresh();
});
$('map-group').addEventListener('change', () => { if (!job) return; selection = null; camera()?.reset(); refresh(); });
$('map-review').addEventListener('change', event => {
  if (!job) return;
  if (event.target.value) filters.review = event.target.value; else delete filters.review;
  selection = null; limit = PAGE; quiet = !!filters.review; camera()?.reset(); refresh();
});
$('map-noise').addEventListener('change', () => { if (job) refresh(); });
$('map-zoom-in').addEventListener('click', () => map?.zoom(.7));
$('map-zoom-out').addEventListener('click', () => map?.zoom(1.4));
$('map-expand').addEventListener('click', () => {
  if (document.fullscreenElement) document.exitFullscreen(); else $('map-panel').requestFullscreen?.().catch(() => {});
});
document.addEventListener('fullscreenchange', () => $('map-expand').setAttribute('aria-pressed', String(!!document.fullscreenElement)));
$('map-reset').addEventListener('click', () => { selection = null; panel(); map?.reset(); });
$('map-rotate').addEventListener('click', event => map?.setRotate(event.currentTarget.getAttribute('aria-pressed') !== 'true'));
window.MapUI = {render, home, screenPosition: id => map?.screenPosition(id)};
