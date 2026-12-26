// 2D views of the asset map: signal matrix and host blocks. Pure functions returning HTML, no DOM.
import {STATUS} from './map-model.js';
import {SIGNALS} from './insights.js';

const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const number = value => Number(value || 0).toLocaleString('vi-VN');
const color = status => `var(${(STATUS[status] || STATUS.not_checked)[1]})`;
const REVIEW = {reviewing: 'Đang xem', issue: 'Có lỗi', skipped: 'Bỏ qua'};
const byScore = (a, b) => b.score - a.score || (a.id > b.id ? 1 : -1);

// columnsFrom is the unfiltered list, so columns stay put while filters change the rows.
export function matrixHtml({hosts, columnsFrom, filters, selection, limit, quiet}) {
  const columns = Object.keys(SIGNALS).filter(id => filters.signal === id || columnsFrom.some(h => h.signals.includes(id)));
  const sorted = [...hosts].sort(byScore), flagged = sorted.filter(h => h.signals.length), rest = sorted.length - flagged.length;
  const rows = quiet ? sorted : flagged, shown = rows.slice(0, limit);
  const head = columns.map(id => `<th scope="col"><button type="button" data-dim="signal" data-value="${id}" aria-pressed="${filters.signal === id}" title="${esc(SIGNALS[id].why)}. Bấm để lọc."><span>${esc(SIGNALS[id].short)}</span></button></th>`).join('');
  const body = shown.map(host => {
    const chosen = selection?.type === 'host' ? selection.id === host.id : selection?.type === 'cluster' && selection.id === host.key;
    const cells = columns.map(id => `<td>${host.signals.includes(id) ? `<i role="img" aria-label="Có" title="${esc(SIGNALS[id].label)}"></i>` : ''}</td>`).join('');
    return `<tr data-host="${esc(host.id)}"${chosen ? ' class="chosen"' : ''}><th scope="row"><button type="button" data-map-host="${esc(host.id)}" title="${esc(host.id)}"><b style="background:${color(host.status)}"></b><span>${esc(host.id)}</span>${REVIEW[host.review] ? `<em class="mark ${host.review}">${REVIEW[host.review]}</em>` : ''}${host.note ? `<em class="mark" title="${esc(host.note)}">✎</em>` : ''}</button></th><td class="matrix-score"><span>${host.score}</span><u style="width:${host.score * .4}px"></u></td>${cells}</tr>`;
  }).join('');
  const more = rows.length > shown.length ? `<button type="button" data-more>Hiện thêm ${number(Math.min(200, rows.length - shown.length))} host</button>`
    : rest && !quiet ? `<button type="button" data-quiet>Hiện ${number(rest)} host không có tín hiệu</button>` : '';
  const empty = !hosts.length ? '<p>Không có host nào khớp bộ lọc.</p>' : !shown.length ? '<p>Chưa có host nào có tín hiệu đáng chú ý.</p>' : '';
  return `${shown.length ? `<table class="matrix"><thead><tr><th scope="col">Host</th><th scope="col">Điểm</th>${head}</tr></thead><tbody>${body}</tbody></table>` : empty}${more ? `<div class="matrix-more">${more}</div>` : ''}`;
}

// Squarified treemap: rectangles in input order whose areas follow the weights.
export function treemap(weights, w, h) {
  const scale = w * h / (weights.reduce((sum, v) => sum + v, 0) || 1), rects = [];
  let x = 0, y = 0, i = 0;
  while (i < weights.length) {
    const side = Math.min(w, h), row = [];
    let sum = 0, worst = Infinity;
    for (; i < weights.length; i++) {
      const next = [...row, weights[i] * scale], total = sum + weights[i] * scale;
      const ratio = Math.max(...next.map(a => Math.max(side * side * a / total ** 2, total ** 2 / (side * side * a))));
      if (ratio > worst) break;
      row.push(weights[i] * scale); sum = total; worst = ratio;
    }
    const thick = sum / side, wide = w >= h;
    let offset = 0;
    for (const area of row) {
      const length = area / thick;
      rects.push(wide ? {x, y: y + offset, w: thick, h: length} : {x: x + offset, y, w: length, h: thick});
      offset += length;
    }
    if (wide) { x += thick; w = Math.max(.01, w - thick); } else { y += thick; h = Math.max(.01, h - thick); }
  }
  return rects;
}

const HEAD = 28, PAD = 8;
const capacity = (rect, cell) => Math.floor((rect.w - PAD * 2) / cell) * Math.floor((rect.h - HEAD - PAD) / cell);

export function blockLayout(model, w, h) {
  const room = Math.max(4, Math.min(24, Math.floor(w * h / 18000)));
  const fold = model.group !== 'priority' && model.clusters.length > room;
  const kept = fold ? model.clusters.slice(0, room - 1) : model.clusters, tail = fold ? model.clusters.slice(room - 1) : [];
  const blocks = kept.map(c => ({key: c.key, label: c.key, hosts: c.hosts}));
  if (tail.length) blocks.push({key: null, label: `${number(tail.length)} cụm nhỏ`, hosts: tail.flatMap(c => c.hosts)});
  if (model.loose.length) blocks.push({key: null, label: model.group === 'priority' ? 'Không có tín hiệu' : 'Chưa xếp cụm', hosts: model.loose});
  // Raise small groups until each block is readable: next to one huge group they would be thin slivers.
  // Every host cell has the same size, so counts stay comparable.
  const counts = blocks.map(b => b.hosts.length), most = Math.max(...counts), minWidth = Math.min(104, w / 4);
  let best = null;
  for (let floor = most / 100; floor < most * 1.25; floor *= 1.25) {
    const rects = treemap(counts.map(n => Math.max(floor, n)), w, h), readable = rects.every(r => r.w >= minWidth && r.h >= 60);
    let cell = 34;
    while (cell > 4 && rects.some((r, i) => r.w < PAD * 2 + cell || r.h < HEAD + PAD + cell || capacity(r, cell) < counts[i])) cell--;
    const score = cell + (readable && cell >= 8 ? 100 : 0);
    if (!best || score > best.score) best = {score, cell, rects};
  }
  const {cell, rects} = best;
  return {cell, blocks: blocks.map((b, i) => ({...b, rect: rects[i]}))};
}

export function blocksHtml({model, visible, selection}, w, h) {
  if (!model.hosts.length) return '';
  const {cell, blocks} = blockLayout(model, w, h);
  return `<div class="blocks" style="--cell:${cell - 2}px">${blocks.map(block => {
    const shown = block.hosts.filter(host => visible.has(host.id)).length, all = block.hosts.length, {rect} = block;
    const label = `<span>${esc(block.label)}</span><small>${shown === all ? number(all) : `${number(shown)}/${number(all)}`}</small>`;
    const cells = [...block.hosts].sort(byScore).map(host => {
      const names = [host.level === 'high' ? 'high' : '', visible.has(host.id) ? '' : 'off', selection?.type === 'host' && selection.id === host.id ? 'chosen' : ''].filter(Boolean).join(' ');
      return `<i data-host="${esc(host.id)}"${names ? ` class="${names}"` : ''} style="background-color:${color(host.status)}"></i>`;
    }).join('');
    const chosen = block.key !== null && selection?.type === 'cluster' && selection.id === block.key;
    return `<section class="block${chosen ? ' chosen' : ''}" style="left:${rect.x.toFixed(1)}px;top:${rect.y.toFixed(1)}px;width:${rect.w.toFixed(1)}px;height:${rect.h.toFixed(1)}px">${block.key === null ? `<div class="block-head">${label}</div>` : `<button type="button" class="block-head" data-map-cluster="${esc(block.key)}" title="${esc(block.label)}">${label}</button>`}<div class="block-cells" aria-hidden="true">${cells}</div></section>`;
  }).join('')}</div>`;
}

export function tipHtml(host) {
  return `<strong>${esc(host.id)}</strong><span>${esc((STATUS[host.status] || [host.status])[0])}${host.score ? ` · ${host.score} điểm` : ''}${REVIEW[host.review] ? ` · ${REVIEW[host.review]}` : ''}</span>${host.signals.length ? `<span>${esc(host.signals.map(id => SIGNALS[id].label).join(' · '))}</span>` : ''}`;
}
