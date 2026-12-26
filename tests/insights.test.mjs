// Run: node --test tests/insights.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import {buildModel, layout} from '../app/static/map-model.js';
import {matrixHtml, blocksHtml, blockLayout, treemap} from '../app/static/flat-views.js';
import {CHARTS, chartRows} from '../app/static/insights.js';

const row = (hostname, status, extra = {}) => ({hostname, status, sources: ['crtsh'], ips: [], ...extra});
const job = (results, extra = {}) => ({domain: 'example.com', results, ...extra});
const one = (r, extra) => buildModel(job([r], extra), 'priority', true).hosts[0];

test('only a dangling CNAME to a claimable service scores high', () => {
  const signals = (...cname) => one(row('a.example.com', 'unresolved', {dnsx: {cname}})).signals;
  assert.deepEqual(signals('shop.azurewebsites.net.'), ['takeover']);
  assert.deepEqual(signals('x.vendor.io.'), ['stale']);
  for (const name of ['a.example.com.edgekey.net', 'a.edgekey-staging.net', 'd1.cloudfront.net']) assert.deepEqual(signals(name), []);
  assert.deepEqual(signals('evil-azurewebsites.net'), ['stale']);
  assert.deepEqual(signals('alias.vendor.io', 'd1.cloudfront.net'), []);
  assert.deepEqual(one(row('a.example.com', 'unresolved', {dnsx: {cname: ['b.example.com']}})).signals, []);
});
test('a 403 counts only when the scanner is not blocked everywhere', () => {
  const r = row('dev.example.com', 'web_alive', {http: [{url: 'https://dev.example.com', status: 403}]});
  assert.deepEqual(one(r).signals, ['nonprod', 'restricted']);
  assert.deepEqual(one(r, {blocked_hosts: ['dev.example.com']}).signals, ['nonprod']);
});
test('review marks reach the model and are escaped in the matrix', () => {
  const model = buildModel(job([row('dev.example.com', 'web_alive')], {reviews: {'dev.example.com': {status: 'issue', note: '"><img src=x>'}}}));
  assert.deepEqual(model.hosts[0].facets.review, ['issue']);
  const html = matrixHtml({hosts: model.hosts, columnsFrom: model.all, filters: {}, selection: null, limit: 9, quiet: false});
  assert.ok(html.includes('Có lỗi') && !html.includes('<img'));
});
test('names match whole words and need DNS', () => {
  assert.deepEqual(one(row('dev-api.example.com', 'dns_only')).signals, ['nonprod']);
  assert.deepEqual(one(row('device.example.com', 'dns_only')).signals, []);
  assert.deepEqual(one(row('dev.example.com', 'unresolved')).signals, []);
});
test('a first scan does not mark everything as new', () => {
  const r = row('www.example.com', 'web_alive', {change: 'new'});
  assert.equal(one(r).isNew, false);
  assert.deepEqual(one(r, {baseline_id: 'x'}).signals, ['fresh']);
});
test('noise is hidden by default but flagged hosts stay', () => {
  const m = buildModel(job([row('x.example.com', 'unresolved'), row('y.example.com', 'unresolved', {dnsx: {cname: ['z.vendor.io']}})]));
  assert.deepEqual(m.hosts.map(h => h.id), ['y.example.com']);
  assert.equal(m.all.length, 2);
});
test('every view gives every host finite coordinates', () => {
  const rows = Array.from({length: 300}, (_, i) => row(`h${i}.example.com`, i % 3 ? 'web_alive' : 'blocked_private_ip', {ips: [`203.0.113.${i % 9}`]}));
  for (const group of ['priority', 'ip', 'cname', 'tech']) {
    const {positions} = layout(buildModel(job(rows), group));
    assert.equal(positions.size, 300);
    for (const p of positions.values()) assert.ok(p.every(Number.isFinite));
  }
});
test('a chart ignores its own filter but follows the others', () => {
  const hosts = buildModel(job([row('a.example.com', 'web_alive', {ips: ['1.1.1.1']}), row('b.example.com', 'web_alive', {ips: ['2.2.2.2']})])).all;
  assert.equal(chartRows(CHARTS.find(c => c.dim === 'ip'), hosts, {ip: '1.1.1.1'}).rows.length, 2);
  assert.equal(chartRows(CHARTS[0], hosts, {ip: '1.1.1.1'}).total, 1);
});
test('the treemap fills its box with areas that follow the weights', () => {
  const weights = [50, 20, 20, 5, 5], rects = treemap(weights, 800, 400);
  rects.forEach((r, i) => {
    assert.ok(Math.abs(r.w * r.h - weights[i] * 3200) < 1);
    assert.ok(r.x >= 0 && r.y >= 0 && r.x + r.w <= 800.1 && r.y + r.h <= 400.1);
  });
});
test('blocks show every host once and fit, whatever the size and grouping', () => {
  const rows = Array.from({length: 2000}, (_, i) => row(`${i % 90 ? 'h' : 'dev-'}${i}.example.com`, 'dns_only', {ips: i % 5 ? [`203.0.113.${i % 200}`] : []}));
  for (const count of [1, 7, 2000]) for (const group of ['priority', 'ip', 'tech']) for (const [w, h] of [[850, 440], [358, 440]]) {
    const {cell, blocks} = blockLayout(buildModel(job(rows.slice(0, count)), group), w, h);
    assert.equal(new Set(blocks.flatMap(b => b.hosts.map(x => x.id))).size, count);
    for (const b of blocks) assert.ok(Math.floor((b.rect.w - 16) / cell) * Math.floor((b.rect.h - 36) / cell) >= b.hosts.length, `${count} ${group} ${w} cell ${cell}`);
  }
});
test('2D views escape scanned names; the matrix ranks by score and holds back quiet hosts', () => {
  const model = buildModel(job([row('www.example.com', 'web_alive'), row('dev.example.com', 'web_alive'), row('<img src=x>', 'web_alive', {shodan: [{cves: ['CVE-1']}]})]));
  const options = {hosts: model.hosts, columnsFrom: model.all, filters: {}, selection: null, limit: 200, quiet: false};
  const html = matrixHtml(options), blocks = blocksHtml({model, visible: new Set(), selection: null}, 600, 400);
  assert.ok(!html.includes('<img') && !blocks.includes('<img'));
  assert.ok(html.indexOf('&lt;img') < html.indexOf('dev.example.com'));
  assert.ok(!html.includes('www.example.com') && html.includes('data-quiet'));
  assert.ok(matrixHtml({...options, quiet: true}).includes('www.example.com'));
});
