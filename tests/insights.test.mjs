// Run: node --test tests/insights.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import {buildModel, layout} from '../app/static/map-model.js';
import {CHARTS, chartRows} from '../app/static/insights.js';

const row = (hostname, status, extra = {}) => ({hostname, status, sources: ['crtsh'], ips: [], ...extra});
const job = (results, extra = {}) => ({domain: 'example.com', results, ...extra});
const one = (r, extra) => buildModel(job([r], extra), 'priority', true).hosts[0];

test('a dangling external CNAME is flagged, an internal one is not', () => {
  assert.deepEqual(one(row('a.example.com', 'unresolved', {dnsx: {cname: ['x.vendor.io.']}})).signals, ['takeover']);
  assert.deepEqual(one(row('a.example.com', 'unresolved', {dnsx: {cname: ['b.example.com']}})).signals, []);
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
