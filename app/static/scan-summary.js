// Live summary beside the new-scan form.
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const active = ['arjun', 'nuclei', 'ffuf'];
  const names = selector => [...document.querySelectorAll(selector)].filter(i => i.checked && !i.disabled).map(i => i.closest('label').querySelector('strong,b')?.textContent || i.value);
  let api = null, timer = 0, asked = '', forecast = 'Đang tính…';
  function duration(seconds) {
    const minutes = Math.max(1, Math.round(seconds / 60));
    return minutes < 60 ? `${minutes} phút` : `${Math.floor(minutes / 60)} giờ${minutes % 60 ? ` ${minutes % 60} phút` : ''}`;
  }
  // Host count is unknown before discovery, so show two reference sizes.
  function askEstimate() {
    if (!api) return;
    const query = new URLSearchParams({tools: [...document.querySelectorAll('.tool:checked:not(:disabled)')].map(i => i.value).join(','), max_urls: $('max-urls').value || 100, nuclei_profile: $('nuclei-profile').value, check: $('alive').checked});
    if ($('program').value) query.set('program_id', $('program').value);
    if (String(query) === asked) return;
    asked = String(query);
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const wanted = asked;
      try {
        const [small, large] = await Promise.all([100, 500].map(hosts => api(`estimate?hosts=${hosts}&${wanted}`)));
        if (wanted !== asked) return;
        forecast = Number.isFinite(small.total) && Number.isFinite(large.total) ? `100 host: ~${duration(small.total)} · 500 host: ~${duration(large.total)}` : 'Chưa tính được';
      } catch (_) { asked = ''; forecast = 'Chưa tính được'; }
      draw();
    }, 300);
  }
  function update() { draw(); askEstimate(); }
  function draw() {
    const domain = $('domain').value.trim(), scope = $('program').selectedOptions[0]?.textContent, tools = names('.tool');
    const sources = names('.source').concat(names('.discovery-tool'));
    const rows = [['Tên miền', domain || 'Chưa nhập'], ['Phạm vi', scope], ['Nguồn', sources.join(', ') || 'Chỉ hostname nhập tay'], ['Kiểm tra DNS/HTTP', $('alive').checked ? 'Có' : 'Không'], [`Pipeline (${tools.length} bước)`, tools.join(', ') || 'Không chọn bước nào'], ['Thời gian ước tính', forecast]];
    $('scan-summary').replaceChildren(...rows.map(([label, value]) => {
      const row = document.createElement('div'), dt = document.createElement('dt'), dd = document.createElement('dd');
      dt.textContent = label; dd.textContent = value; row.append(dt, dd); return row;
    }));
    const loud = active.filter(tool => document.querySelector(`.tool[value=${tool}]`).checked);
    $('scan-active-note').hidden = !loud.length;
    $('scan-active-note').textContent = loud.length ? `${loud.join(', ')} gửi thêm request kiểm tra tới mục tiêu. Hãy chắc chắn chương trình cho phép.` : '';
  }
  document.addEventListener('input', update);
  document.addEventListener('change', update);
  // Presets change checkboxes from their own click handler, without firing change events.
  document.addEventListener('click', event => { if (event.target.closest('[data-recon-preset]')) queueMicrotask(update); });
  window.ScanSummary = {update, duration, init: deps => { api = deps.api; update(); }};
  update();
})();
