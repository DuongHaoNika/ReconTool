(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const themeButtons = document.querySelectorAll('[data-theme-choice]');
  const systemTheme = matchMedia('(prefers-color-scheme: dark)');
  let explicitTheme = false;
  try { explicitTheme = ['light','dark'].includes(localStorage.getItem('recon-theme')); } catch (_) {}
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    themeButtons.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.themeChoice === theme)));
  }
  applyTheme(document.documentElement.dataset.theme || 'light');
  themeButtons.forEach(button => button.addEventListener('click', () => {
    explicitTheme = true;
    applyTheme(button.dataset.themeChoice);
    try { localStorage.setItem('recon-theme', button.dataset.themeChoice); } catch (_) {}
  }));
  systemTheme.addEventListener('change', event => { if (!explicitTheme) applyTheme(event.matches ? 'dark' : 'light'); });
  window.addEventListener('storage', event => {
    if (event.key !== 'recon-theme' && event.key !== null) return;
    explicitTheme = ['light','dark'].includes(event.newValue);
    applyTheme(explicitTheme ? event.newValue : systemTheme.matches ? 'dark' : 'light');
  });
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const labels = {web_alive:'Web phản hồi',dns_only:'Chỉ DNS',unresolved:'Không phân giải',dns_error:'Lỗi DNS',not_checked:'Chưa kiểm tra',blocked_private_ip:'IP bị chặn',error:'Lỗi kiểm tra',queued:'Đang đợi',running:'Đang chạy',completed:'Hoàn tất',interrupted:'Bị gián đoạn',failed:'Thất bại'};
  const tones = {web_alive:'success',dns_only:'info',unresolved:'neutral',dns_error:'danger',not_checked:'neutral',blocked_private_ip:'pending',error:'danger',queued:'pending',running:'pending',completed:'success',interrupted:'pending',failed:'danger'};
  let current = null, picked = new Set(), polling = false, submitting = false, viewVersion = 0;
  let detailHost = null;
  let historyJobs = [];

  async function api(path, options = {}) {
    const controller = new AbortController(), timeout = options.timeout ?? 15000;
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const response = await fetch('/api/' + path, {...options, signal:controller.signal, cache:'no-store', headers:{'Content-Type':'application/json',Authorization:'Bearer ' + $('token').value.trim(),...options.headers}});
      if (!response.ok) {
        if (response.status === 401) throw new Error('Máy chủ yêu cầu Access token. Nhập APP_TOKEN trong mục Kết nối dữ liệu rồi bấm Kết nối lại.');
        let message = await response.text();
        try { const detail = JSON.parse(message).detail; message = Array.isArray(detail) ? detail.map(item => item.msg).join('; ') : detail || message; } catch (_) { /* Plain text errors are supported. */ }
        throw new Error(message || `Máy chủ trả lỗi HTTP ${response.status}.`);
      }
      if (options.empty || response.status === 204) return null;
      return options.download ? await response.blob() : await response.json();
    } catch (error) {
      if (error.name === 'AbortError') throw new Error(`Máy chủ chưa phản hồi sau ${timeout / 1000} giây. Kiểm tra kết nối và thử lại.`);
      if (error instanceof TypeError) throw new Error('Không kết nối được máy chủ. Kiểm tra container và bấm Kết nối lại.');
      throw error;
    } finally { clearTimeout(timer); }
  }
  function showError(error) { $('message').innerHTML = '<span>' + esc(error.message) + '</span>' + (/token|kết nối|máy chủ/i.test(error.message) ? ` <a data-auth-link href="${esc(window.AppRouter.authLink())}">Mở Kết nối →</a>` : ''); $('message').hidden = false; }
  function clearError() { $('message').hidden = true; $('message').textContent = ''; }
  function setConnection(state, text) { $('connection').dataset.state = state; $('connection-label').textContent = text; }
  function busy() { return current && ['queued','running'].includes(current.status); }
  function formatDate(value) { const d = new Date(value); return Number.isNaN(d.getTime()) ? value : d.toLocaleString('vi-VN',{hour:'2-digit',minute:'2-digit',day:'2-digit',month:'2-digit',year:'numeric'}); }
  const statusRanks=['web_alive','dns_only','not_checked','unresolved','dns_error','blocked_private_ip','out_of_scope','error'];
  function visibleRows() {
    const filter=$('filter').value,order=$('asset-sort').value;
    const rows=(current?.results||[]).filter(row=>(!filter||(filter.startsWith('change:')?row.change===filter.slice(7):filter.startsWith('review:')?window.Reviews.of(row.hostname).status===filter.slice(7):row.status===filter))&&(JSON.stringify(row)+window.Reviews.of(row.hostname).note).toLowerCase().includes($('search').value.toLowerCase()));
    const rank=row=>statusRanks.includes(row.status)?statusRanks.indexOf(row.status):statusRanks.length;
    return rows.sort((a,b)=>(order==='hostname'?0:(rank(a)-rank(b))*(order==='status_desc'?-1:1))||((a.hostname>b.hostname)-(a.hostname<b.hostname)));
  }

  function telegramCard(state = {}) {
    const ready = state.token && state.chat;
    const steps = ready ? '<p class="hint">Báo khi phiên hoàn tất hoặc lỗi. Phiên theo lịch chỉ báo khi có thay đổi đáng kể. Lệnh trong chat: /status, /sessions.</p>'
      : `<ol class="setup-steps">${state.token ? '' : '<li>Trong Telegram, mở <b>@BotFather</b>, gửi <code>/newbot</code> và làm theo để lấy token.</li><li>Thêm <code>TELEGRAM_BOT_TOKEN=…</code> vào file <code>.env</code>, rồi chạy <code>docker compose up -d</code>.</li>'}<li>Mở bot vừa tạo và gửi <code>/start</code>. Bot trả lời Chat ID của bạn.</li><li>Thêm <code>TELEGRAM_CHAT_ID=…</code> vào <code>.env</code> và chạy lại <code>docker compose up -d</code>.</li></ol>`;
    return `<div class="telegram-card"><div class="section-title"><h2>Telegram</h2><span class="tag ${ready ? 'ready' : ''}">${ready ? 'Đã cấu hình' : state.token ? 'Thiếu Chat ID' : 'Chưa cấu hình'}</span></div>${steps}${ready ? '<button type="button" id="telegram-test" class="button secondary compact">Gửi tin thử</button><p id="telegram-result" class="hint" role="status"></p>' : ''}</div>`;
  }
  $('connection-details').addEventListener('click',async event => {
    const button = event.target.closest('#telegram-test'); if (!button) return;
    button.disabled = true; $('telegram-result').textContent = 'Đang gửi…';
    try { await api('telegram/test',{method:'POST',timeout:20000}); $('telegram-result').textContent = 'Đã gửi. Kiểm tra Telegram của bạn.'; }
    catch (error) { $('telegram-result').textContent = error.message; }
    finally { button.disabled = false; }
  });

  async function loadConfig() {
    try {
      const config = await api('config');
      window.ReconPanel.capabilities(config);
      window.ScanSummary.update();
      $('connection-details').innerHTML = `<h2>Trạng thái dịch vụ</h2><div class="connection-services"><div><strong>SecurityTrails</strong><span>${config.securitytrails?'Đã cấu hình key':'Chưa cấu hình key'}</span></div><div><strong>Shodan</strong><span>${config.shodan?'Đã cấu hình key':'Chưa cấu hình key'}</span></div><div><strong>Worker</strong><span>${config.worker_online===false?'Chưa sẵn sàng':'Sẵn sàng'}</span></div><div><strong>Screenshot</strong><span>${config.screenshots?'Đã cấu hình browser':'Chưa cấu hình browser'}</span></div></div>${telegramCard(config.telegram)}<h2>Công cụ</h2><p class="hint">${Object.entries(config.tools || {}).map(([name,value])=>esc(name)+' · '+esc(value.version)+' · '+(value.mode==='export/import'?'Burp import/export':value.installed?'Đã cài':'Chưa cài')).join('<br>')}</p>`;
      $('config').textContent = `Máy chủ đã kết nối · Tối đa ${config.max_hosts.toLocaleString('vi-VN')} hostname mỗi phiên.`;
      for (const [id, badge, enabled] of [['securitytrails','st-status',config.securitytrails],['shodan','shodan-status',config.shodan]]) {
        $(badge).textContent = enabled ? 'Đã kết nối' : 'Chưa có key';
        $(badge).classList.toggle('ready', enabled);
        $(id).disabled = !enabled;
        if (!enabled) $(id).checked = false;
      }
      setConnection('online','Máy chủ trực tuyến');
    } catch (error) {
      $('config').textContent = error.message;
      $('st-status').textContent = 'Chưa xác định'; $('shodan-status').textContent = 'Chưa xác định';
      setConnection('offline','Cần kết nối lại');
      throw error;
    }
  }
  async function loadHistory() {
    try {
      const jobs = await api('jobs');
      historyJobs = jobs;
      window.AppRouter.renderHistory(jobs);
    } catch (error) { $('history-empty').textContent = 'Không tải được danh sách phiên. Mở Kết nối để thử lại.'; $('history-empty').hidden = false; throw error; }
  }
  async function refreshConnection() {
    clearError(); $('connect').disabled = true; $('reload').disabled = true;
    const results = await Promise.allSettled([loadConfig(),loadHistory(),window.ReconPanel.loadPrograms(),window.ReconPanel.loadSchedules()]);
    const failure = results.find(result => result.status === 'rejected');
    if (failure) showError(failure.reason);
    $('connect').disabled = false; $('reload').disabled = false;
    if (!failure) window.AppRouter.resume();
  }

  function render() {
    const all = current?.results || [], visible = visibleRows(), running = busy();
    $('total').textContent = all.length.toLocaleString('vi-VN');
    $('web').textContent = all.filter(row => row.status === 'web_alive').length;
    $('dns').textContent = all.filter(row => row.status === 'dns_only').length;
    const progress = current?.progress || {done:0,total:0};
    $('progress').textContent = current ? `${progress.done}/${progress.total}` : '—';
    $('progress-caption').textContent = current ? labels[current.status] || current.status : 'Chưa bắt đầu';
    $('title').textContent = current?.domain || 'Subdomain';
    $('status').textContent = current ? `${formatDate(current.created_at)} · ${all.length} hostname` : 'Chưa có phiên được chọn.';
    $('job-badge').textContent = current ? labels[current.status] || current.status : 'Sẵn sàng';
    $('job-badge').className = 'badge ' + (current ? tones[current.status] || 'neutral' : 'neutral');
    $('warnings').textContent = (current?.warnings || []).join('\n'); $('warnings').hidden = !(current?.warnings || []).length;
    $('job-progress').hidden = !running; $('job-progress').classList.toggle('indeterminate',!!running && !progress.total);
    $('progress-fill').style.width = progress.total ? `${100 * progress.done / progress.total}%` : '0%';
    $('phase-label').textContent = current?.status === 'queued' ? 'Phiên đã vào hàng đợi, đang chờ xử lý…' : progress.total ? `Đang kiểm tra hoạt động: ${progress.done} / ${progress.total} hostname` : 'Đang thu thập từ các nguồn dữ liệu. Quá trình này có thể mất vài phút…';
    $('selected').textContent = `${picked.size} đã chọn`;
    $('review-selected').disabled = !picked.size;
    $('checkAll').disabled = !!running || !all.length; $('checkSelected').disabled = !!running || !picked.size; $('export').disabled = !all.length;
    $('selectAll').disabled = !visible.length; $('selectAll').checked = !!visible.length && visible.every(row => picked.has(row.hostname));
    $('selectAll').indeterminate = visible.some(row => picked.has(row.hostname)) && !$('selectAll').checked;
    $('asset-status-heading').setAttribute('aria-sort',$('asset-sort').value==='status_asc'?'ascending':$('asset-sort').value==='status_desc'?'descending':'none');
    $('sort-status-icon').textContent=$('asset-sort').value==='hostname'?'\u2195':$('asset-sort').value==='status_asc'?'\u2191':'\u2193';
    $('result-count').textContent = visible.length === all.length ? `${all.length} hostname` : `Hiển thị ${visible.length} / ${all.length} hostname`;
    $('empty-state').hidden = !!visible.length;
    if (!visible.length) {
      $('empty-state').querySelector('h3').textContent = running ? 'Đang khám phá…' : all.length ? 'Không có kết quả phù hợp' : 'Chưa có kết quả';
      $('empty-state').querySelector('p').textContent = running ? 'Kết quả sẽ tự cập nhật.' : all.length ? 'Thử đổi từ khóa hoặc bộ lọc.' : current ? 'Kiểm tra thông báo của phiên.' : 'Nhập tên miền để bắt đầu.';
    }
    if (window.ReconPanel.tab() === 'assets') $('rows').innerHTML = visible.map(row => {
      const cves = (row.shodan || []).reduce((sum,item) => sum + (item.cves || []).length,0);
      return `<tr><td><input type="checkbox" class="pick" data-host="${esc(row.hostname)}" aria-label="Chọn ${esc(row.hostname)}" ${picked.has(row.hostname)?'checked':''}></td><td><div class="host-name">${esc(row.hostname)}</div>${window.Reviews.badge(row.hostname)}<span class="host-meta">${esc((row.ips || []).join(', ') || 'Chưa có dữ liệu IP')}</span>${row.sources.map(source => `<span class="source-chip">${esc(source)}</span>`).join('')}</td><td><span class="badge ${tones[row.status] || 'neutral'}">${esc(labels[row.status] || row.status)}</span><span class="host-meta">${(row.http || []).map(item => `${item.url.startsWith('https:')?'HTTPS':'HTTP'} ${item.status}`).join(' · ')}</span></td><td>${(row.technologies || []).map(tech => `<span class="tech-chip" title="${esc(tech.evidence)}">${esc(tech.name)}</span>`).join('') || '<span class="host-meta">Chưa xác định</span>'}</td><td><div class="security-count">${(row.findings || []).length} lưu ý</div><div class="security-count ${cves?'cve':''}">${cves} CVE theo IP</div><button class="row-details" data-host="${esc(row.hostname)}">Chi tiết ↗</button></td><td><button class="row-check" data-host="${esc(row.hostname)}" ${running?'disabled':''}>Kiểm tra</button></td></tr>`;
    }).join('');
    window.ReconPanel.render(current);
    window.MapUI?.render(current,visible);
    window.AppRouter.render(current);
    if ($('details-dialog').open && detailHost) {
      const row = current?.results.find(r => r.hostname === detailHost);
      if (row) {
        const scroll = $('details-dialog').scrollTop;
        $('detail-content').innerHTML = window.ReconPanel.detailHTML(current,row);
        $('details-dialog').scrollTop = scroll;
      } else $('details-dialog').close();
    }
  }
  async function loadJob(id, version = viewVersion) {
    const job = await api('jobs/' + encodeURIComponent(id));
    if (version !== viewVersion) return;
    current = window.Reviews.merge(job); picked = new Set([...picked].filter(host => job.results.some(row => row.hostname === host)));
    render(); setConnection('online','Máy chủ trực tuyến');
  }
  async function checkHosts(hosts) {
    if (!current || busy()) return;
    clearError(); $('checkAll').disabled = true; $('checkSelected').disabled = true;
    try { current = await api(`jobs/${current.id}/check`,{method:'POST',body:JSON.stringify({hosts,shodan:$('shodan').checked,...window.ReconPanel.options()})}); render(); if (hosts?.length === 1) showDetails(hosts[0]); }
    catch (error) { showError(error); render(); }
  }
  function showDetails(host) {
    const row = current?.results.find(item => item.hostname === host); if (!row) return;
    window.AppRouter.navigate(window.AppRouter.hostURL(current.id,host));
  }
  $('scan').addEventListener('submit',async event => {
    event.preventDefault(); if (submitting) return;
    const domain = $('domain').value.trim();
    if (!domain || domain.includes('://') || /[/?#\s]/.test(domain)) { showError(new Error('Vui lòng chỉ nhập tên miền, ví dụ example.com.')); $('domain').focus(); return; }
    submitting = true; clearError(); $('start-scan').disabled = true; $('start-scan').textContent = 'Đang tạo phiên…';
    try {
      const body = {domain,sources:[...document.querySelectorAll('.source:checked')].map(input => input.value),manual_hosts:$('manual').value.split(/\s+/).filter(Boolean),check_alive:$('alive').checked,shodan:$('shodan').checked,...window.ReconPanel.options()};
      const job = await api('jobs',{method:'POST',body:JSON.stringify(body)});
      viewVersion++; current = job; picked.clear(); $('search').value = ''; $('filter').value = ''; render(); loadHistory().catch(showError);
      window.AppRouter.navigate(window.AppRouter.resultURL(job.id));
      if (window.innerWidth < 760) $('title').scrollIntoView({behavior:'smooth',block:'start'});
    } catch (error) { showError(error); }
    finally { submitting = false; $('start-scan').disabled = false; $('start-scan').innerHTML = 'Bắt đầu khám phá <span>↗</span>'; }
  });
  $('rows').addEventListener('change',event => { if (!event.target.matches('.pick')) return; event.target.checked ? picked.add(event.target.dataset.host) : picked.delete(event.target.dataset.host); render(); });
  $('rows').addEventListener('click',event => { const check = event.target.closest('.row-check'), details = event.target.closest('.row-details'); if (check) checkHosts([check.dataset.host]); if (details) showDetails(details.dataset.host); });
  $('review-selected').addEventListener('change',async event => {
    const status = event.target.value, hosts = [...picked]; event.target.value = '';
    if (!status || !hosts.length) return;
    clearError();
    try { await window.Reviews.save(hosts,{status}); picked.clear(); render(); } catch (error) { showError(error); }
  });
  $('checkAll').addEventListener('click',() => checkHosts(null));
  $('checkSelected').addEventListener('click',() => { if (picked.size) checkHosts([...picked]); });
  $('selectAll').addEventListener('change',event => { visibleRows().forEach(row => event.target.checked ? picked.add(row.hostname) : picked.delete(row.hostname)); render(); });
  let deleting = null;
  function askDelete(job, hosts) {
    if (!job) return;
    deleting = job.id;
    $('delete-target').textContent = `${job.domain} · ${formatDate(job.created_at)} · ${hosts.toLocaleString('vi-VN')} hostname`;
    $('delete-error').hidden = true; $('delete-dialog').showModal(); $('delete-cancel').focus();
  }
  $('delete-job').addEventListener('click',() => askDelete(current,current?.results.length || 0));
  $('history-rows').addEventListener('click',event => {
    const button = event.target.closest('[data-delete-job]'); if (!button) return;
    const job = historyJobs.find(item => item.id === button.dataset.deleteJob); askDelete(job,job?.result_count || 0);
  });
  $('delete-cancel').addEventListener('click',() => $('delete-dialog').close());
  $('delete-confirm').addEventListener('click',async () => {
    const id = deleting; $('delete-confirm').disabled = true;
    try {
      await api('jobs/' + encodeURIComponent(id),{method:'DELETE',empty:true});
      $('delete-dialog').close();
      if (current?.id === id) { viewVersion++; current = null; picked.clear(); render(); }
      // Replace the URL so Back does not return to a session that no longer exists.
      if (window.AppRouter.current()?.job === id) window.AppRouter.navigate('/history',true);
      await loadHistory();
    } catch (error) {
      if ($('delete-dialog').open) { $('delete-error').textContent = error.message; $('delete-error').hidden = false; } else showError(error);
    } finally { $('delete-confirm').disabled = false; }
  });
  $('history-search').addEventListener('input',()=>window.AppRouter.renderHistory(historyJobs));
  $('history-filter').addEventListener('change',()=>window.AppRouter.renderHistory(historyJobs));
  $('asset-sort').addEventListener('change',render);
  $('sort-status').addEventListener('click',()=>{const order=$('asset-sort');order.value=order.value==='hostname'?'status_asc':order.value==='status_asc'?'status_desc':'hostname';render();});
  $('search').addEventListener('input',render); $('filter').addEventListener('change',render);
  $('connect').addEventListener('click',refreshConnection); $('reload').addEventListener('click',refreshConnection);
  $('token').addEventListener('keydown',event => { if (event.key === 'Enter') refreshConnection(); });
  $('close-details').addEventListener('click',() => $('details-dialog').close());
  $('details-dialog').addEventListener('close',() => {detailHost = null;});
  $('export').addEventListener('click',()=>{
    if(current)window.ExportUI.open({id:current.id,domain:current.domain,format:$('export-format').value,dataset:window.ReconPanel.dataset(),status:$('filter').value,sort:$('asset-sort').value});
  });
  setInterval(async () => {
    if (!current || polling || !busy()) return; polling = true;
    try { await loadJob(current.id); if (!busy()) loadHistory().catch(showError); }
    catch (error) { showError(error); setConnection('offline','Mất kết nối cập nhật'); }
    finally { polling = false; }
  },2000);
  labels.partial = 'Hoàn tất một phần'; labels.cancelled = 'Đã dừng'; labels.out_of_scope = 'Ngoài scope';
  tones.partial = 'pending'; tones.cancelled = 'neutral'; tones.out_of_scope = 'neutral';
  for (const [value,text] of [['out_of_scope','Ngoài scope'],['change:new','Tài sản mới'],['change:changed','Tài sản thay đổi'],...Object.entries(window.Reviews.STATES).map(([id,label])=>['review:'+id,'Đánh dấu: '+label])]) { const option = document.createElement('option'); option.value = value; option.textContent = text; $('filter').append(option); }
  window.ExportUI.init({api});
  window.Reviews.init({api,getJob:()=>current,render});
  window.ScanSummary.init({api});
  window.ReconPanel.init({api,getJob:() => current,reload:async (id,keepRoute=false) => {viewVersion++; await loadJob(id); await loadHistory();if(!keepRoute)window.AppRouter.navigate(window.AppRouter.resultURL(id));},onError:showError,render});
  window.HomeDashboard.init({api,onError:showError});
  window.AppRouter.init({api,getJob:()=>current,loadJob:async id=>{viewVersion++;picked.clear();await loadJob(id);},loadHistory,checkHosts,render,onError:showError,clearError});
  render(); refreshConnection();
})();
