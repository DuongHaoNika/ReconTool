(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let deps, route, serial = 0, pending = null;
  const views = ['home','subdomains','history','connections','results','host'];
  function parse(path) {
    const url = new URL(path,location.origin), parts = url.pathname.split('/').filter(Boolean);
    if (parts.length === 1 && ['home','subdomains','history','connections'].includes(parts[0])) return {page:parts[0],path:url.pathname,query:url.searchParams};
    if (parts[0] === 'results' && /^[a-zA-Z0-9_-]+$/.test(parts[1] || '')) {
      if (parts.length === 2) return {page:'results',job:parts[1],tab:'assets',path:url.pathname,query:url.searchParams};
      if (parts.length === 3 && ['map','gallery','endpoints','findings','changes'].includes(parts[2])) return {page:'results',job:parts[1],tab:parts[2],path:url.pathname,query:url.searchParams};
      if (parts.length === 4 && parts[2] === 'subdomains') {
        try { return {page:'host',job:parts[1],host:decodeURIComponent(parts[3]),path:url.pathname,query:url.searchParams}; } catch (_) {}
      }
    }
    return null;
  }
  function resultURL(id,tab='assets') { return '/results/' + encodeURIComponent(id) + (tab === 'assets' ? '' : '/' + tab); }
  function hostURL(id,host) { return resultURL(id) + '/subdomains/' + encodeURIComponent(host); }
  function movePipeline(page) {
    const target = page === 'subdomains' ? $('scan-pipeline-slot') : page === 'host' ? $('host-pipeline-slot') : $('result-pipeline-slot');
    target.append($('shodan').closest('label'),document.querySelector('.tool-options'));
  }
  function showPage(page) {
    views.forEach(name => $(name + '-page').hidden = name !== page);
    document.querySelectorAll('.sidebar .nav').forEach(a => {
      const active = a.getAttribute('href') === '/' + (['results','host'].includes(page) ? 'history' : page);
      a.classList.toggle('active',active);
      if (active) a.setAttribute('aria-current','page'); else a.removeAttribute('aria-current');
    });
    const title = {home:'Tổng quan',subdomains:'Quét mới',history:'Phiên quét',connections:'Kết nối',results:'Kết quả',host:'Kết quả subdomain'}[page];
    $('page-title').textContent = title;
    document.title = title + ' · ReconTool';
    movePipeline(page);
  }
  async function apply() {
    const version = ++serial;
    const previous = route;
    route = parse(location.href);
    if (!route) { navigate('/subdomains',true); return; }
    if (previous?.job !== route.job || previous?.host !== route.host) $('host-export-status').hidden = true;
    showPage(route.page);
    deps.clearError();
    $('breadcrumbs').innerHTML = ['results','host'].includes(route.page) ? `<a data-route href="/history">Phiên quét</a><span>/</span><a data-route href="${resultURL(route.job)}">Phiên ${esc(route.job.slice(0,8))}</a>${route.page==='host' ? '<span>/</span><strong>' + esc(route.host) + '</strong>' : ''}` : '';
    $('breadcrumbs').hidden = !['results','host'].includes(route.page);
    if (route.page === 'connections') {
      const next = route.query.get('next');
      if (next && next.startsWith('/') && !next.startsWith('//') && parse(next)) pending = next;
      return;
    }
    if (route.page === 'home') {
      try { await window.HomeDashboard.load(); if (version === serial) pending = null; }
      catch (error) { if (version === serial) {pending = '/home';deps.onError(error);} }
      return;
    }
    if (!route.job) return;
    $('route-loading').hidden = false;
    $('host-recheck').disabled = true;
    $('host-export').disabled = true;
    if (deps.getJob()?.id !== route.job) {
      document.querySelector('#results-page .results').hidden = true;
      $('host-page-content').innerHTML = '';
    }
    try {
      if (route.page === 'results') window.ReconPanel.setTab(route.tab);
      if (deps.getJob()?.id !== route.job) await deps.loadJob(route.job);
      if (version !== serial) return;
      document.querySelector('#results-page .results').hidden = false;
      if (route.page === 'results') {
        if (route.query.has('host')) $('search').value = route.query.get('host');
      }
      deps.render();
      pending = null;
    } catch (error) { if (version === serial) { pending = route.path + location.search; deps.onError(error); } }
    finally { if (version === serial) $('route-loading').hidden = true; }
  }
  function navigate(path,replace=false) {
    if (!parse(path)) return;
    if (replace || location.pathname + location.search !== path) history[replace ? 'replaceState' : 'pushState']({},'',path);
    apply(); window.scrollTo(0,0);
  }
  function render(job) {
    if (route?.page !== 'host' || job?.id !== route.job) return;
    const row = job.results.find(r => r.hostname === route.host);
    $('host-page-title').textContent = route.host;
    $('host-back').href = resultURL(route.job);
    $('host-recheck').disabled = !row || ['queued','running'].includes(job.status);
    $('host-export').disabled = !row;
    $('host-review').hidden = !row;
    // Outside the content below, which live updates rebuild while the user may be typing.
    if (row && $('host-review').dataset.host !== row.hostname) { $('host-review').dataset.host = row.hostname; $('host-review').innerHTML = '<h2>Đánh dấu</h2>' + window.Reviews.slot(row.hostname); }
    window.Reviews.mount($('host-review'));
    $('host-page-content').innerHTML = row ? window.ReconPanel.detailHTML(job,row) : '<p class="panel-empty">Không có subdomain này trong phiên đã chọn.</p>';
  }
  function renderHistory(jobs) {
    const term = $('history-search').value.toLowerCase(), status = $('history-filter').value;
    const rows = jobs.filter(j => (!status || j.status === status) && j.domain.toLowerCase().includes(term));
    const labels = {queued:'Đang đợi',running:'Đang chạy',completed:'Hoàn tất',partial:'Một phần',failed:'Lỗi',cancelled:'Đã dừng',interrupted:'Gián đoạn'};
    const tones = {queued:'pending',running:'pending',completed:'success',partial:'pending',failed:'danger'};
    $('history-rows').innerHTML = rows.map(j => `<tr><td><a data-route class="history-job-link" href="${resultURL(j.id)}">${esc(j.domain)}</a><span class="host-meta">${esc(j.id.slice(0,8))}</span></td><td><span class="badge ${tones[j.status] || 'neutral'}">${esc(labels[j.status] || j.status)}</span></td><td>${esc(new Date(j.created_at).toLocaleString('vi-VN'))}</td><td>${j.result_count ?? '—'}</td><td>${j.endpoint_count ?? '—'}</td><td><a data-route class="button secondary compact" href="${resultURL(j.id)}">Mở kết quả ↗</a> <button type="button" class="button quiet compact delete-button" data-delete-job="${esc(j.id)}" aria-label="Xóa phiên ${esc(j.domain)}" ${['queued','running'].includes(j.status)?'disabled title="Dừng phiên trước khi xóa"':''}>Xóa</button></td></tr>`).join('');
    $('history-empty').hidden = !!rows.length;
  }
  function authLink() {
    const next = route?.page === 'connections' ? pending : location.pathname + location.search;
    return '/connections' + (next ? '?next=' + encodeURIComponent(next) : '');
  }
  function resume() {
    if (pending) { const target = pending; pending = null; navigate(target); }
  }
  function exportHost() {
    if(route?.page!=='host'||deps.getJob()?.id!==route.job)return;
    const job=deps.getJob();
    window.ExportUI.open({id:job.id,domain:job.domain,host:route.host,format:$('host-export-format').value,dataset:$('host-export-dataset').value,sort:$('asset-sort').value});
  }
  function init(options) {
    deps = options;
    const layout = document.querySelector('.workspace-grid');
    layout.id = 'scan-layout';
    $('subdomains-page').append(layout);
    $('results-page').append(document.querySelector('.results'));
    $('connections-page').prepend($('connections'));
    $('history-refresh').addEventListener('click',()=>deps.loadHistory().catch(deps.onError));
    $('host-recheck').addEventListener('click',()=>{if(route?.host)deps.checkHosts([route.host]);});
    $('host-export').addEventListener('click',exportHost);
    $('message').addEventListener('click',e=>{const a=e.target.closest('[data-auth-link]');if(a){e.preventDefault();navigate(authLink());}});
    document.addEventListener('click',e=>{
      const a=e.target.closest('a[data-route]');
      if(!a||e.defaultPrevented||e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||a.target==='_blank')return;
      const url=new URL(a.href);if(url.origin!==location.origin||!parse(url.href))return;
      e.preventDefault();navigate(url.pathname+url.search);
    });
    window.addEventListener('popstate',apply);
    for(const container of ['host-page-content','detail-content']) $(container).addEventListener('click',e=>{
      const b=e.target.closest('[data-host-gallery]');if(!b)return;
      e.stopImmediatePropagation();
      if($('details-dialog').open)$('details-dialog').close();
      const job=deps.getJob();if(job)navigate(resultURL(job.id,'gallery')+'?host='+encodeURIComponent(b.dataset.hostGallery));
    });
    apply();
  }
  window.AppRouter={init,navigate,render,renderHistory,resultURL,hostURL,authLink,resume,current:()=>route};
})();
