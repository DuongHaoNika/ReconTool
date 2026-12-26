(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let api, getJob, reload, onError, programs = [], tab = 'assets', editing = null, current = null;
  const images = new Map(); let imageJob = null;
  const tools = () => [...document.querySelectorAll('.tool:checked')].map(input => input.value);
  function options() { return {program_id:$('program').value || null,tools:tools(),discovery_tools:[...document.querySelectorAll('.discovery-tool:checked')].map(i=>i.value),max_candidates:Number($('max-candidates').value),depth:Number($('crawl-depth').value),max_urls:Number($('max-urls').value),timeout:Number($('tool-timeout').value),nuclei_profile:$('nuclei-profile').value}; }
  function updateScope() {
    const p = programs.find(p => p.id === $('program').value);
    $('scope-summary').textContent = p ? `${p.platform} · ${p.rate} req/s\n${p.include.join(', ')}${p.exclude.length ? '\nLoại trừ: ' + p.exclude.join(', ') : ''}` : 'Tên miền gốc và các subdomain · 2 req/s';
    $('edit-program').hidden = !p;
    window.ScanSummary?.update();
  }
  async function loadPrograms() {
    const selection = $('program').value; programs = await api('programs');
    $('program').innerHTML = '<option value="">Phạm vi theo tên miền</option>' + programs.map(p => `<option value="${esc(p.id)}">${esc(p.name)} · ${esc(p.platform)}</option>`).join('');
    $('program').value = selection; updateScope();
  }
  async function loadSchedules() {
    const rows = await api('schedules');
    $('schedule-list').innerHTML = rows.length ? rows.map(s => `<div class="schedule-item"><span>${esc(s.scan.domain)} · ${s.interval_hours}h<br>${esc(s.error || ('Lần tới: ' + new Date(s.next_run).toLocaleString('vi-VN')))}</span><button type="button" data-delete-schedule="${esc(s.id)}" class="icon-button" aria-label="Xóa lịch">×</button></div>`).join('') : 'Chưa đặt lịch.';
  }
  function capabilities(config) {
    const available = [];
    document.querySelectorAll('.discovery-tool,#amass-source').forEach(input=>{
      const name=input.id==='amass-source'?'amass':input.value;
      input.disabled=!config.tools?.[name]?.installed;
      if(input.disabled)input.checked=false;
    });
    document.querySelectorAll('.tool').forEach(input => {
      const enabled = input.value === 'screenshots' ? config.screenshots : config.tools?.[input.value]?.installed;
      if (config.tools) { input.disabled = !enabled; if (!enabled) input.checked = false; }
      if (enabled) available.push(input.value);
      input.title = enabled ? `Đã cài ${config.tools?.[input.value]?.version || 'Chromium'}` : 'Cần image Docker mới';
    });
    $('tool-status').textContent = config.worker_mode === 'external' && config.worker_online === false ? 'Worker chưa sẵn sàng. Phiên sẽ ở hàng đợi cho đến khi worker chạy.' : config.tools ? `Sẵn sàng: ${available.join(', ') || 'chưa có công cụ'}` : '';
  }
  function table(headers, rows, className='') { return `<div class="tablewrap"><table class="${esc(className)}"><thead><tr>${headers.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`; }
  // Index each job once: scanning every endpoint for every row froze large sessions.
  const jobIndex = new WeakMap();
  function byHostname(items) {
    const map = new Map();
    for (const item of items || []) {
      let host = item.hostname;
      if (!host) try { host = new URL(item.url).hostname; } catch (_) { continue; }
      host = host.toLowerCase();
      if (map.has(host)) map.get(host).push(item); else map.set(host,[item]);
    }
    return map;
  }
  function hostData(job, host) {
    if (!job) return {endpoints:[],findings:[],changes:[]};
    if (!jobIndex.has(job)) jobIndex.set(job,{endpoints:byHostname(job.endpoints),findings:byHostname(job.scan_findings),changes:byHostname(job.changes)});
    const index = jobIndex.get(job), key = host.toLowerCase();
    return {endpoints:index.endpoints.get(key) || [],findings:index.findings.get(key) || [],changes:index.changes.get(key) || []};
  }
  function resultCell(job, row) {
    const data = hostData(job,row.hostname);
    const http = row.httpx?.length || row.http?.length || 0;
    const hasData = row.checked_at || row.dnsx || http || data.endpoints.length || data.findings.length || row.screenshot;
    const applies = job?.action !== 'check' || job.selection === null || job.selection?.includes(row.hostname);
    const running = applies && ['queued','running'].includes(job?.status);
    return `<td class="host-result"><a data-route class="result-open" href="${window.AppRouter.hostURL(job.id,row.hostname)}" data-host="${esc(row.hostname)}">Xem kết quả ↗</a><span class="host-meta">${running ? 'Đang xử lý…' : hasData ? `${http} HTTP · ${data.endpoints.length} endpoint` : 'Chưa có dữ liệu kiểm tra'}</span><span class="host-meta">${row.research ? esc(row.research.priority_score)+'/100 | ' : ''}${data.findings.length} findings${row.screenshot ? ' · Có ảnh' : ''}</span></td>`;
  }
  function detailHTML(job, row) {
    const data = hostData(job,row.hostname), http = row.httpx?.length ? row.httpx : row.http || [];
    const applies = job.action !== 'check' || job.selection === null || job.selection?.includes(row.hostname);
    const states = {queued:'Đang đợi',running:'Đang chạy',completed:'Hoàn tất',partial:'Một phần',failed:'Lỗi',cancelled:'Đã dừng',interrupted:'Gián đoạn'};
    const labels = {web_alive:'Web phản hồi',dns_only:'Chỉ DNS',not_checked:'Chưa kiểm tra',unresolved:'Không phân giải',dns_error:'Lỗi DNS',blocked_private_ip:'IP bị chặn',out_of_scope:'Ngoài scope',error:'Lỗi'};
    const section = (title,content) => `<section class="detail-section"><h3>${title}</h3>${content}</section>`;
    const json = value => `<pre>${esc(JSON.stringify(value,null,2))}</pre>`;
    const pending = applies && ['queued','running'].includes(job.status);
    const stageRows = (job.stages || []).map(s => `<tr><td>${esc(s.name)}</td><td>${esc(states[s.status] || s.status)}</td><td>${s.count ?? '—'}${s.error ? `<small class="host-meta">${esc(s.error)}</small>` : ''}</td></tr>`);
    const selected = Object.entries(job.options || {}).filter(([key,value]) => value === true && ['dnsx','httpx','gau','katana','screenshots','nuclei','ffuf','ports','javascript','verify','triage','arjun'].includes(key)).map(([key]) => key);
    if(job.action!=='check')selected.push(...(job.request?.sources||[]).filter(s=>s==='amass'),...(job.request?.discovery_tools||[]));
    for (const tool of selected) if (!(job.stages || []).some(s => s.name === tool)) stageRows.push(`<tr><td>${esc(tool)}</td><td>${pending ? 'Chờ đến lượt' : 'Chưa có trạng thái'}</td><td>—</td></tr>`);
    const count = job.selection?.length || job.results.length;
    const date = row.checked_at ? new Date(row.checked_at).toLocaleString('vi-VN') : 'Chưa kiểm tra';
    return `<div class="detail-run-state ${pending?'pending':''}" role="status">${pending ? 'Đang kiểm tra — kết quả tự cập nhật, có thể gồm dữ liệu đã lưu từ lượt trước.' : `Trạng thái: ${esc(labels[row.status] || row.status)} · ${esc(date)}`}</div><div class="host-result-stats"><span><b>${http.length}</b>HTTP</span><span><b>${data.endpoints.length}</b>Endpoints</span><span><b>${data.findings.length}</b>Findings</span><span><b>${row.screenshot?'1':'0'}</b>Ảnh</span></div>`
      + section('Các bước pipeline', applies ? `<p>Công cụ đã chọn: ${esc(selected.join(', ') || 'Chỉ kiểm tra DNS/HTTP cơ bản')}. Số kết quả mỗi bước bên dưới thuộc lượt xử lý ${count} hostname; dữ liệu chi tiết còn lại chỉ thuộc ${esc(row.hostname)}.</p>${stageRows.length ? table(['CÔNG CỤ','TRẠNG THÁI','KẾT QUẢ / LƯỢT'],stageRows) : '<p>Chưa có bước công cụ. Xem dữ liệu DNS/HTTP bên dưới.</p>'}` : '<p>Subdomain này không nằm trong lượt kiểm tra gần nhất. Bên dưới là dữ liệu đã lưu của subdomain.</p>')
      + window.ResearchUI.panel(row,pending)
      + section('DNS / CNAME',json({ips:row.ips || [],dnsx:row.dnsx || {},wildcard_candidate:row.wildcard_candidate || false}))
      + section('HTTP / HTTPS',http.length ? table(['URL','HTTP','TITLE / SERVER'],http.map(h => `<tr><td class="url-cell">${esc(h.url)}</td><td>${esc(h.status_code ?? h.status)}</td><td>${esc(h.title || '')}<small class="host-meta">${esc(h.webserver || '')}</small></td></tr>`)) : '<p>Chưa có phản hồi HTTP được lưu.</p>')
      + section('Công nghệ & bằng chứng',row.technologies?.length ? table(['CÔNG NGHỆ','BẰNG CHỨNG'],row.technologies.map(t => `<tr><td>${esc(t.name)}</td><td>${esc(t.evidence)}<small class="host-meta">${esc(t.confidence || '')}</small></td></tr>`)) : '<p>Chưa nhận diện được công nghệ.</p>')
      + section(`Endpoints (${data.endpoints.length})`,data.endpoints.length ? table(['URL','METHOD','NGUỒN','HTTP'],data.endpoints.map(e => `<tr><td class="url-cell">${esc(e.url)}${window.ResearchUI.observation(e)}</td><td>${esc(e.method)}</td><td>${esc(e.sources.join(', '))}</td><td>${esc(e.status ?? 'Chưa kiểm tra')}</td></tr>`),'host-endpoint-table') : `<p>${selected.some(t => ['katana','gau','ffuf'].includes(t)) ? 'Chưa có endpoint được lưu. Xem tiến độ/lỗi của bước thu thập.' : 'Katana, gau và ffuf chưa được chọn trong lượt gần nhất.'}</p>`)
      + section(`Findings (${data.findings.length})`,data.findings.length ? table(['PHÁT HIỆN','URL','BẰNG CHỨNG'],data.findings.map(f => `<tr><td>${esc(f.name)}<small class="host-meta">${esc(f.severity)} · Cần xác minh</small></td><td class="url-cell">${esc(f.url)}</td><td>${json(f.evidence || [])}</td></tr>`)) : `<p>${selected.includes('nuclei') ? 'Chưa có phát hiện từ các template đã chạy; xem trạng thái Nuclei phía trên.' : 'Nuclei chưa được chọn trong lượt gần nhất.'}</p>`)
      + section('Ảnh chụp',row.screenshot ? `<button type="button" class="button secondary compact" data-host-gallery="${esc(row.hostname)}">Xem ảnh của subdomain</button>` : '<p>Chưa có ảnh. Chọn Screenshot khi cần chụp giao diện.</p>')
      + section('Lưu ý cấu hình / Shodan',json({hardening:row.findings || [],shodan:row.shodan || []}) + '<p>CVE Shodan thuộc cấp IP, chưa được xác minh cho hostname.</p>')
      + section('Lỗi kiểm tra',row.errors?.length ? json(row.errors) : '<p>Không có lỗi kiểm tra được ghi nhận.</p>');
  }
  // Pace of the current step since it (re)started; hosts finished before a resume do not count.
  function remaining(step) {
    const finished = step.done - (step.offset || 0), elapsed = (Date.now() - new Date(step.started_at)) / 1000;
    return finished > 0 && elapsed > 5 ? (step.total - step.done) * elapsed / finished : 0;
  }
  function render(job) {
    current = job; const busy = ['queued','running'].includes(job?.status);
    $('repeat-job').disabled = !job || busy; $('stop-job').hidden = !busy; $('delete-job').hidden = !job || busy;
    $('stage-list').innerHTML = (job?.stages || []).map(s => `<span class="stage-pill ${esc(s.status)}" title="${esc(s.error || s.version || '')}">${esc(s.name)} · ${esc({queued:'đang đợi',running:'đang chạy',completed:'xong',partial:'một phần',failed:'lỗi',cancelled:'đã dừng',skipped:'bỏ qua'}[s.status] || s.status)}${s.status === 'running' && s.progress ? ` ${s.progress.done}/${s.progress.total}` : s.count !== undefined ? ' (' + s.count + ')' : ''}</span>`).join('');
    const resumable = {interrupted:'Chạy tiếp',cancelled:'Chạy tiếp',failed:'Chạy tiếp',partial:'Chạy tiếp phần lỗi'}[job?.status];
    $('resume-job').hidden = !resumable; $('resume-job').textContent = resumable || '';
    if (busy && job.phase && job.status === 'running') {
      const step = job.stage_progress || (job.phase === 'check' ? {name:'Kiểm tra DNS / HTTP',...job.progress,started_at:job.check_started_at,offset:job.check_offset} : null);
      const left = step && remaining(step);
      $('phase-label').textContent = step ? `${step.name} · ${step.done}/${step.total}${left ? ` · còn khoảng ${window.ScanSummary.duration(left)}` : ''}${job.estimate ? ` · cả phiên ước tính ${window.ScanSummary.duration(job.estimate.total)}` : ''}` : `${job.phase} · đang chạy`;
      $('job-progress').classList.toggle('indeterminate',!step?.total);
      $('progress-fill').style.width = step?.total ? `${100 * step.done / step.total}%` : '0%';
    }
    document.querySelectorAll('[data-tab]').forEach(b => b.setAttribute('aria-selected',String(b.dataset.tab === tab)));
    $('asset-table').hidden = tab !== 'assets'; $('asset-footer').hidden = tab !== 'assets';
    if (tab !== 'assets') $('empty-state').hidden = true;
    $('extra-panel').hidden = tab === 'assets' || tab === 'map'; $('analysis-panel').hidden = tab !== 'map';
    document.querySelector('.inventory').dataset.view = tab;
    if (tab === 'map') return;
    if (imageJob !== job?.id) { images.forEach(url => URL.revokeObjectURL(url)); images.clear(); imageJob = job?.id; }
    if (tab === 'assets') {
      const byHost = new Map((job?.results || []).map(row => [row.hostname,row]));
      document.querySelectorAll('#rows tr').forEach(tr => {
        const row = byHost.get(tr.querySelector('.pick')?.dataset.host), cell = tr.children[1];
        if (!row || !cell) return;
        tr.lastElementChild.insertAdjacentHTML('beforebegin',resultCell(job,row));
        if (row.title) cell.insertAdjacentHTML('beforeend',`<span class="host-meta">${esc(row.title)}</span>`);
        if (row.dnsx?.cname?.length) cell.insertAdjacentHTML('beforeend',`<span class="host-meta">CNAME: ${esc(row.dnsx.cname.join(', '))}</span>`);
        if (row.wildcard_candidate) cell.insertAdjacentHTML('beforeend','<span class="tag">Có thể là wildcard</span>');
        if (row.change === 'new' || row.change === 'changed') cell.insertAdjacentHTML('beforeend',`<span class="tag">${row.change === 'new' ? 'Mới' : 'Thay đổi'}</span>`);
      });
      return;
    }
    const term = $('search').value.toLowerCase();
    if (tab === 'gallery') {
      const rows = (job?.results || []).filter(r => r.screenshot && r.hostname.toLowerCase().includes(term));
      $('extra-panel').innerHTML = rows.length ? `<div class="screenshot-grid">${rows.map(r => `<figure><div class="screenshot-frame"><img alt="Ảnh ${esc(r.hostname)}" data-image="${esc(r.screenshot)}" data-time="${esc(r.screenshot_at)}" loading="lazy"></div><figcaption>${esc(r.hostname)}<small>${esc(r.title || '')}</small></figcaption></figure>`).join('')}</div>` : '<p class="panel-empty">Chưa có ảnh. Chọn Screenshot trong pipeline và kiểm tra tài sản.</p>';
      document.querySelectorAll('[data-image]').forEach(async img => {
        const id = job.id, key = id + img.dataset.image + img.dataset.time;
        try {
          if (!images.has(key)) { const blob = await api(`jobs/${id}/screenshots/${img.dataset.image}`,{download:true}); if (current?.id !== id) return; images.set(key,URL.createObjectURL(blob)); }
          img.src = images.get(key);
        } catch (_) { img.alt = 'Không tải được ảnh'; }
      }); return;
    }
    const data = (job?.[tab === 'findings' ? 'scan_findings' : tab] || []).filter(r => JSON.stringify(r).toLowerCase().includes(term));
    if (!data.length) { $('extra-panel').innerHTML = '<p class="panel-empty">Chưa có dữ liệu phù hợp.</p>'; return; }
    if (tab === 'endpoints') $('extra-panel').innerHTML = table(['URL','METHOD','THAM SỐ','NGUỒN','HTTP / QUAN SÁT'],data.map(r => `<tr><td class="url-cell">${esc(r.url)}${window.ResearchUI.observation(r)}</td><td>${esc(r.method)}</td><td>${esc((r.parameters || []).join(', '))}</td><td>${esc(r.sources.join(', '))}</td><td>${r.verified ? esc(r.status) : r.sources.includes('gau') ? 'URL lịch sử' : 'Chưa kiểm tra'}${r.change === 'new' ? '<span class="tag">Mới</span>' : ''}</td></tr>`));
    if (tab === 'findings') $('extra-panel').innerHTML = table(['PHÁT HIỆN','URL','MỨC ĐỘ','BẰNG CHỨNG'],data.map(r => `<tr><td>${esc(r.name)}<small class="host-meta">${esc(r.template_id)} · Cần xác minh</small></td><td class="url-cell">${esc(r.url)}</td><td>${esc(r.severity)}</td><td><pre>${esc(JSON.stringify(r.evidence))}</pre></td></tr>`));
    if (tab === 'changes') $('extra-panel').innerHTML = `<p class="hint change-baseline">${job.baseline_id ? 'So sánh với phiên ' + esc(job.baseline_id.slice(0,8)) : 'Phiên đầu tiên — làm mốc so sánh.'}</p>` + table(['HOSTNAME','THAY ĐỔI','CHI TIẾT'],data.map(r => `<tr><td>${esc(r.hostname)}</td><td>${esc({new:'Mới',changed:'Đã thay đổi',not_seen:'Không thấy trong phiên này'}[r.type] || r.type)}</td><td><pre>${esc(r.note || JSON.stringify({fields:r.fields,before:r.before,after:r.after},null,2))}</pre></td></tr>`));
  }
  function openProgram(p) {
    editing = p?.id || null; $('program-dialog-title').textContent = p ? 'Sửa chương trình' : 'Chương trình mới';
    $('program-name').value = p?.name || ''; $('program-platform').value = p?.platform || 'Bugcrowd'; $('program-rate').value = p?.rate || 2; $('program-brief').value = p?.brief_url || '';
    $('program-include').value = p?.include.join('\n') || ($('domain').value ? $('domain').value + '\n*.' + $('domain').value : ''); $('program-exclude').value = p?.exclude.join('\n') || '';
    $('program-ports').value = (p?.ports || [80,443]).join(','); $('program-headers').value = Object.entries(p?.headers || {}).map(([k,v]) => k + ': ' + v).join('\n');
    $('program-error').hidden = true; $('program-dialog').showModal();
  }
  function init(deps) {
    ({api,getJob,reload,onError} = deps);
    document.addEventListener('click',async event=>{
      const button=event.target.closest('[data-burp-export]');if(!button)return;
      const job=getJob();if(!job)return;
      button.disabled=true;
      try{
        const blob=await api(`jobs/${job.id}/burp/targets?host=${encodeURIComponent(button.dataset.burpExport)}`,{download:true});
        const url=URL.createObjectURL(blob),link=document.createElement('a');
        link.href=url;link.download=button.dataset.burpExport+'-burp-urls.txt';document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
      }catch(error){onError(error);}finally{button.disabled=false;}
    });
    document.addEventListener('change',async event=>{
      const input=event.target.closest('[data-burp-upload]');if(!input||!input.files.length)return;
      const job=getJob(),file=input.files[0];if(!job)return;
      input.disabled=true;
      try{
        if(file.size>2*1024*1024)throw new Error('Báo cáo tối đa 2 MiB.');
        const result=await api(`jobs/${job.id}/burp/import?host=${encodeURIComponent(input.dataset.burpUpload)}`,{method:'POST',headers:{'Content-Type':'application/xml'},body:await file.text()});
        await reload(job.id,true);
        const status=document.querySelector('#host-page-content .burp-status')||document.querySelector('#detail-content .burp-status');
        if(status)status.textContent=`Đã nhập ${result.imported} issue · bỏ qua ${result.skipped_outside_scope_or_host} ngoài scope/hostname · ${result.duplicates} trùng lặp.`;
      }catch(error){onError(error);}finally{input.disabled=false;input.value='';}
    });
    document.addEventListener('click',async event=>{
      const preset=event.target.closest('[data-recon-preset]');
      if(preset){
        const names=preset.dataset.reconPreset==='web'?['dnsx','httpx','gau','katana','javascript','verify','triage']:['dnsx','httpx','triage'];
        document.querySelectorAll('.tool').forEach(input=>{input.checked=!input.disabled&&names.includes(input.value);});
      }
      const analyze=event.target.closest('[data-analyze-host]');
      if(!analyze)return;
      const job=getJob();if(!job)return;
      analyze.disabled=true;
      try{await api(`jobs/${job.id}/research`,{method:'POST',body:JSON.stringify({hosts:[analyze.dataset.analyzeHost]})});await reload(job.id,true);}
      catch(error){onError(error);}
      finally{analyze.disabled=false;}
    });
    document.querySelectorAll('.discovery-tool').forEach(input=>input.addEventListener('change',()=>{
      const pure=document.querySelector('.discovery-tool[value=puredns]'),gen=document.querySelector('.discovery-tool[value=dnsgen]');
      if(input===gen&&gen.checked){if(pure.disabled)gen.checked=false;else pure.checked=true;}
      if(input===pure&&!pure.checked)gen.checked=false;
    }));
    $('program').addEventListener('change',updateScope);
    $('new-program').addEventListener('click',() => openProgram());
    $('edit-program').addEventListener('click',() => openProgram(programs.find(p => p.id === $('program').value)));
    $('close-program').addEventListener('click',() => $('program-dialog').close());
    $('program-form').addEventListener('submit',async e => {
      e.preventDefault(); $('save-program').disabled = true;
      try {
        const headers = {};
        for (const line of $('program-headers').value.split('\n').filter(s => s.trim())) { const colon = line.indexOf(':'); if (colon < 1) throw new Error('Header phải có dạng Name: value'); headers[line.slice(0,colon).trim()] = line.slice(colon+1).trim(); }
        const body = {name:$('program-name').value,platform:$('program-platform').value,brief_url:$('program-brief').value,include:$('program-include').value.split(/\s+/).filter(Boolean),exclude:$('program-exclude').value.split(/\s+/).filter(Boolean),rate:Number($('program-rate').value),ports:$('program-ports').value.split(',').map(Number),headers};
        const p = await api('programs' + (editing ? '/' + editing : ''),{method:editing?'PUT':'POST',body:JSON.stringify(body)});
        await loadPrograms(); $('program').value = p.id; updateScope(); $('program-dialog').close();
      } catch (error) { $('program-error').textContent = error.message; $('program-error').hidden = false; }
      finally { $('save-program').disabled = false; }
    });
    $('add-schedule').addEventListener('click',async () => {
      try {
        if (!$('program').value) throw new Error('Chọn chương trình trước khi đặt lịch.');
        if (tools().some(t => ['nuclei','ffuf','arjun'].includes(t))) throw new Error('Bỏ chọn Nuclei/ffuf/Arjun khi đặt lịch recon tự động.');
        const scan = {...options(),domain:$('domain').value.trim(),sources:[...document.querySelectorAll('.source:checked')].map(i => i.value),manual_hosts:$('manual').value.split(/\s+/).filter(Boolean),check_alive:$('alive').checked,shodan:$('shodan').checked};
        await api('schedules',{method:'POST',body:JSON.stringify({scan,interval_hours:Number($('schedule-interval').value)})}); await loadSchedules();
      } catch (error) { onError(error); }
    });
    $('schedule-list').addEventListener('click',async e => { const b = e.target.closest('[data-delete-schedule]'); if (!b) return; try { await api('schedules/' + b.dataset.deleteSchedule,{method:'DELETE',empty:true}); await loadSchedules(); } catch (error) { onError(error); } });
    $('stop-job').addEventListener('click',async () => { const job = getJob(); if (!job) return; try { await api(`jobs/${job.id}/cancel`,{method:'POST'}); await reload(job.id); } catch (error) { onError(error); } });
    $('resume-job').addEventListener('click',async () => {
      const job = getJob(); if (!job) return;
      $('resume-job').disabled = true;
      try { await api(`jobs/${job.id}/resume`,{method:'POST'}); await reload(job.id,true); }
      catch (error) { onError(error); }
      finally { $('resume-job').disabled = false; }
    });
    $('repeat-job').addEventListener('click',async () => {
      const job = getJob(); if (!job) return;
      try { const created = await api('jobs',{method:'POST',body:JSON.stringify({...job.request,domain:job.domain,...options(),program_id:job.program_id || $('program').value || null})}); await reload(created.id); }
      catch (error) { onError(error); }
    });
    $('detail-content').addEventListener('click',e => {
      const button = e.target.closest('[data-host-gallery]');
      if (!button) return;
      $('details-dialog').close(); tab = 'gallery'; $('search').value = button.dataset.hostGallery; deps.render();
    });
    document.querySelectorAll('[data-tab]').forEach(b => b.addEventListener('click',() => {const job=getJob();if(job)window.AppRouter.navigate(window.AppRouter.resultURL(job.id,b.dataset.tab));}));
  }
  window.ReconPanel = {init,render,options,capabilities,loadPrograms,loadSchedules,detailHTML,setTab:value=>{tab=value;},tab:()=>tab,dataset:() => ({endpoints:'endpoints',findings:'findings',changes:'changes'}[tab] || 'assets')};
})();
