(() => {
  'use strict';
  const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const tags=items=>items.map(t=>`<span class="tag">${esc(t)}</span>`).join(' ');
  function observation(row){
    const check=row.verification;
    return (check?`<small class="host-meta">HEAD ${esc(check.status??check.state)} · ${esc(check.state)}</small>`:'')+tags(row.tags||[]);
  }
  function parameterPanel(row,busy){
    const records=row.hidden_parameters||[];
    return `<section class="detail-section"><h3>Tham số ẩn · Arjun / Param Miner</h3><p class="hint">Arjun kiểm tra GET khi được chọn trong pipeline, tối đa 3 URL/lượt và 80 request/URL. Kết quả là tín hiệu cần xác minh.</p>${records.map(r=>`<article class="hidden-param-record"><b>${esc(r.tool==='arjun'?'Arjun':'Param Miner · nhập từ Burp')}</b><div class="url-cell">${esc(r.url)}</div><div class="research-signals">${tags(r.parameters||[])||'<span class="hint">Chưa phát hiện tham số trong phạm vi đã chạy.</span>'}</div><small class="hint">${esc(r.method)} · ${esc(r.status)}${r.budget?.requests!==undefined?' · '+r.budget.requests+' request':''}${r.budget?.exhausted?' · Đạt giới hạn request':''}</small></article>`).join('')||'<p class="hint">Chưa có lượt Arjun hoặc kết quả Param Miner được nhập.</p>'}<div class="burp-exchange"><h3>Kết nối workflow Burp</h3><p class="hint">Param Miner chạy trong Burp Suite. Xuất URL của hostname này, chạy “Guess params/headers/cookies” trong Burp rồi nhập báo cáo issues XML. Không nhập request/response hoặc cookie vào hệ thống.</p><div class="burp-actions"><button type="button" class="button secondary compact" data-burp-export="${esc(row.hostname)}">↓ URL cho Burp</button><label class="button secondary compact">↑ Nhập Burp XML<input type="file" accept=".xml,application/xml,text/xml" data-burp-upload="${esc(row.hostname)}" hidden ${busy?'disabled':''}></label></div><p class="burp-status" role="status"></p></div></section>`;
  }
  function panel(row,busy){
    const r=row.research;
    return `<section class="detail-section research-panel"><div class="section-title"><h3>Ưu tiên nghiên cứu</h3><button type="button" class="button secondary compact" data-analyze-host="${esc(row.hostname)}" ${busy?'disabled':''}>Phân tích dữ liệu đã lưu</button></div>${r?`<div class="research-summary"><strong>${esc(r.priority_score)}<small>/100</small></strong><div><b>${esc({high:'Ưu tiên cao',medium:'Ưu tiên vừa',low:'Ưu tiên thấp'}[r.priority])}</b><p>${r.endpoint_count} URL · ${r.route_groups.length} nhóm route · ${r.parameters.length} tham số · ${r.head_checked} URL đã kiểm tra HEAD</p></div></div><p class="hint">Điểm heuristic để chọn mục tiêu kiểm tra thủ công; không phải mức độ lỗ hổng.</p><div class="research-signals">${r.reasons.map(s=>`<span class="tag">${esc(s.detail)} · ${s.count}</span>`).join('')||'<span class="hint">Chưa có tín hiệu nổi bật trong dữ liệu đã lưu.</span>'}</div><details><summary>Tham số quan sát được (${r.parameters.length})</summary><div class="research-signals">${tags(r.parameters.map(p=>p.name+' ('+p.endpoints+')'))||'Chưa có tham số.'}</div></details><details><summary>Nhóm route (${r.route_groups.length}, tối đa 200)</summary><pre>${esc(r.route_groups.map(g=>g.route+' · '+g.variants+' URL').join('\n'))||'Chưa có route.'}</pre></details>`:'<p class="hint">Phân tích endpoint đã lưu để nhóm route, thống kê tham số và gợi ý ưu tiên. Thao tác này không gửi request đến target.</p>'}</section>`
    +parameterPanel(row,busy)
    +`<section class="detail-section"><h3>Cổng TCP</h3>${row.port_scan?`<p class="hint">Kiểm tra kết nối trên một IP public đã phân giải; cổng mở không xác nhận ứng dụng hay lỗ hổng của hostname.</p><pre>${esc(JSON.stringify(row.port_scan,null,2))}</pre>`:'<p class="hint">Chọn TCP ports trong pipeline để kiểm tra các cổng được khai báo trong chương trình.</p>'}</section>`;
  }
  window.ResearchUI={panel,observation};
})();
