(() => {
  'use strict';
  const $=id=>document.getElementById(id);
  const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let api,context,schema,serial=0,busy=false;
  const choices=new Map();
  function update(){
    const full=$('export-mode').value==='report';
    $('export-column-section').hidden=full;
    const selected=[...document.querySelectorAll('#export-column-list input:checked')];
    $('export-column-count').textContent=selected.length+' cột đã chọn';
    const count=$('export-status-filter').value?schema?.statuses.find(s=>s.value===$('export-status-filter').value)?.count:schema?.total;
    $('export-match-count').textContent=count===undefined?'':`${count} subdomain phù hợp${count===0?' · Báo cáo sẽ rỗng.':''}`;
    $('confirm-export').disabled=busy||!schema||(!full&&!selected.length);
    $('confirm-export').textContent=busy?'Đang tạo báo cáo…':'↓ Tải báo cáo';
    document.querySelectorAll('#export-dialog select,#export-column-list input,[data-export-columns]').forEach(input=>{input.disabled=busy;});
    if(context&&schema)choices.set(context.dataset,selected.map(input=>input.value));
  }
  async function open(options){
    if(busy)return;
    const version=++serial;context={...options};schema=null;
    $('export-dialog-error').hidden=true;
    $('export-dialog-title').textContent='Xuất '+({assets:'subdomain',endpoints:'endpoints',findings:'findings',changes:'thay đổi'}[context.dataset]);
    $('export-dialog-target').textContent=context.host||context.domain;
    $('export-mode').value='table';
    document.querySelector('[data-export-columns=basic]').textContent=context.dataset==='assets'?'Subdomain + trạng thái':'URL / hostname + trạng thái';
    $('export-mode').querySelector('[value=report]').disabled=context.dataset!=='assets';
    $('export-dialog-format').value=context.format;
    $('export-sort').value=context.sort||'hostname';
    $('export-status-filter').innerHTML='<option value="">Đang tải…</option>';
    $('export-column-list').innerHTML='<p class="hint">Đang tải danh sách cột…</p>';
    $('export-column-count').textContent='';$('export-match-count').textContent='';
    $('export-column-section').hidden=false;$('confirm-export').disabled=true;
    if(!$('export-dialog').open)$('export-dialog').showModal();
    try{
      const query=new URLSearchParams({dataset:context.dataset});if(context.host)query.set('host',context.host);
      const value=await api(`jobs/${context.id}/export-fields?${query}`);
      if(version!==serial||!$('export-dialog').open)return;
      schema=value;
      $('export-status-filter').innerHTML='<option value="">Tất cả trạng thái</option>'+schema.statuses.map(s=>`<option value="${esc(s.value)}">${esc(s.label)} (${s.count})</option>`).join('');
      $('export-status-filter').value=schema.statuses.some(s=>s.value===context.status)?context.status:'';
      const saved=choices.get(context.dataset),defaults=context.dataset==='assets'?['hostname','status','ips','http','technologies']:schema.fields.map(f=>f.key);
      const selected=new Set(saved||defaults);
      $('export-column-list').innerHTML=schema.fields.map(f=>`<label><input type="checkbox" value="${esc(f.key)}" ${selected.has(f.key)?'checked':''}><span>${esc(f.label)}<small>${esc(f.key)}</small></span></label>`).join('');
      update();
    }catch(error){if(version===serial){$('export-dialog-error').textContent=error.message;$('export-dialog-error').hidden=false;}}
  }
  function init(deps){
    ({api}=deps);
    document.body.insertAdjacentHTML('beforeend',`<dialog id="export-dialog" aria-labelledby="export-dialog-title"><form id="export-dialog-form"><div class="section-title"><div><h2 id="export-dialog-title">Xuất kết quả</h2><p id="export-dialog-target" class="hint"></p></div><button type="button" id="close-export-dialog" class="icon-button" aria-label="Đóng tùy chọn xuất">×</button></div><div class="export-settings-grid"><label>Chế độ<select id="export-mode"><option value="table">Bảng tùy chỉnh</option><option value="report">Báo cáo đầy đủ</option></select></label><label>Định dạng<select id="export-dialog-format"><option value="xlsx">Excel (.xlsx)</option><option value="txt">Text (.txt)</option><option value="pdf">PDF (.pdf)</option><option value="json">JSON (.json)</option><option value="csv">CSV (.csv)</option></select></label><label>Trạng thái subdomain<select id="export-status-filter"></select></label><label>Sắp xếp<select id="export-sort"><option value="hostname">Hostname A–Z</option><option value="status_asc">Trạng thái · Web phản hồi trước</option><option value="status_desc">Trạng thái · Web phản hồi sau</option></select></label></div><p class="hint">Bộ lọc áp dụng riêng cho báo cáo, không áp dụng ô tìm kiếm. Bảng tùy chỉnh chỉ xuất các cột đã chọn; báo cáo đầy đủ kèm dữ liệu liên quan.</p><section id="export-column-section"><div class="export-column-actions"><strong>Cột muốn xuất</strong><div><button type="button" data-export-columns="basic">Subdomain + trạng thái</button><button type="button" data-export-columns="all">Chọn tất cả</button><button type="button" data-export-columns="none">Bỏ chọn</button></div></div><div id="export-column-list"></div><p id="export-column-count" class="hint"></p></section><div id="export-dialog-error" class="notice error" role="alert" hidden></div><div class="export-dialog-footer"><span id="export-match-count" class="hint" role="status"></span><button id="confirm-export" class="button primary" type="submit" disabled>↓ Tải báo cáo</button></div></form></dialog>`);
    $('close-export-dialog').addEventListener('click',()=>{if(!busy)$('export-dialog').close();});
    $('export-dialog').addEventListener('cancel',event=>{if(busy)event.preventDefault();});
    $('export-mode').addEventListener('change',update);$('export-status-filter').addEventListener('change',update);$('export-column-list').addEventListener('change',update);
    document.querySelectorAll('[data-export-columns]').forEach(button=>button.addEventListener('click',()=>{
      const mode=button.dataset.exportColumns;
      document.querySelectorAll('#export-column-list input').forEach(input=>{input.checked=mode==='all'||(mode==='basic'&&['hostname','status','url'].includes(input.value));});update();
    }));
    $('export-dialog-form').addEventListener('submit',async event=>{
      event.preventDefault();if(!context||!schema||busy)return;
      const columns=[...document.querySelectorAll('#export-column-list input:checked')].map(input=>input.value),full=$('export-mode').value==='report';
      if(!full&&!columns.length)return;
      const target={...context},format=$('export-dialog-format').value;
      const query=new URLSearchParams({dataset:target.dataset,sort:$('export-sort').value});
      if(target.host)query.set('host',target.host);
      if(!full)query.set('columns',columns.join(','));
      if($('export-status-filter').value)query.set('status',$('export-status-filter').value);
      busy=true;update();$('close-export-dialog').disabled=true;$('export-dialog-error').hidden=true;
      try{
        const blob=await api(`jobs/${target.id}/export/${format}?${query}`,{download:true,timeout:60000});
        const url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download=target.host?`${target.host}-${target.dataset}.${format}`:`${target.domain}.${format}`;
        document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);$('export-dialog').close();
      }catch(error){$('export-dialog-error').textContent=error.message;$('export-dialog-error').hidden=false;}
      finally{busy=false;$('close-export-dialog').disabled=false;update();}
    });
  }
  window.ExportUI={init,open};
})();
