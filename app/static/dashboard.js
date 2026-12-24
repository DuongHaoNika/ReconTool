(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const number = value => Number(value || 0).toLocaleString('vi-VN');
  const statuses = {web_alive:['Web phản hồi','var(--dash-green)'],dns_only:['Chỉ DNS','var(--dash-blue)'],unresolved:['Không phân giải','var(--dash-gray)'],dns_error:['Lỗi DNS','var(--dash-red)'],not_checked:['Chưa kiểm tra','var(--dash-purple)'],blocked_private_ip:['IP bị chặn','var(--dash-gold)'],out_of_scope:['Ngoài scope','var(--dash-slate)'],error:['Lỗi kiểm tra','var(--dash-red)']};
  let api,onError,data,series='jobs',request=0;
  function activity() {
    if(!data)return;
    const rows=data.activity, width=720,height=228,left=43,right=15,top=16,bottom=34;
    const plotWidth=width-left-right,plotHeight=height-top-bottom;
    const maximum=Math.max(1,...rows.map(r=>r[series]));
    const scale=maximum<=4?maximum:Math.ceil(maximum/4)*4;
    const points=rows.map((r,i)=>({x:left+i*plotWidth/Math.max(1,rows.length-1),y:top+plotHeight*(1-r[series]/scale),row:r}));
    const path=points.map((p,i)=>(i?'L':'M')+p.x.toFixed(2)+','+p.y.toFixed(2)).join(' ');
    const floor=top+plotHeight;
    const area=path+` L${points[points.length-1].x},${floor} L${points[0].x},${floor} Z`;
    const ticks=[...new Set([0,Math.ceil(scale/4),Math.ceil(scale/2),Math.ceil(scale*3/4),scale])];
    const label=value=>new Date(value+'T00:00:00Z').toLocaleDateString('vi-VN',{day:'2-digit',month:'2-digit',timeZone:'UTC'});
    $('home-range-jobs').textContent=number(rows.reduce((sum,r)=>sum+r.jobs,0));
    $('home-range-assets').textContent=number(rows.reduce((sum,r)=>sum+r.new_assets,0));
    document.querySelectorAll('[data-home-series]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.homeSeries===series)));
    $('home-activity').innerHTML=`<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${series==='jobs'?'Số phiên quét':'Tài sản mới'} theo ngày"><defs><linearGradient id="dash-area" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--accent)" stop-opacity=".22"/><stop offset="100%" stop-color="var(--accent)" stop-opacity=".015"/></linearGradient></defs>${ticks.map(v=>{const y=top+plotHeight*(1-v/scale);return `<line class="dash-grid" x1="${left}" x2="${width-right}" y1="${y}" y2="${y}"/><text class="dash-axis" x="${left-12}" y="${y+4}" text-anchor="end">${number(v)}</text>`;}).join('')}<path d="${area}" fill="url(#dash-area)"/><path d="${path}" class="dash-line"/>${[0,Math.floor((rows.length-1)/2),rows.length-1].map(i=>`<text class="dash-axis" x="${points[i].x}" y="${height-8}" text-anchor="${i===0?'start':i===rows.length-1?'end':'middle'}">${label(rows[i].date)}</text>`).join('')}${points.map((p,i)=>`<g tabindex="0" data-point="${i}" role="img" aria-label="${esc(p.row.date)}: ${number(p.row[series])}"><rect x="${Math.max(left,p.x-plotWidth/rows.length/2)}" y="${top}" width="${Math.max(7,plotWidth/rows.length)}" height="${plotHeight}" fill="transparent"/><circle class="dash-point" cx="${p.x}" cy="${p.y}" r="4"/><title>${esc(p.row.date)}: ${number(p.row[series])}</title></g>`).join('')}</svg><div class="dash-tooltip" role="status" hidden></div>`;
    const tooltip=$('home-activity').querySelector('.dash-tooltip');
    function show(event){const point=event.target.closest('[data-point]');if(!point)return;const p=points[Number(point.dataset.point)];tooltip.textContent=label(p.row.date)+' · '+number(p.row[series])+' '+(series==='jobs'?'phiên':'tài sản mới');tooltip.style.left=Math.max(16,Math.min(84,p.x/width*100))+'%';tooltip.hidden=false;}
    const svg=$('home-activity').querySelector('svg');
    svg.addEventListener('pointerover',show);svg.addEventListener('focusin',show);
    svg.addEventListener('pointerleave',()=>{tooltip.hidden=true;});svg.addEventListener('focusout',()=>{tooltip.hidden=true;});
    $('home-activity').setAttribute('aria-busy','false');
  }
  function distribution(){
    const total=data.totals.assets,r=58,c=2*Math.PI*r;let offset=0;
    const values=Object.entries(data.asset_status).filter(([,count])=>count>0);
    const arcs=values.map(([key,count])=>{const [label,color]=statuses[key]||[key,'var(--dash-gray)'];const length=total?count/total*c:0;const arc=`<circle cx="85" cy="85" r="${r}" fill="none" stroke="${color}" stroke-width="15" stroke-dasharray="${length} ${c-length}" stroke-dashoffset="${-offset}" transform="rotate(-90 85 85)"><title>${esc(label)}: ${number(count)}</title></circle>`;offset+=length;return arc;}).join('');
    $('home-distribution').innerHTML=`<div class="dash-donut"><svg viewBox="0 0 170 170" role="img" aria-label="Phân bố ${number(total)} hostname"><circle cx="85" cy="85" r="${r}" fill="none" stroke="var(--border)" stroke-width="15"/>${arcs}</svg><div><strong>${number(total)}</strong><small>hostname</small></div></div><div class="dash-legend">${(values.length?values:[['web_alive',0],['dns_only',0],['not_checked',0]]).map(([key,count])=>{const [label,color]=statuses[key]||[key,'var(--dash-gray)'];return `<div><span><i style="background:${color}"></i>${esc(label)}</span><b>${number(count)}</b><small>${total?Math.round(count/total*100):0}%</small></div>`;}).join('')}</div>`;
  }
  function render(){
    const t=data.totals;
    for(const [id,key] of [['assets','assets'],['web','web_alive'],['endpoints','endpoints'],['findings','findings'],['programs','programs'],['domains','domains'],['schedules','schedules']]) $('home-'+id).textContent=number(t[key]);
    $('home-web-caption').textContent=(t.assets?Math.round(t.web_alive/t.assets*100):0)+'% tài sản có phản hồi web';
    $('home-queue').textContent=number(t.running)+' đang chạy · '+number(t.queued)+' đang đợi →';
    $('home-updated').textContent='Cập nhật '+new Date(data.generated_at).toLocaleString('vi-VN');
    $('home-job-total').textContent=number(t.jobs)+' phiên trong lịch sử';
    const labels={queued:['Đang đợi','pending'],running:['Đang chạy','pending'],completed:['Hoàn tất','success'],partial:['Một phần','pending'],failed:['Lỗi','danger'],cancelled:['Đã dừng','neutral'],interrupted:['Gián đoạn','neutral']};
    $('home-recent-jobs').innerHTML=data.recent_jobs.map(j=>{const [label,tone]=labels[j.status]||[j.status,'neutral'];return `<tr><td><a data-route href="/results/${encodeURIComponent(j.id)}">${esc(j.domain)} ↗</a><small class="host-meta">${esc(j.id.slice(0,8))}</small></td><td><span class="badge ${tone}">${esc(label)}</span></td><td>${number(j.result_count)}</td><td>${number(j.endpoint_count)}</td><td>${esc(new Date(j.created_at).toLocaleString('vi-VN',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}))}</td></tr>`;}).join('');
    $('home-no-jobs').hidden=!!data.recent_jobs.length;
    const maximum=Math.max(1,...data.technologies.map(t=>t.hosts));
    $('home-technologies').innerHTML=data.technologies.length?data.technologies.map(t=>`<div class="dash-tech"><div><span title="${esc(t.name)}">${esc(t.name)}</span><b>${number(t.hosts)}</b></div><div class="dash-tech-track"><span style="width:${t.hosts/maximum*100}%"></span></div></div>`).join(''):'<p class="home-chart-empty">Chưa có dữ liệu công nghệ.</p>';
    $('home-severity').innerHTML=['critical','high','medium','low','info'].map(s=>`<span class="dash-severity ${s}"><b>${number(data.severity[s])}</b>${esc(s)}</span>`).join('');
    $('home-service-state').textContent=(data.services.worker_online?'● Worker sẵn sàng':'○ Worker chưa sẵn sàng');
    activity();distribution();
    window.MapUI?.home(data.recent_jobs,api);
  }
  async function load(){
    const version=++request;$('home-refresh').disabled=true;$('home-error').hidden=true;
    try{const value=await api('dashboard?days='+$('home-range').value);if(version!==request)return;data=value;render();}
    catch(error){if(version===request){$('home-error').textContent='Không tải được thống kê. '+error.message;$('home-error').hidden=false;$('home-activity').setAttribute('aria-busy','false');}throw error;}
    finally{if(version===request)$('home-refresh').disabled=false;}
  }
  function init(deps){
    ({api,onError}=deps);
    $('home-refresh').addEventListener('click',()=>load().catch(onError));
    $('home-range').addEventListener('change',()=>load().catch(onError));
    document.querySelectorAll('[data-home-series]').forEach(b=>b.addEventListener('click',()=>{series=b.dataset.homeSeries;activity();}));
    setInterval(()=>{if(window.AppRouter?.current()?.page==='home'&&!document.hidden)load().catch(()=>{});},60000);
  }
  window.HomeDashboard={init,load};
})();
