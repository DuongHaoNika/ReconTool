// Review marks and notes per hostname. They live outside sessions, so a rescan keeps them.
(() => {
  'use strict';
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const STATES = {new:'Chưa xem',reviewing:'Đang xem',issue:'Có lỗi',skipped:'Bỏ qua'}, TONES = {reviewing:'pending',issue:'danger',skipped:'neutral'};
  const EMPTY = {status:'new',note:''};
  // saved: newest answer from the server. drafts: text typed but not stored yet.
  const saved = new Map(), drafts = new Map(), timers = new Map(), messages = new Map();
  let deps, queue = Promise.resolve();

  const of = host => deps?.getJob()?.reviews?.[host] || saved.get(host) || EMPTY;
  // A poll that started before a save can arrive after it, so the newer mark wins.
  function merge(job) {
    job.reviews ||= {};
    for (const [host, review] of saved) if (!job.reviews[host] || job.reviews[host].updated_at < review.updated_at) job.reviews[host] = review;
    return job;
  }
  function badge(host) {
    const review = of(host), note = review.note ? `<span class="review-note" title="${esc(review.note)}">✎ ${esc(review.note)}</span>` : '';
    return (review.status === 'new' ? '' : `<span class="badge ${TONES[review.status]}">${STATES[review.status]}</span>`) + note;
  }
  // One request at a time keeps answers in the order the changes were made.
  function save(hosts, change) {
    const send = async () => {
      const result = await deps.api('reviews', {method:'PUT',body:JSON.stringify({hosts,...change})});
      for (const [host, review] of Object.entries(result)) saved.set(host, review);
      const job = deps.getJob(); if (job) merge(job);
      deps.render();
    };
    const task = queue.then(send);
    queue = task.catch(() => {});
    return task;
  }
  async function store(host, change) {
    messages.set(host, 'Đang lưu…'); sync();
    try { await save([host], change); if (drafts.get(host) === change.note) drafts.delete(host); messages.set(host, drafts.has(host) ? 'Chưa lưu' : 'Đã lưu'); }
    catch (error) { messages.set(host, 'Không lưu được: ' + error.message); }
    sync();
  }
  function flush(host) {
    clearTimeout(timers.get(host)); timers.delete(host);
    if (drafts.has(host)) store(host, {note:drafts.get(host)});
  }

  const slot = host => `<div class="review-editor" data-review-editor="${esc(host)}"></div>`;
  function mount(root) {
    for (const box of root.querySelectorAll('[data-review-editor]')) if (!box.firstChild) {
      box.innerHTML = `<div class="review-choices" role="group" aria-label="Đánh dấu host">${Object.entries(STATES).map(([id, label]) => `<button type="button" data-review-status="${id}">${label}</button>`).join('')}</div><label>Ghi chú<textarea rows="3" maxlength="4000" placeholder="Đã thử gì, cần kiểm tra thêm gì…"></textarea></label><p class="review-state" role="status"></p>`;
    }
    sync();
  }
  function sync() {
    for (const box of document.querySelectorAll('[data-review-editor]')) {
      if (!box.firstChild) continue;
      const host = box.dataset.reviewEditor, review = of(host), text = box.querySelector('textarea'), value = drafts.get(host) ?? review.note;
      box.querySelectorAll('[data-review-status]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.reviewStatus === review.status)));
      if (text.value !== value) text.value = value;
      const message = messages.get(host) || (review.updated_at ? 'Cập nhật ' + new Date(review.updated_at).toLocaleString('vi-VN') : 'Tự lưu, giữ lại khi quét lại');
      const state = box.querySelector('.review-state'); if (state.textContent !== message) state.textContent = message;
    }
  }
  // Live updates may rebuild the panel around the text box; put the caret back where it was.
  function keepTyping(root, rebuild) {
    const old = document.activeElement, box = root.contains(old) && old.matches('textarea') && old.closest('[data-review-editor]');
    const host = box && box.dataset.reviewEditor, range = box && [old.selectionStart, old.selectionEnd];
    rebuild(); mount(root);
    const next = host && [...root.querySelectorAll('[data-review-editor]')].find(b => b.dataset.reviewEditor === host)?.querySelector('textarea');
    if (next && next !== document.activeElement) { next.focus({preventScroll:true}); next.setSelectionRange(...range); }
  }

  const hostOf = target => target.closest('[data-review-editor]')?.dataset.reviewEditor;
  document.addEventListener('click', event => {
    const button = event.target.closest('[data-review-status]'); if (button) store(hostOf(button), {status:button.dataset.reviewStatus});
  });
  document.addEventListener('input', event => {
    const host = event.target.matches('.review-editor textarea') && hostOf(event.target); if (!host) return;
    drafts.set(host, event.target.value); messages.set(host, 'Chưa lưu'); sync();
    clearTimeout(timers.get(host)); timers.set(host, setTimeout(() => flush(host), 800));
  });
  document.addEventListener('change', event => { if (event.target.matches('.review-editor textarea')) flush(hostOf(event.target)); });
  window.addEventListener('beforeunload', event => { if (drafts.size) event.preventDefault(); });
  window.Reviews = {STATES,of,merge,badge,save,slot,mount,keepTyping,init:value => { deps = value; }};
})();
