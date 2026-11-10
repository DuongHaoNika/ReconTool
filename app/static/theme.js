// Apply before CSS loads to avoid flashing the wrong theme.
(() => {
  let theme;
  try { theme = localStorage.getItem('recon-theme'); } catch (_) { /* Storage may be disabled. */ }
  document.documentElement.dataset.theme = ['light', 'dark'].includes(theme)
    ? theme : matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
})();
