// Runs before first paint (an external file, because the desktop app's CSP blocks inline scripts).
// Sets the theme attribute so the window never flashes the wrong theme.
(function () {
  var mode = 'system';
  try {
    var s = JSON.parse(localStorage.getItem('tl.appearance') || '{}');
    if (s.mode === 'light' || s.mode === 'dark') mode = s.mode;
  } catch (e) { /* storage unavailable: use defaults */ }
  var dark = mode === 'dark' || (mode === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  var root = document.documentElement;
  root.setAttribute('data-theme', dark ? 'dark' : 'light');
})();
