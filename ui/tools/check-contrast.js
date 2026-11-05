// WCAG contrast guard for the TraceLayer themes.
// Reads the real tokens from src/styles.css (the dark and light blocks), so the check can never drift from the app.
// Usage: node ui/tools/check-contrast.js      (exit code 1 when any pair fails)
const fs = require('fs');
const path = require('path');

const css = fs.readFileSync(path.join(__dirname, '..', 'app', 'src', 'styles.css'), 'utf8');

function block(selectorRegex) {
  const m0 = selectorRegex.exec(css);
  if (!m0) throw new Error('token block not found: ' + selectorRegex);
  const i = m0.index;
  const body = css.slice(css.indexOf('{', i) + 1, css.indexOf('}', i));
  const out = {};
  for (const m of body.matchAll(/--([\w-]+):\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const lin = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
const lum = (c) => 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
const over = (fg, a, bg) => fg.map((v, i) => v * a + bg[i] * (1 - a));
const hue = (c) => {
  const [r, g, b] = c.map((v) => v / 255);
  const mx = Math.max(r, g, b), mn = Math.min(r, g, b), d = mx - mn;
  if (!d) return 0;
  const h = mx === r ? ((g - b) / d) % 6 : mx === g ? (b - r) / d + 2 : (r - g) / d + 4;
  return Math.round((h * 60 + 360) % 360);
};

const themes = {
  'Dark': block(/:root,\s*:root\[data-theme='dark'\]/),
  'Light': block(/:root\[data-theme='light'\]\s*\{/),
};

let fails = 0;
const check = (label, r, need) => {
  const ok = r >= need;
  if (!ok) fails++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${r.toFixed(2).padStart(5)}  (need ${need})  ${label}`);
};

for (const [name, t] of Object.entries(themes)) {
  console.log(`\n== ${name} ==`);
  const c = (k) => hex(t[k]);
  const tint = parseFloat(t['tint']) / 100;
  const surfaces = ['bg', 'panel', 'raised', 'hover'];

  for (const s of surfaces) for (const k of ['text', 'text-2', 'text-3']) check(`${k} on ${s}`, ratio(c(k), c(s)), 4.5);

  for (const s of ['bg', 'panel', 'raised']) check(`accent as text on ${s}`, ratio(c('accent'), c(s)), 4.5);
  for (const s of ['bg', 'panel']) check(`accent as a boundary on ${s} (non-text)`, ratio(c('accent'), c(s)), 3);
  check('accent-ink on accent (primary button)', ratio(c('accent-ink'), c('accent')), 4.5);
  check('accent-ink on accent-hover (primary button hover)', ratio(c('accent-ink'), c('accent-hover')), 4.5);
  for (const s of ['panel', 'raised']) check(`text on selected tint (accent ${t['tint']}) over ${s}`, ratio(c('text'), over(c('accent'), tint, c(s))), 4.5);

  for (const s of ['panel', 'raised']) check(`accent text on its ${t['tint']} tint over ${s} (needs-action badge)`, ratio(c('accent'), over(c('accent'), tint, c(s))), 4.5);
  for (const k of ['sev-high', 'sev-med', 'sev-low', 'sev-info', 'observed', 'inferred', 'missing']) {
    for (const s of ['panel', 'raised']) {
      check(`${k} on its ${t['tint']} tint over ${s} (badge)`, ratio(c(k), over(c(k), tint, c(s))), 4.5);
    }
    check(`${k} as text on hover`, ratio(c(k), c('hover')), 4.5);
  }

  const names = ['accent', 'sev-high', 'sev-med', 'sev-low', 'observed', 'inferred'];
  const hues = Object.fromEntries(names.map((k) => [k, hue(c(k))]));
  console.log('hues:', hues);
  for (const k of names.slice(1)) {
    const d = Math.min(Math.abs(hues.accent - hues[k]), 360 - Math.abs(hues.accent - hues[k]));
    if (d < 25) { fails++; console.log(`FAIL accent hue is only ${d} degrees from ${k}`); }
  }
}
console.log(`\n${fails} failing check(s)`);
process.exit(fails ? 1 : 0);
