// Tiny dependency-free charts (HTML bars + SVG donut/line). Colours come from CSS classes (CSP friendly).
import { h, svg } from './ui.js';

export function hbars(items, { onClick } = {}) {
  const max = Math.max(1, ...items.map((i) => i.count));
  if (!items.length) return h('div', { class: 'empty' }, 'No data');
  return h('div', null, items.map((i) => {
    const row = h('div', { class: 'hbar', title: `${i.label}: ${i.count}`, style: onClick ? { cursor: 'pointer' } : {} },
      h('span', { class: 'name' }, i.label), h('span', { class: 'track' }, h('span', { class: 'fill', style: { width: (i.count / max) * 100 + '%', display: 'block' } })),
      h('span', { class: 'n' }, i.count));
    if (onClick) row.addEventListener('click', () => onClick(i));
    return row;
  }));
}

// segments: [{label, value, cls}] ; cls is one of c-crit|c-high|c-med|c-low|c-tp|c-fp|c-benign|c-ni
export function donut(segments, centerLabel = 'total') {
  const total = segments.reduce((a, s) => a + s.value, 0);
  const R = 48, C = 2 * Math.PI * R;
  let offset = 0;
  const arcs = segments.filter((s) => s.value > 0).map((s) => {
    const len = (s.value / total) * C;
    const c = svg('circle', { class: s.cls, cx: 64, cy: 64, r: R, 'stroke-dasharray': `${Math.max(0, len - 1.5)} ${C - len + 1.5}`, 'stroke-dashoffset': -offset });
    offset += len;
    return c;
  });
  const chart = svg('svg', { class: 'donut', viewBox: '0 0 128 128', role: 'img', 'aria-label': `${centerLabel}: ${total}` },
    svg('circle', { class: 'c-track', cx: 64, cy: 64, r: R }),
    svg('g', { transform: 'rotate(-90 64 64)' }, arcs),
    svg('text', { x: 64, y: 70 }, String(total)), svg('text', { class: 's', x: 64, y: 84 }, centerLabel.toUpperCase()));
  const dotColor = { 'c-crit': 'var(--crit)', 'c-high': 'var(--high)', 'c-med': 'var(--med)', 'c-low': 'var(--low)', 'c-tp': 'var(--crit)', 'c-fp': 'var(--info)', 'c-benign': 'var(--ok)', 'c-ni': 'var(--med)' };
  const legend = h('div', { class: 'legend' }, segments.map((s) => h('div', null, h('i', { style: { background: dotColor[s.cls] } }), s.label, h('b', null, s.value))));
  return h('div', { class: 'donut-wrap' }, chart, legend);
}

export function trend(points) {
  if (!points.length) return h('div', { class: 'empty' }, 'No data');
  const W = 420, H = 130, P = 22;
  const max = Math.max(1, ...points.map((p) => p.count));
  const x = (i) => P + (i * (W - 2 * P)) / Math.max(1, points.length - 1);
  const y = (v) => H - 26 - (v / max) * (H - 50);
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.count).toFixed(1)}`).join(' ');
  const area = `${line} L${x(points.length - 1)} ${H - 26} L${x(0)} ${H - 26} Z`;
  return svg('svg', { class: 'trend', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Alerts per day' },
    svg('path', { class: 'area', d: area }), svg('path', { class: 'line', d: line }),
    points.map((p, i) => svg('g', null, svg('circle', { cx: x(i), cy: y(p.count), r: 3.5 }, svg('title', null, `${p.date}: ${p.count}`)),
      svg('text', { x: x(i), y: y(p.count) - 9 }, String(p.count)), svg('text', { x: x(i), y: H - 8 }, p.date.slice(5)))));
}
