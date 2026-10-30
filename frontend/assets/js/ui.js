// UI toolkit. All data is inserted as text nodes and never parsed as markup, so API content cannot inject HTML.
const SVG_NS = 'http://www.w3.org/2000/svg';

function build(el, props, kids) {
  let late = null;
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.setAttribute('class', v);
    else if (k === 'style' && typeof v === 'object') {                                  // CSSOM (CSP-safe)
      for (const [sk, sv] of Object.entries(v)) { if (sk.startsWith('--')) el.style.setProperty(sk, sv); else el.style[sk] = sv; }
    }
    else if (k === 'dataset' && typeof v === 'object') Object.assign(el.dataset, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'value' || k === 'checked') (late = late || {})[k] = v;
    else if (k === 'disabled' || k === 'selected' || k === 'open') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  if (late) Object.assign(el, late);      // value/checked after <option>s exist
  return el;
}
export const h = (tag, props, ...kids) => build(document.createElement(tag), props, kids);
export const svg = (tag, props, ...kids) => build(document.createElementNS(SVG_NS, tag), props, kids);
export const $ = (sel, root = document) => root.querySelector(sel);
export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
export function debounce(fn, ms = 300) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

// ---------- formatting ----------
export const fmtTs = (s) => (s ? String(s).replace('T', ' ').slice(0, 19) : '\u2014');
export const fmtShort = (s) => (s ? String(s).slice(5, 19).replace('T', ' ') : '\u2014');
export const fmtTime = (s) => (s ? String(s).slice(11, 19) : '\u2014');
export const fmtDur = (min) => (min === null || min === undefined ? '\u2014' : min >= 120 ? (min / 60).toFixed(1) + ' h' : Math.round(min) + ' min');
export function offsetLabel(sec) {
  const s = Math.abs(sec), sign = sec < 0 ? '-' : '+';
  return `T${sign}${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`;
}
export const trunc = (s, n = 90) => (s && s.length > n ? s.slice(0, n - 1) + '\u2026' : s || '');
export const titleCase = (s) => String(s || '').toLowerCase().replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
export const orDash = (v) => (v === null || v === undefined || v === '' ? h('span', { class: 'faint' }, '\u2014') : v);

// ---------- badges & chips ----------
export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
export const sevBadge = (s) => h('span', { class: 'badge sev-' + String(s || 'low').toLowerCase() }, s || '\u2014');
export const statusBadge = (s) => h('span', { class: 'badge st st-' + String(s || '').toLowerCase() }, s || '\u2014');
export const verdictBadge = (v) => (v ? h('span', { class: 'badge v-' + v.toLowerCase() }, titleCase(v)) : h('span', { class: 'faint' }, 'Not set'));
export const chip = (text, cls = '') => h('span', { class: 'chip ' + cls }, text);
export const mono = (text) => h('span', { class: 'mono' }, text);
export function entityLink(kind, value) {
  if (!value) return h('span', { class: 'faint' }, '\u2014');
  return h('a', { class: 'chip mono', href: `#/${kind}/${encodeURIComponent(value)}` }, value);
}

// ---------- layout blocks ----------
export function card(title, body, opts = {}) {
  return h('section', { class: 'card ' + (opts.cls || '') },
    title || opts.actions ? h('div', { class: 'card-head' }, title ? h('h3', null, title) : null, h('span', { class: 'grow' }), opts.actions || null) : null,
    h('div', { class: 'card-body' + (opts.flush ? ' flush' : '') }, body));
}
export function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).flatMap(([k, v]) => [h('dt', null, k), h('dd', null, orDash(v))]));
}
export function field(label, control, hint, error) {
  return h('label', { class: 'field' }, h('span', null, label), control, hint ? h('span', { class: 'hint' }, hint) : null, error ? h('span', { class: 'err' }, error) : null);
}
export function select(options, value, props = {}) {
  return h('select', props, options.map((o) => {
    const [v, l] = Array.isArray(o) ? o : [o, o];
    return h('option', { value: v, selected: String(v) === String(value) }, l);
  }));
}
export const button = (label, props = {}, ...rest) => h('button', { type: 'button', ...props, class: 'btn ' + (props.class || '') }, ...rest, label);
export const spinner = (label = 'Loading\u2026') => h('div', { class: 'loading' }, h('div', { class: 'spin' }), label);
export function errorBox(err, retry) {
  return h('div', { class: 'card' }, h('div', { class: 'card-body' }, h('div', { class: 'callout bad' }, h('b', null, 'Something went wrong. '), err && err.message ? err.message : String(err)),
    retry ? h('div', { style: { marginTop: '12px' } }, button('Retry', { onClick: retry })) : null));
}

// ---------- data table ----------
export function table({ columns, rows, onRow, empty = 'Nothing to show', sort, onSort, rowClass }) {
  if (!rows.length) return h('div', { class: 'empty' }, empty);
  const head = h('tr', null, columns.map((c) => {
    const sortable = c.sort && onSort;
    const arrow = sort && sort.key === c.sort ? (sort.dir === 'asc' ? ' \u25B2' : ' \u25BC') : '';
    return h('th', { class: sortable ? 'sortable' : '', onClick: sortable ? () => onSort(c.sort) : null }, c.label + arrow);
  }));
  const body = rows.map((r) => h('tr', { class: (onRow ? 'click ' : '') + (rowClass ? rowClass(r) : ''), onClick: onRow ? (e) => { if (!e.target.closest('a,button,input,select')) onRow(r); } : null },
    columns.map((c) => h('td', { class: c.cls || '' }, c.render ? c.render(r) : orDash(r[c.key])))));
  return h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', null, head), h('tbody', null, body)));
}
export const stripe = (sev) => 'stripe-' + String(sev || 'low').toLowerCase();
export function pager(res, onPage) {
  const from = res.total ? (res.page - 1) * res.per_page + 1 : 0, to = Math.min(res.total, res.page * res.per_page);
  return h('div', { class: 'pager' }, h('span', null, `${from}\u2013${to} of ${res.total}`), h('span', { style: { flex: '1' } }),
    button('Prev', { class: 'sm', disabled: res.page <= 1, onClick: () => onPage(res.page - 1) }),
    h('span', { class: 'mono' }, `${res.page} / ${res.pages}`),
    button('Next', { class: 'sm', disabled: res.page >= res.pages, onClick: () => onPage(res.page + 1) }));
}

// ---------- tabs ----------
export function tabs(items, { active, onChange } = {}) {
  const content = h('div', { class: 'stack', style: { paddingTop: '16px' } });
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  let current = null;
  async function show(id) {
    current = id;
    Array.from(bar.children).forEach((b) => b.classList.toggle('active', b.dataset.id === id));
    clear(content);
    const item = items.find((i) => i.id === id);
    try { content.append(await item.render()); } catch (e) { content.append(errorBox(e, () => show(id))); }
    if (onChange) onChange(id);
  }
  items.forEach((i) => bar.append(h('button', { class: 'tab', type: 'button', role: 'tab', dataset: { id: i.id }, onClick: () => show(i.id) },
    i.label, i.count !== undefined && i.count !== null ? h('span', { class: 'count' }, i.count) : null)));
  const el = h('div', null, bar, content);
  show(active && items.some((i) => i.id === active) ? active : items[0].id);
  return { el, show, get current() { return current; } };
}

// ---------- overlays ----------
function toastHost() {
  let host = document.querySelector('.toasts');
  if (!host) { host = h('div', { class: 'toasts', 'aria-live': 'polite' }); document.body.append(host); }
  return host;
}
export function toast(message, kind = 'info') {
  const t = h('div', { class: 'toast ' + kind }, message);
  toastHost().append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 6000 : 3500);
}
export function modal({ title, body, actions = [], wide = false }) {
  const prevFocus = document.activeElement;
  const close = () => { overlay.remove(); document.removeEventListener('keydown', onKey); if (prevFocus && prevFocus.focus) prevFocus.focus(); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const foot = h('div', { class: 'modal-foot' }, actions.map((a) => button(a.label, {
    class: a.kind || '', onClick: async (e) => {
      const btn = e.currentTarget; btn.disabled = true;
      try { if ((await a.onClick(close)) !== false) close(); } finally { btn.disabled = false; }
    },
  })));
  const overlay = h('div', { class: 'overlay', onClick: (e) => { if (e.target === overlay) close(); } },
    h('div', { class: 'modal' + (wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { class: 'modal-head' }, title), h('div', { class: 'modal-body' }, body), actions.length ? foot : null));
  document.body.append(overlay);
  document.addEventListener('keydown', onKey);
  const first = overlay.querySelector('input,textarea,select,button.primary');
  if (first) first.focus();
  return { close };
}
export function confirmBox(message, { confirmText = 'Confirm', danger = false, title = 'Please confirm' } = {}) {
  return new Promise((resolve) => {
    const m = modal({
      title, body: h('p', { style: { margin: '0' } }, message),
      actions: [{ label: 'Cancel', onClick: () => { resolve(false); } },
        { label: confirmText, kind: danger ? 'danger' : 'primary', onClick: () => { resolve(true); } }],
    });
    void m;
  });
}
export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied to clipboard', 'ok'); } catch (e) { toast('Copy failed', 'err'); }
}

// ---------- icons ----------
const ICONS = {
  shield: 'M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5zM8.5 12.5l2.2 2.2 4.8-5',
  bell: 'M18 8a6 6 0 10-12 0c0 7-3 8-3 8h18s-3-1-3-8M13.7 21a2 2 0 01-3.4 0',
  folder: 'M3 7h6l2 2h10v10a2 2 0 01-2 2H5a2 2 0 01-2-2z',
  file: 'M14 3H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V8zM14 3v5h5M8 13h8M8 17h5',
  users: 'M17 21v-2a4 4 0 00-4-4H7a4 4 0 00-4 4v2M10 11a4 4 0 100-8 4 4 0 000 8M21 21v-2a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8',
  sliders: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6',
  globe: 'M12 2a10 10 0 100 20 10 10 0 000-20zM2 12h20M12 2a15 15 0 010 20M12 2a15 15 0 000 20',
  list: 'M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 3h6v4H9zM9 12h6M9 16h6',
  chart: 'M18 20V10M12 20V4M6 20v-6',
  cog: 'M12 15a3 3 0 100-6 3 3 0 000 6zM12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1',
  search: 'M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3',
  logout: 'M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9',
  moon: 'M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z',
  plus: 'M12 5v14M5 12h14',
  download: 'M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3',
  arrow: 'M5 12h14M12 5l7 7-7 7',
  print: 'M6 9V2h12v7M6 18H4a2 2 0 01-2-2v-5a2 2 0 012-2h16a2 2 0 012 2v5a2 2 0 01-2 2h-2M6 14h12v8H6z',
};
export function icon(name) {
  return svg('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' },
    svg('path', { d: ICONS[name] || ICONS.shield }));
}
