// Shared application state + page header control (kept separate so views never import app.js).
import { clear, h } from './ui.js';

export const state = { user: null };
let headEl = null;

export const bindHeader = (el) => { headEl = el; };
export const isAdmin = () => !!state.user && state.user.role === 'admin';
export const go = (path) => { location.hash = '#' + path; };

export function setHeader({ title, subtitle, actions, crumbs } = {}) {
  clear(headEl);
  headEl.append(
    h('div', null, crumbs ? h('div', { class: 'crumbs' }, crumbs) : null, h('h1', null, title || ''), subtitle ? h('div', { class: 'sub' }, subtitle) : null),
    h('div', { class: 'actions' }, actions || []));
  document.title = (title ? title + ' \u00B7 ' : '') + 'SOCAssist';
}

// keep the address bar in sync with filters without triggering a re-render
export function replaceQuery(path, params) {
  const p = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => { if (v !== '' && v !== undefined && v !== null) p.set(k, v); });
  const s = p.toString();
  history.replaceState(null, '', '#' + path + (s ? '?' + s : ''));
}
