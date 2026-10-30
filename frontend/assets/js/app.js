// SOCAssist single-page app: login screen, shell (sidebar/topbar) and hash router with lazy-loaded views.
import * as api from './api.js';
import { bindHeader, go, isAdmin, state } from './shell.js';
import { $, clear, errorBox, field, h, icon, modal, spinner, svg, toast } from './ui.js';

const root = document.getElementById('app');
const NAV = [
  { group: 'Operations' },
  { id: 'dashboard', label: 'Dashboard', icon: 'shield', path: '/dashboard' },
  { id: 'alerts', label: 'Alerts', icon: 'bell', path: '/alerts' },
  { id: 'investigations', label: 'Investigations', icon: 'folder', path: '/investigations' },
  { id: 'reports', label: 'Reports', icon: 'file', path: '/reports' },
  { group: 'Administration', admin: true },
  { id: 'analysts', label: 'Analysts', icon: 'users', path: '/admin/analysts', admin: true },
  { id: 'rules', label: 'Severity rules', icon: 'sliders', path: '/admin/rules', admin: true },
  { id: 'intel', label: 'Threat intel', icon: 'globe', path: '/admin/intel', admin: true },
  { id: 'stats', label: 'Statistics', icon: 'chart', path: '/admin/stats', admin: true },
  { id: 'audit', label: 'Audit log', icon: 'list', path: '/admin/audit', admin: true },
  { id: 'settings', label: 'Settings', icon: 'cog', path: '/admin/settings', admin: true },
];
const ROUTES = [
  [/^\/dashboard$/, 'dashboard', () => import('../../dashboard/dashboard.js'), 'render'],
  [/^\/alerts$/, 'alerts', () => import('../../alerts/alerts.js'), 'list'],
  [/^\/alerts\/([^/]+)$/, 'alerts', () => import('../../alerts/alerts.js'), 'detail'],
  [/^\/search$/, 'alerts', () => import('../../entities/entities.js'), 'search'],
  [/^\/investigations$/, 'investigations', () => import('../../investigations/investigations.js'), 'list'],
  [/^\/investigations\/([^/]+)$/, 'investigations', () => import('../../investigations/workspace.js'), 'render'],
  [/^\/user\/(.+)$/, 'alerts', () => import('../../entities/entities.js'), 'user'],
  [/^\/host\/(.+)$/, 'alerts', () => import('../../entities/entities.js'), 'host'],
  [/^\/ip\/(.+)$/, 'alerts', () => import('../../entities/entities.js'), 'ip'],
  [/^\/reports$/, 'reports', () => import('../../reports/reports.js'), 'list'],
  [/^\/admin\/(analysts|rules|intel|audit|stats|settings)$/, null, () => import('../../admin/admin.js'), 'render'],
];

let clockTimer = null;
let navToken = 0;
let keyBound = false;

// ---------- theme ----------
function applyTheme(theme) { document.documentElement.dataset.theme = theme; }
function savedTheme() { try { return localStorage.getItem('socassist-theme') || 'dark'; } catch (e) { return 'dark'; } }
function toggleTheme() {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  applyTheme(next);
  try { localStorage.setItem('socassist-theme', next); } catch (e) { /* private mode */ }
}

// ---------- login ----------
function brandMark() {
  return svg('svg', { viewBox: '0 0 32 32', width: 30, height: 30, 'aria-hidden': 'true' },
    svg('path', { d: 'M16 2l12 4.5v8.5c0 7.2-5 12.4-12 15-7-2.6-12-7.8-12-15V6.5z', fill: 'none', stroke: 'var(--accent)', 'stroke-width': 2 }),
    svg('path', { d: 'M7 16h5l2.5-5 3.5 9 2.5-4H25', fill: 'none', stroke: 'var(--accent-2)', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
}

function showLogin(message) {
  clearInterval(clockTimer);
  state.user = null;
  api.setAuthed(false);
  clear(root);
  const err = h('div', { class: 'callout bad', style: { display: message ? 'block' : 'none' }, role: 'alert' }, message || '');
  const user = h('input', { class: 'input', name: 'username', autocomplete: 'username', required: true, autofocus: true });
  const pass = h('input', { class: 'input', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const submit = h('button', { class: 'btn primary', type: 'submit', style: { justifyContent: 'center', padding: '10px' } }, 'Sign in');
  const form = h('form', { class: 'stack', onSubmit: async (e) => {
    e.preventDefault();
    submit.disabled = true; err.style.display = 'none';
    try {
      state.user = await api.login(user.value.trim(), pass.value);
      location.hash = '#/dashboard';
      startShell();
    } catch (ex) {
      err.textContent = ex.message; err.style.display = 'block'; pass.value = ''; pass.focus();
    } finally { submit.disabled = false; }
  } }, err, field('Username', user), field('Password', pass), submit);
  root.append(h('div', { class: 'login' },
    h('div', { class: 'login-art' },
      h('div', { class: 'row', style: { gap: '12px' } }, brandMark(), h('b', { style: { fontSize: '20px', letterSpacing: '-.02em' } }, 'SOCAssist')),
      h('div', { class: 'stack', style: { gap: '22px' } },
        h('h2', null, 'From alert to ', h('em', null, 'verdict'), ' \u2014 with the evidence already on the table.'),
        h('p', { class: 'muted', style: { maxWidth: '470px', margin: 0 } }, 'SOCAssist correlates users, hosts, IPs, processes, logons and network activity into one investigation workspace. It surfaces indicators; the analyst makes the call.'),
        h('div', { class: 'flow' }, ['Alert', 'Evidence', 'Correlation', 'Timeline', 'Verdict'].flatMap((s, i) => (i ? [h('i', null, '\u2192'), h('span', null, s)] : [h('span', null, s)])))),
      h('div', { class: 'faint small' }, 'Tier-1 alert triage & investigation platform')),
    h('div', { class: 'login-form' }, h('div', { class: 'login-card stack', style: { gap: '18px' } },
      h('div', null, h('h1', null, 'Sign in'), h('div', { class: 'muted' }, 'Use your SOC analyst account.')), form,
      h('div', { class: 'faint small' }, 'Sessions expire after inactivity. All actions are recorded in the audit log.')))));
}

// ---------- shell ----------
function startShell() {
  clear(root);
  const u = state.user;
  const nav = h('nav', { class: 'nav', 'aria-label': 'Main' }, NAV.filter((n) => !n.admin || isAdmin()).map((n) =>
    n.group ? h('div', { class: 'group label' }, n.group)
      : h('a', { href: '#' + n.path, dataset: { nav: n.id } }, icon(n.icon), h('span', null, n.label))));
  const search = h('input', { class: 'input', type: 'search', placeholder: 'Search host, user, IP, alert\u2026   ( / )', 'aria-label': 'Global search' });
  search.addEventListener('keydown', (e) => { if (e.key === 'Enter' && search.value.trim().length >= 2) go('/search?q=' + encodeURIComponent(search.value.trim())); });
  const clock = h('span', null);
  const tick = () => { clock.textContent = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC'; };
  tick(); clockTimer = setInterval(tick, 1000);
  const initials = (u.full_name || u.username).split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase();
  const head = h('div', { class: 'page-head' });
  const view = h('div', { class: 'content', id: 'view' });
  bindHeader(head);
  root.append(h('div', { class: 'app' },
    h('aside', { class: 'sidebar' }, h('div', { class: 'brand' }, brandMark(), h('div', null, h('span', null, 'SOCAssist'), h('small', null, 'Investigation platform'))), nav,
      h('div', { class: 'userbox' },
        h('div', { class: 'id' }, h('div', { class: 'avatar' }, initials),
          h('div', { class: 'who' }, h('b', null, u.full_name), h('span', { class: 'faint small' }, u.role === 'admin' ? 'SOC Admin' : 'SOC Analyst'))),
        h('div', { class: 'tools' },
          h('button', { class: 'btn ghost sm', title: 'Toggle light/dark theme', 'aria-label': 'Toggle theme', onClick: toggleTheme }, icon('moon')),
          h('button', { class: 'btn ghost sm', title: 'Change password', 'aria-label': 'Change password', onClick: changePassword }, '\u2022\u2022\u2022'),
          h('button', { class: 'btn ghost sm', title: 'Sign out', 'aria-label': 'Sign out', onClick: async () => { await api.logout(); showLogin(); } }, icon('logout'), ' Sign out')))),
    h('div', { class: 'main' },
      h('header', { class: 'topbar' }, h('div', { class: 'search' }, icon('search'), search), h('div', { class: 'clock' }, h('span', { class: 'dot' }), clock)),
      head, view)));
  if (!keyBound) {
    keyBound = true;
    document.addEventListener('keydown', (e) => {
      const box = document.querySelector('.topbar input');
      if (box && e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); box.focus(); }
    });
  }
  route();
}

function changePassword() {
  const f = field;
  const cur = h('input', { class: 'input', type: 'password', autocomplete: 'current-password' });
  const nw = h('input', { class: 'input', type: 'password', autocomplete: 'new-password' });
  modal({
    title: 'Change password',
    body: h('div', { class: 'stack' }, f('Current password', cur), f('New password', nw, 'At least 10 characters with upper, lower, digit and symbol.')),
    actions: [{ label: 'Cancel', onClick: () => true }, { label: 'Change password', kind: 'primary', onClick: async () => {
      try { await api.post('/auth/change-password', { current_password: cur.value, new_password: nw.value }); toast('Password changed', 'ok'); return true; }
      catch (e) { toast(e.message, 'err'); return false; }
    } }],
  });
}

// ---------- router ----------
async function route() {
  if (!state.user) return;
  const raw = location.hash.slice(1) || '/dashboard';
  const [path, qstr] = raw.split('?');
  const query = new URLSearchParams(qstr || '');
  const view = $('#view');
  const found = ROUTES.map((r) => ({ r, m: path.match(r[0]) })).find((x) => x.m);
  const token = ++navToken;
  clear(view);
  if (!found) {
    view.append(errorBox({ message: 'That page does not exist.' }));
    return;
  }
  const [, navId, load, fn] = found.r;
  const args = found.m.slice(1).map((a) => decodeURIComponent(a));
  const active = navId || args[0];
  document.querySelectorAll('.nav a').forEach((a) => a.classList.toggle('active', a.dataset.nav === active));
  if (!navId && !isAdmin()) { view.append(errorBox({ message: 'This area is only available to SOC admins.' })); return; }
  view.append(spinner());
  try {
    const mod = await load();
    if (token !== navToken) return;
    clear(view);
    await mod[fn](view, args, query);
  } catch (e) {
    if (token !== navToken) return;
    clear(view);
    view.append(errorBox(e, route));
  }
}

window.addEventListener('hashchange', route);
api.hooks.onSessionLost = (err) => { if (state.user) showLogin(err.code === 'session_expired' ? err.message : 'Your session has ended. Please sign in again.'); };

(async function boot() {
  applyTheme(savedTheme());
  root.append(spinner('Starting SOCAssist\u2026'));
  state.user = await api.restore();
  if (state.user) startShell(); else showLogin();
})();
