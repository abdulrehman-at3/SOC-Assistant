// Case list (spec section 28): every investigation with its case id, status, verdict and owner.
import { get } from '../assets/js/api.js';
import { go, replaceQuery, setHeader } from '../assets/js/shell.js';
import { button, card, debounce, entityLink, errorBox, fmtShort, fmtTs, h, pager, SEVERITIES, select, sevBadge, spinner, statusBadge, stripe, table, verdictBadge } from '../assets/js/ui.js';

const STATUSES = ['NEW', 'ASSIGNED', 'INVESTIGATING', 'PENDING', 'ESCALATED', 'RESOLVED', 'CLOSED'];
const VERDICTS = ['TRUE_POSITIVE', 'FALSE_POSITIVE', 'BENIGN', 'NEEDS_INVESTIGATION'];
const KEYS = ['q', 'status', 'severity', 'verdict', 'analyst', 'mine', 'open'];

export async function list(root, args, query) {
  setHeader({ title: 'Investigations', subtitle: 'All cases \u2014 open a case to work in its investigation workspace' });
  const facets = await get('/alerts/facets');
  const f = Object.fromEntries(KEYS.map((k) => [k, query.get(k) || '']));
  let page = 1;
  let sort = { key: 'updated_at', dir: 'desc' };
  const out = h('div');
  const statusOpts = [['', 'All statuses'], ...STATUSES];
  if (f.status && !STATUSES.includes(f.status)) statusOpts.push([f.status, f.status.replace(/,/g, ' + ')]);
  const reload = debounce(() => { page = 1; load(); }, 280);
  const sel = (key, label, options) => h('div', { class: 'field' }, h('span', null, label), select(options, f[key], { onChange: (e) => { f[key] = e.target.value; page = 1; load(); } }));
  const mine = h('label', { class: 'check', style: { paddingBottom: '8px' } }, h('input', { type: 'checkbox', checked: f.mine === '1', onChange: (e) => { f.mine = e.target.checked ? '1' : ''; page = 1; load(); } }), 'My cases');
  const open = h('label', { class: 'check', style: { paddingBottom: '8px' } }, h('input', { type: 'checkbox', checked: f.open === '1', onChange: (e) => { f.open = e.target.checked ? '1' : ''; page = 1; load(); } }), 'Open only');
  const bar = h('div', { class: 'filters' },
    h('div', { class: 'field wide' }, h('span', null, 'Search'), h('input', { class: 'input', type: 'search', value: f.q, placeholder: 'case id, alert, host, user, IP, findings\u2026', onInput: (e) => { f.q = e.target.value; reload(); } })),
    sel('status', 'Status', statusOpts), sel('severity', 'Severity', [['', 'All severities'], ...SEVERITIES]),
    sel('verdict', 'Verdict', [['', 'Any verdict'], ...VERDICTS.map((v) => [v, v.replace(/_/g, ' ')])]),
    sel('analyst', 'Analyst', [['', 'Any analyst'], ...facets.analysts.map((a) => [a.username, a.full_name])]), mine, open);

  async function load() {
    replaceQuery('/investigations', f);
    out.replaceChildren(spinner());
    try {
      const res = await get('/investigations', { ...f, page, per_page: 20, sort: sort.key, order: sort.dir });
      out.replaceChildren(table({
        columns: [
          { label: 'Case ID', sort: 'case_id', render: (c) => h('a', { class: 'mono', href: '#/investigations/' + c.case_id }, c.case_id) },
          { label: 'Alert', render: (c) => h('div', null, h('div', { class: 't-title' }, c.alert_title), h('div', { class: 't-sub' }, c.alert_id)) },
          { label: 'Severity', sort: 'severity', render: (c) => sevBadge(c.severity) }, { label: 'Status', sort: 'status', render: (c) => statusBadge(c.status) },
          { label: 'Verdict', render: (c) => verdictBadge(c.verdict) }, { label: 'Host', render: (c) => entityLink('host', c.host) },
          { label: 'Analyst', key: 'analyst_name' }, { label: 'Created', sort: 'created_at', cls: 'mono small nowrap', render: (c) => h('span', { title: fmtTs(c.created_at) }, fmtShort(c.created_at)) },
          { label: 'Updated', sort: 'updated_at', cls: 'mono small nowrap', render: (c) => h('span', { title: fmtTs(c.updated_at) }, fmtShort(c.updated_at)) }],
        rows: res.items, rowClass: (c) => stripe(c.severity), onRow: (c) => go('/investigations/' + c.case_id), empty: 'No investigations match these filters.',
        sort, onSort: (key) => { sort = { key, dir: sort.key === key && sort.dir === 'desc' ? 'asc' : 'desc' }; load(); },
      }), pager(res, (p) => { page = p; load(); }));
    } catch (e) { out.replaceChildren(errorBox(e, load)); }
  }
  root.append(card(null, [bar, out], { flush: true }));
  void button;
  load();
}
