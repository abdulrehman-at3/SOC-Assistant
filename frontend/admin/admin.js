// Administration (spec section 4B): analysts, severity rules, threat-intel sources, audit log, statistics, settings.
import { ApiError, del, get, post, put } from '../assets/js/api.js';
import { donut, hbars } from '../assets/js/charts.js';
import { setHeader, state } from '../assets/js/shell.js';
import { button, card, chip, clear, confirmBox, debounce, errorBox, field, fmtDur, fmtTs, h, icon, modal, pager, SEVERITIES, select, sevBadge, spinner, table, toast, trunc } from '../assets/js/ui.js';

const VIEWS = { analysts, rules, intel, audit, stats, settings };

export async function render(root, [section]) {
  await VIEWS[section](root);
}

const fail = (e) => toast(e.message + (e instanceof ApiError && e.fields ? ' \u2014 ' + Object.entries(e.fields).map(([k, v]) => `${k}: ${v}`).join('; ') : ''), 'err');

// generic form dialog: specs = [{key,label,type,options,value,hint}]
function formDialog(title, specs, submitLabel, onSubmit) {
  const els = {};
  const body = h('div', { class: 'stack' }, specs.map((s) => {
    const el = s.type === 'select' ? select(s.options, s.value) : s.type === 'checkbox' ? h('input', { type: 'checkbox', checked: !!s.value })
      : h(s.type === 'textarea' ? 'textarea' : 'input', { class: 'input', type: s.type || 'text', value: s.value ?? '', placeholder: s.placeholder || '', autocomplete: 'off', rows: s.type === 'textarea' ? 3 : null });
    els[s.key] = el;
    return s.type === 'checkbox' ? h('label', { class: 'check' }, el, s.label) : field(s.label, el, s.hint);
  }));
  modal({ title, body, actions: [{ label: 'Cancel', onClick: () => true }, { label: submitLabel, kind: 'primary', onClick: async () => {
    const vals = {};
    specs.forEach((s) => { const el = els[s.key]; vals[s.key] = s.type === 'checkbox' ? el.checked : s.type === 'number' ? (el.value === '' ? '' : Number(el.value)) : el.value; });
    try { await onSubmit(vals); return true; } catch (e) { fail(e); return false; }
  } }] });
}

// ---------- analysts ----------
async function analysts(root) {
  setHeader({ title: 'Analysts', subtitle: 'Manage who can sign in to SOCAssist', actions: [button('Add analyst', { class: 'primary', onClick: () => addAnalyst(reload) }, icon('plus'))] });
  const out = h('div');
  root.append(card(null, out, { flush: true }));
  async function reload() {
    out.replaceChildren(spinner());
    try {
      const r = await get('/admin/analysts');
      out.replaceChildren(table({
        columns: [{ label: 'Username', render: (a) => h('b', { class: 'mono' }, a.username) }, { label: 'Name', key: 'full_name' }, { label: 'E-mail', key: 'email' },
          { label: 'Role', render: (a) => h('span', { class: 'badge ' + (a.role === 'admin' ? 'sev-high' : 'st') }, a.role.toUpperCase()) },
          { label: 'Status', render: (a) => (a.active ? chip('active') : chip('disabled')) }, { label: 'Last login', cls: 'mono small nowrap', render: (a) => fmtTs(a.last_login) },
          { label: '', render: (a) => h('div', { class: 'row' }, button('Edit', { class: 'sm', onClick: () => editAnalyst(a, reload) }),
            a.id === state.user.id ? null : button(a.active ? 'Deactivate' : 'Activate', { class: 'sm ' + (a.active ? 'danger' : ''), onClick: async () => {
              try { await (a.active ? del('/admin/analysts/' + a.id) : put('/admin/analysts/' + a.id, { active: true })); toast('Account updated', 'ok'); reload(); } catch (e) { fail(e); }
            } })) }],
        rows: r.items }));
    } catch (e) { out.replaceChildren(errorBox(e, reload)); }
  }
  reload();
}
const roleOpts = [['analyst', 'SOC Analyst'], ['admin', 'SOC Admin']];
function addAnalyst(done) {
  formDialog('Add analyst', [{ key: 'username', label: 'Username', hint: '3-32 chars: lowercase letters, digits, . _ -' }, { key: 'full_name', label: 'Full name' }, { key: 'email', label: 'E-mail', type: 'email' },
    { key: 'role', label: 'Role', type: 'select', options: roleOpts, value: 'analyst' }, { key: 'password', label: 'Initial password', type: 'password', hint: '10+ characters with upper, lower, digit and symbol' }],
  'Create account', async (v) => { await post('/admin/analysts', v); toast('Analyst created', 'ok'); done(); });
}
function editAnalyst(a, done) {
  formDialog('Edit ' + a.username, [{ key: 'full_name', label: 'Full name', value: a.full_name }, { key: 'email', label: 'E-mail', value: a.email || '', type: 'email' },
    { key: 'role', label: 'Role', type: 'select', options: roleOpts, value: a.role }, { key: 'password', label: 'Reset password (optional)', type: 'password', hint: 'Leave blank to keep the current password' }],
  'Save', async (v) => { if (!v.password) delete v.password; await put('/admin/analysts/' + a.id, v); toast('Account updated', 'ok'); done(); });
}

// ---------- severity rules ----------
async function rules(root) {
  setHeader({ title: 'Severity rules', subtitle: 'Rules can raise an alert\u2019s severity at ingestion (never lower it)', actions: [button('Add rule', { class: 'primary', onClick: () => ruleDialog(null, meta, reload) }, icon('plus'))] });
  const out = h('div'); let meta = { fields: [], operators: [] };
  root.append(h('div', { class: 'callout' }, 'Example: command_line regex "(?i)mimikatz" \u2192 CRITICAL. Rules apply to alerts created or imported after the rule is saved.'), card(null, out, { flush: true }));
  async function reload() {
    out.replaceChildren(spinner());
    try {
      const r = await get('/admin/severity-rules'); meta = r;
      out.replaceChildren(table({
        columns: [{ label: 'Name', key: 'name' }, { label: 'Field', render: (x) => h('span', { class: 'mono' }, x.field) }, { label: 'Operator', key: 'operator' }, { label: 'Value', render: (x) => h('code', null, trunc(x.value, 60)) },
          { label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'Enabled', render: (x) => (x.enabled ? chip('on') : chip('off')) },
          { label: '', render: (x) => h('div', { class: 'row' }, button('Edit', { class: 'sm', onClick: () => ruleDialog(x, meta, reload) }), button(x.enabled ? 'Disable' : 'Enable', { class: 'sm', onClick: async () => { try { await put('/admin/severity-rules/' + x.id, { enabled: !x.enabled }); reload(); } catch (e) { fail(e); } } }),
            button('Delete', { class: 'sm danger', onClick: async () => { if (await confirmBox(`Delete rule "${x.name}"?`, { danger: true, confirmText: 'Delete' })) { try { await del('/admin/severity-rules/' + x.id); reload(); } catch (e) { fail(e); } } } })) }],
        rows: r.items, empty: 'No rules defined.' }));
    } catch (e) { out.replaceChildren(errorBox(e, reload)); }
  }
  reload();
}
function ruleDialog(rule, meta, done) {
  const r = rule || { name: '', field: 'command_line', operator: 'contains', value: '', severity: 'HIGH', enabled: 1 };
  formDialog(rule ? 'Edit rule' : 'Add rule', [{ key: 'name', label: 'Name', value: r.name }, { key: 'field', label: 'Alert field', type: 'select', options: meta.fields, value: r.field },
    { key: 'operator', label: 'Operator', type: 'select', options: meta.operators, value: r.operator }, { key: 'value', label: 'Value / pattern', value: r.value }, { key: 'severity', label: 'Raise severity to (at least)', type: 'select', options: SEVERITIES, value: r.severity },
    { key: 'enabled', label: 'Enabled', type: 'checkbox', value: r.enabled }], 'Save rule', async (v) => { await (rule ? put('/admin/severity-rules/' + rule.id, v) : post('/admin/severity-rules', v)); toast('Rule saved', 'ok'); done(); });
}

// ---------- threat intel ----------
async function intel(root) {
  setHeader({ title: 'Threat-intelligence sources', subtitle: 'Optional reputation sources \u2014 supporting evidence only', actions: [button('Add source', { class: 'primary', onClick: () => sourceDialog(null, reload) }, icon('plus'))] });
  const out = h('div');
  root.append(h('div', { class: 'callout' }, 'SOCAssist works without any external source. API keys are never stored in the database or shown here \u2014 export the key as an environment variable and enter only its name (for example ABUSEIPDB_API_KEY).'), card(null, out, { flush: true }));
  async function reload() {
    out.replaceChildren(spinner());
    try {
      const r = await get('/admin/ti-sources');
      out.replaceChildren(table({
        columns: [{ label: 'Source', key: 'name' }, { label: 'Type', render: (s) => chip(s.type) }, { label: 'Enabled', render: (s) => (s.enabled ? chip('on') : chip('off')) },
          { label: 'API key variable', render: (s) => (s.api_key_env ? h('span', null, h('code', null, s.api_key_env), ' ', s.api_key_configured ? h('span', { class: 'badge sev-low' }, 'FOUND') : h('span', { class: 'badge sev-medium' }, 'NOT SET')) : null) }, { label: 'Timeout', render: (s) => s.timeout_sec + ' s' },
          { label: '', render: (s) => h('div', { class: 'row' }, button('Edit', { class: 'sm', onClick: () => sourceDialog(s, reload) }), button(s.enabled ? 'Disable' : 'Enable', { class: 'sm', onClick: async () => { try { await put('/admin/ti-sources/' + s.id, { enabled: !s.enabled }); reload(); } catch (e) { fail(e); } } }),
            s.type === 'local' ? null : button('Delete', { class: 'sm danger', onClick: async () => { if (await confirmBox(`Delete source "${s.name}"?`, { danger: true, confirmText: 'Delete' })) { try { await del('/admin/ti-sources/' + s.id); reload(); } catch (e) { fail(e); } } } })) }],
        rows: r.items }));
    } catch (e) { out.replaceChildren(errorBox(e, reload)); }
  }
  reload();
}
function sourceDialog(s, done) {
  const v = s || { name: '', type: 'abuseipdb', enabled: 1, api_key_env: 'ABUSEIPDB_API_KEY', timeout_sec: 3 };
  formDialog(s ? 'Edit source' : 'Add source', [{ key: 'name', label: 'Name', value: v.name }, { key: 'type', label: 'Provider', type: 'select', options: ['local', 'abuseipdb'], value: v.type },
    { key: 'api_key_env', label: 'API key environment variable', value: v.api_key_env || '', hint: 'Name only, e.g. ABUSEIPDB_API_KEY' }, { key: 'timeout_sec', label: 'Timeout (seconds)', type: 'number', value: v.timeout_sec },
    { key: 'enabled', label: 'Enabled', type: 'checkbox', value: v.enabled }], 'Save', async (x) => { await (s ? put('/admin/ti-sources/' + s.id, x) : post('/admin/ti-sources', x)); toast('Source saved', 'ok'); done(); });
}

// ---------- audit log ----------
async function audit(root) {
  setHeader({ title: 'Audit log', subtitle: 'Who did what, and when' });
  const f = { actor: '', action: '', q: '', date_from: '', date_to: '' };
  let page = 1;
  const out = h('div');
  const reload = debounce(() => { page = 1; load(); }, 300);
  const inp = (key, label, props = {}) => h('div', { class: 'field' }, h('span', null, label), h('input', { class: 'input', ...props, onInput: (e) => { f[key] = e.target.value; reload(); } }));
  const bar = h('div', { class: 'filters' }, inp('actor', 'Actor', { placeholder: 'analyst1' }), inp('action', 'Action prefix', { placeholder: 'investigation.' }), inp('q', 'Contains', { placeholder: 'case id, IP, detail' }),
    inp('date_from', 'From', { type: 'date' }), inp('date_to', 'To', { type: 'date' }));
  async function load() {
    out.replaceChildren(spinner());
    try {
      const r = await get('/admin/audit', { ...f, page, per_page: 25 });
      out.replaceChildren(table({
        columns: [{ label: 'Time (UTC)', cls: 'mono small nowrap', render: (e) => fmtTs(e.ts) }, { label: 'Actor', render: (e) => h('b', null, e.actor) }, { label: 'Role', key: 'actor_role' },
          { label: 'Action', render: (e) => h('code', null, e.action) }, { label: 'Target', render: (e) => (e.target_id ? `${e.target_type} ${e.target_id}` : null) },
          { label: 'Details', render: (e) => h('span', { class: 'mono small muted' }, trunc(e.details || '', 90)) }, { label: 'IP', cls: 'mono small', key: 'ip_address' }],
        rows: r.items, empty: 'No audit events match.' }), pager(r, (p) => { page = p; load(); }));
    } catch (e) { out.replaceChildren(errorBox(e, load)); }
  }
  root.append(card(null, [bar, out], { flush: true }));
  load();
}

// ---------- statistics ----------
async function stats(root) {
  setHeader({ title: 'Investigation statistics', subtitle: 'Workload and outcomes across the SOC' });
  const s = await get('/admin/stats');
  const v = s.verdicts;
  root.append(
    h('div', { class: 'grid g4' }, [['Alerts total', s.alerts_total], ['Unassigned open alerts', s.alerts_unassigned], ['Avg. investigation time', fmtDur(s.avg_investigation_minutes)], ['Audit events', s.audit_events]].map(([l, val]) =>
      h('div', { class: 'card kpi', style: { cursor: 'default' } }, h('div', { class: 'label' }, l), h('div', { class: 'val', style: { fontSize: '30px' } }, val)))),
    h('div', { class: 'grid g2' },
      card('Verdict distribution', donut([{ label: 'True positive', value: v.TRUE_POSITIVE, cls: 'c-tp' }, { label: 'False positive', value: v.FALSE_POSITIVE, cls: 'c-fp' }, { label: 'Benign', value: v.BENIGN, cls: 'c-benign' }, { label: 'Needs investigation', value: v.NEEDS_INVESTIGATION, cls: 'c-ni' }], 'verdicts')),
      card('Cases by status', hbars(Object.entries(s.case_status).map(([label, count]) => ({ label, count }))))),
    card('Analyst workload', table({ columns: [{ label: 'Analyst', render: (a) => h('div', null, h('b', null, a.full_name), h('div', { class: 't-sub' }, a.username)) }, { label: 'Open cases', key: 'open_cases', cls: 'mono' },
      { label: 'Closed cases', key: 'closed_cases', cls: 'mono' }, { label: 'Total', key: 'total_cases', cls: 'mono' }, { label: 'Avg. time', render: (a) => fmtDur(a.avg_minutes) }], rows: s.by_analyst }), { flush: true }));
}

// ---------- settings ----------
async function settings(root) {
  setHeader({ title: 'System settings', subtitle: 'Tune the correlation engine' });
  const r = await get('/admin/settings');
  const inputs = {};
  const form = h('div', { class: 'grid g2' }, r.items.map((s) => {
    inputs[s.key] = h('input', { class: 'input', type: 'number', min: s.min, max: s.max, value: s.value });
    return field(s.help, inputs[s.key], `${s.key} \u00B7 default ${s.default} \u00B7 range ${s.min}\u2013${s.max}`);
  }));
  root.append(card(null, h('div', { class: 'stack' }, form, h('div', null, button('Save settings', { class: 'primary', onClick: async () => {
    const changed = {};
    r.items.forEach((s) => { const val = Number(inputs[s.key].value); if (val !== s.value) changed[s.key] = val; });
    if (!Object.keys(changed).length) { toast('Nothing changed'); return; }
    try { await put('/admin/settings', changed); toast('Settings saved', 'ok'); clear(root); await settings(root); } catch (e) { fail(e); }
  } })))));
}
