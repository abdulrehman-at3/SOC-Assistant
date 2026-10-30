// Alert management (spec sections 6, 7, 29): searchable/filterable queue, alert detail, admin ingestion.
import { ApiError, del, get, post, put } from '../assets/js/api.js';
import { go, isAdmin, replaceQuery, setHeader, state } from '../assets/js/shell.js';
import { button, card, clear, confirmBox, debounce, entityLink, errorBox, field, fmtShort, fmtTs, h, icon, kv, modal, pager, SEVERITIES,
  select, sevBadge, spinner, statusBadge, stripe, table, toast, verdictBadge } from '../assets/js/ui.js';

const OPEN = 'NEW,ASSIGNED,INVESTIGATING,PENDING,ESCALATED';
const STATUSES = ['NEW', 'ASSIGNED', 'INVESTIGATING', 'PENDING', 'ESCALATED', 'RESOLVED', 'CLOSED'];
const VERDICTS = ['TRUE_POSITIVE', 'FALSE_POSITIVE', 'BENIGN', 'NEEDS_INVESTIGATION'];
const KEYS = ['q', 'severity', 'status', 'analyst', 'alert_type', 'host', 'user', 'ip', 'verdict', 'category', 'log_source', 'date_from', 'date_to'];

export async function investigate(alertId) {
  try {
    const res = await post('/investigations', { alert_id: alertId });
    toast(res.created ? `Case ${res.investigation.case_id} opened` : `Opening existing case ${res.investigation.case_id}`, 'ok');
    go('/investigations/' + encodeURIComponent(res.investigation.case_id));
  } catch (e) { toast(e.message, 'err'); }
}

const opt = (list, all) => [['', all], ...list.map((v) => (Array.isArray(v) ? v : [v, v]))];

export async function list(root, args, query) {
  setHeader({ title: 'Alerts', subtitle: 'Triage queue \u2014 search, filter and open an investigation',
    actions: isAdmin() ? [button('Import JSON', { onClick: importDialog }), button('Add alert', { class: 'primary', onClick: () => alertDialog(() => load()) }, icon('plus'))] : [] });
  const facets = await get('/alerts/facets');
  const f = Object.fromEntries(KEYS.map((k) => [k, query.get(k) || '']));
  let page = 1;
  let sort = { key: 'timestamp', dir: 'desc' };
  const out = h('div');
  const statusOpts = opt([[OPEN, 'Open (active)'], ...STATUSES], 'All statuses');
  if (f.status && !statusOpts.some(([v]) => v === f.status)) statusOpts.push([f.status, f.status.replace(/,/g, ' + ')]);
  const specs = [
    ['q', 'Search', 'text', null, 'wide'], ['severity', 'Severity', 'select', opt(SEVERITIES, 'All severities')], ['status', 'Status', 'select', statusOpts],
    ['analyst', 'Analyst', 'select', opt(facets.analysts.map((a) => [a.username, a.full_name]), 'Any analyst')],
    ['alert_type', 'Alert type', 'select', opt(facets.detection_rules, 'Any type')], ['host', 'Host', 'select', opt(facets.hosts, 'Any host')],
    ['user', 'User', 'select', opt(facets.users, 'Any user')], ['ip', 'IP address', 'text'], ['verdict', 'Verdict', 'select', opt(VERDICTS.map((v) => [v, v.replace(/_/g, ' ')]), 'Any verdict')],
    ['category', 'Category', 'select', opt(facets.categories, 'Any category')], ['log_source', 'Log source', 'select', opt(facets.log_sources, 'Any source')],
    ['date_from', 'From date', 'date'], ['date_to', 'To date', 'date'],
  ];
  const reload = debounce(() => { page = 1; load(); }, 280);
  const build = ([key, label, kind, options, cls]) => {
    const el = kind === 'select' ? select(options, f[key], { onChange: (e) => { f[key] = e.target.value; page = 1; load(); } })
      : h('input', { class: 'input', type: kind === 'date' ? 'date' : 'search', value: f[key], placeholder: key === 'q' ? 'host, user, IP, command, title\u2026' : '',
        onInput: (e) => { f[key] = e.target.value; reload(); } });
    return h('div', { class: 'field ' + (cls || '') }, h('span', null, label), el);
  };
  const PRIMARY = ['q', 'severity', 'status', 'analyst', 'host', 'user'];
  const advActive = () => specs.filter(([k]) => !PRIMARY.includes(k) && f[k]).length;
  const advBar = h('div', { class: 'filters adv', style: { display: advActive() ? 'flex' : 'none' } }, specs.filter(([k]) => !PRIMARY.includes(k)).map(build));
  const more = button('', { class: 'sm', onClick: () => { advBar.style.display = advBar.style.display === 'none' ? 'flex' : 'none'; } });
  const syncMore = () => { more.textContent = 'More filters' + (advActive() ? ` (${advActive()})` : ''); };
  syncMore();
  const filterBar = h('div', null, h('div', { class: 'filters' }, specs.filter(([k]) => PRIMARY.includes(k)).map(build), more,
    button('Clear', { class: 'sm', onClick: () => { replaceQuery('/alerts', {}); route(); } })), advBar);
  const route = () => { clear(root); list(root, args, new URLSearchParams()); };

  async function load() {
    replaceQuery('/alerts', f);
    syncMore();
    out.replaceChildren(spinner());
    try {
      const res = await get('/alerts', { ...f, page, per_page: 20, sort: sort.key, order: sort.dir });
      out.replaceChildren(table({
        columns: [
          { label: 'Severity', sort: 'severity', render: (a) => sevBadge(a.severity) },
          { label: 'Alert', sort: 'title', render: (a) => h('div', null, h('div', { class: 't-title' }, a.title), h('div', { class: 't-sub' }, a.alert_id + (a.detection_rule ? ' \u00B7 ' + a.detection_rule.split(':')[0] : ''))) },
          { label: 'Host', sort: 'host', render: (a) => entityLink('host', a.host) },
          { label: 'User', sort: 'username', render: (a) => entityLink('user', a.username) },
          { label: 'Source IP', render: (a) => entityLink('ip', a.source_ip) },
          { label: 'Status', sort: 'status', render: (a) => statusBadge(a.status) },
          { label: 'Time (UTC)', sort: 'timestamp', cls: 'nowrap mono small', render: (a) => h('span', { title: fmtTs(a.timestamp) }, fmtShort(a.timestamp)) },
          { label: '', render: (a) => (a.case_id ? button('Open case', { class: 'sm', onClick: () => go('/investigations/' + a.case_id) }) : button('Investigate', { class: 'sm primary', onClick: () => investigate(a.alert_id) })) }],
        rows: res.items, sort, onSort: (key) => { sort = { key, dir: sort.key === key && sort.dir === 'desc' ? 'asc' : 'desc' }; load(); },
        rowClass: (a) => stripe(a.severity), onRow: (a) => go('/alerts/' + encodeURIComponent(a.alert_id)), empty: 'No alerts match these filters.',
      }), pager(res, (p) => { page = p; load(); }));
    } catch (e) { out.replaceChildren(errorBox(e, load)); }
  }
  root.append(card(null, [filterBar, out], { flush: true }));
  load();
}

export async function detail(root, [alertId]) {
  const { alert: a, investigation: inv } = await get('/alerts/' + encodeURIComponent(alertId));
  const me = state.user;
  const caseBtn = inv ? button('Open case ' + inv.case_id, { class: 'primary', onClick: () => go('/investigations/' + inv.case_id) }, icon('arrow'))
    : button('Investigate', { class: 'primary', onClick: () => investigate(a.alert_id) }, icon('arrow'));
  setHeader({ crumbs: h('a', { href: '#/alerts' }, '\u2190 Alerts'), title: a.title, subtitle: `${a.alert_id} \u00B7 ${fmtTs(a.timestamp)} UTC`,
    actions: [caseBtn, isAdmin() && !inv ? button('Delete', { class: 'danger', onClick: async () => {
      if (await confirmBox(`Delete alert ${a.alert_id}? This cannot be undone.`, { confirmText: 'Delete', danger: true })) {
        try { await del('/alerts/' + a.alert_id); toast('Alert deleted', 'ok'); go('/alerts'); } catch (e) { toast(e.message, 'err'); }
      }
    } }) : null] });
  const stSel = select(['NEW', 'ASSIGNED'], a.status);
  const assign = !inv ? h('div', { class: 'row' }, stSel,
    button('Update status', { class: 'sm', onClick: async () => {
      try { await put('/alerts/' + a.alert_id, { status: stSel.value }); toast('Alert updated', 'ok'); detailReload(); } catch (e) { toast(e.message, 'err'); }
    } }),
    a.assigned_analyst_id === me.id ? null : button('Assign to me', { class: 'sm', onClick: async () => {
      try { await put('/alerts/' + a.alert_id, { assigned_analyst_id: me.id }); toast('Assigned to you', 'ok'); detailReload(); } catch (e) { toast(e.message, 'err'); }
    } })) : h('span', { class: 'muted' }, `Status is managed by case ${inv.case_id}.`);
  const detailReload = () => { clear(root); detail(root, [alertId]); };
  root.append(h('div', { class: 'grid g-main' },
    h('div', { class: 'stack' },
      card('Alert details', kv([
        ['Severity', sevBadge(a.severity)], ['Status', statusBadge(a.status)], ['Detection rule', a.detection_rule], ['Category', a.category],
        ['Log source', a.log_source], ['Event ID', a.event_id], ['MITRE ATT&CK', a.mitre_technique], ['Timestamp (UTC)', fmtTs(a.timestamp)],
        ['Created', fmtTs(a.created_at)], ['Updated', fmtTs(a.updated_at)], ['Assigned analyst', a.analyst_name]])),
      card('Description', h('p', { style: { margin: 0 } }, a.description || 'No description supplied.')),
      a.command_line ? card('Command line', h('div', { class: 'code' }, a.command_line)) : null),
    h('div', { class: 'stack' },
      card('Entities', kv([['User', entityLink('user', a.username)], ['Host', entityLink('host', a.host)], ['Source IP', entityLink('ip', a.source_ip)],
        ['Destination IP', entityLink('ip', a.destination_ip)], ['Process', a.process ? h('span', { class: 'mono' }, a.process) : null]])),
      card('Investigation', h('div', { class: 'stack' }, inv ? kv([['Case', h('a', { href: '#/investigations/' + inv.case_id, class: 'mono' }, inv.case_id)], ['Verdict', verdictBadge(inv.verdict)], ['Analyst', inv.analyst_name]])
        : h('p', { class: 'muted', style: { margin: 0 } }, 'No case yet. Investigate to collect and correlate evidence for this alert.'), assign)))));
}

// ---------- admin: add / import ----------
function alertDialog(onDone) {
  const inputs = {};
  const mk = (key, label, props = {}, tag = 'input') => { inputs[key] = h(tag, { class: tag === 'input' ? 'input' : '', ...props }); return field(label, inputs[key], null, null); };
  const errBox = h('div', { class: 'callout bad', style: { display: 'none' } });
  const sev = select(opt(SEVERITIES, 'Auto (from severity rules)'), '');
  modal({ title: 'Add alert', wide: true,
    body: h('div', { class: 'stack' }, errBox, h('div', { class: 'grid g2' },
      mk('title', 'Title *'), field('Severity', sev), mk('host', 'Host', { placeholder: 'WIN-PC-07' }), mk('username', 'Username', { placeholder: 'employee01' }),
      mk('source_ip', 'Source IP'), mk('destination_ip', 'Destination IP'), mk('process', 'Process', { placeholder: 'powershell.exe' }), mk('detection_rule', 'Detection rule'),
      mk('event_id', 'Event ID', { type: 'number' }), mk('log_source', 'Log source', { placeholder: 'Sysmon' }), mk('timestamp', 'Timestamp (UTC)', { placeholder: '2026-10-02T00:31:22' }), mk('mitre_technique', 'MITRE technique', { placeholder: 'T1059.001' })),
    mk('command_line', 'Command line', { rows: 3 }, 'textarea'), mk('description', 'Description', { rows: 3 }, 'textarea')),
    actions: [{ label: 'Cancel', onClick: () => true }, { label: 'Create alert', kind: 'primary', onClick: async () => {
      const body = {};
      Object.entries(inputs).forEach(([k, el]) => { if (el.value.trim()) body[k] = el.value.trim(); });
      if (sev.value) body.severity = sev.value;
      try { const r = await post('/alerts', body); toast(`Alert ${r.alert.alert_id} created`, 'ok'); onDone(); return true; }
      catch (e) { errBox.style.display = 'block'; errBox.textContent = e.message + (e instanceof ApiError && e.fields ? ' \u2014 ' + Object.entries(e.fields).map(([k, v]) => `${k}: ${v}`).join('; ') : ''); return false; }
    } }] });
}

function importDialog() {
  const area = h('textarea', { rows: 10, class: 'mono', placeholder: '[ { "title": "Suspicious PowerShell Activity", "host": "WIN-PC-07", "username": "employee01", "severity": "HIGH", "timestamp": "2026-10-02T00:31:22" } ]' });
  const file = h('input', { type: 'file', accept: '.json,application/json', onChange: async (e) => { if (e.target.files[0]) area.value = await e.target.files[0].text(); } });
  modal({ title: 'Import alerts (JSON)', wide: true,
    body: h('div', { class: 'stack' }, h('p', { class: 'muted', style: { margin: 0 } }, 'Paste a JSON array (or {"alerts": [...]}) of up to 500 alerts, or choose a file. Common SIEM field names such as src_ip, hostname and user are recognised. Nothing is imported if any alert is invalid.'), file, area),
    actions: [{ label: 'Cancel', onClick: () => true }, { label: 'Import', kind: 'primary', onClick: async () => {
      let parsed;
      try { parsed = JSON.parse(area.value); } catch (e) { toast('That is not valid JSON', 'err'); return false; }
      const alerts = Array.isArray(parsed) ? parsed : parsed.alerts || [parsed];
      try { const r = await post('/alerts/bulk', { alerts }); toast(`Imported ${r.imported} alert(s)`, 'ok'); location.hash = '#/alerts?' + Date.now(); return true; }
      catch (e) { toast(e.message + (e.fields ? ' \u2014 ' + Object.values(e.fields)[0] : ''), 'err'); return false; }
    } }] });
}
