// Investigation workspace (spec section 8): one page with every correlated piece of evidence for a case.
import { get } from '../assets/js/api.js';
import { processTree } from '../assets/js/graph.js';
import { go, setHeader } from '../assets/js/shell.js';
import { card, chip, clear, copyText, entityLink, fmtTs, h, kv, orDash, sevBadge, statusBadge, stripe, table, tabs, titleCase, verdictBadge } from '../assets/js/ui.js';
import { hostCard, ipCard, tiCard, userCard } from '../entities/entities.js';
import { renderEvidence } from '../evidence/evidence.js';
import { renderReportTab } from '../reports/reports.js';
import { renderTimeline } from '../timeline/timeline.js';
import { renderWork } from './analyst_work.js';

const STEPS = ['NEW', 'ASSIGNED', 'INVESTIGATING', 'PENDING', 'ESCALATED', 'RESOLVED', 'CLOSED'];
const lastTab = {};

export async function render(root, [caseId]) {
  const data = await get('/investigations/' + encodeURIComponent(caseId));
  const ctx = { caseId, inv: data.investigation, alert: data.alert, ws: data.workspace };
  ctx.reload = (tab) => { if (tab) lastTab[caseId] = tab; clear(root); return render(root, [caseId]); };
  const { inv, alert: a, ws } = ctx;
  setHeader({ crumbs: h('a', { href: '#/investigations' }, '\u2190 Investigations'), title: 'Investigation workspace', subtitle: 'Evidence is recomputed from raw telemetry every time this page loads' });

  const idx = STEPS.indexOf(inv.status);
  root.append(
    card(null, h('div', { class: 'case-head', style: { padding: '2px' } },
      h('div', { class: 'row' }, h('span', { class: 'case-id' }, inv.case_id), h('button', { class: 'btn ghost sm', onClick: () => copyText(inv.case_id) }, 'Copy'),
        sevBadge(inv.severity), statusBadge(inv.status), inv.verdict ? verdictBadge(inv.verdict) : null, h('span', { class: 'faint small' }, `Owner: ${inv.analyst_name} \u00B7 opened ${fmtTs(inv.created_at)} UTC`)),
      h('div', { class: 'case-title' }, a.title),
      h('div', { class: 'row' }, h('span', { class: 'label' }, 'Host'), entityLink('host', a.host), h('span', { class: 'label' }, 'User'), entityLink('user', a.username),
        h('span', { class: 'label' }, 'Source IP'), entityLink('ip', a.source_ip), a.destination_ip ? [h('span', { class: 'label' }, 'Destination'), entityLink('ip', a.destination_ip)] : null,
        h('a', { class: 'chip', href: '#/alerts/' + a.alert_id }, 'Alert ' + a.alert_id)),
      h('div', { class: 'stepper' }, STEPS.map((s, i) => h('div', { class: 'step' + (i < idx ? ' done' : i === idx ? ' current' : '') }, s))),
      !inv.can_edit ? h('div', { class: 'callout warn' }, inv.status === 'CLOSED' ? 'This case is closed and read-only. An admin can reopen it.'
        : `Read-only: this case is owned by ${inv.analyst_name}. Only the owner or an admin can change it.`) : null)));

  const t = tabs([
    { id: 'overview', label: 'Overview', render: () => overview(ctx, () => t) },
    { id: 'entities', label: 'Entities', render: () => entities(ctx) },
    { id: 'process', label: 'Process', render: () => processTab(ctx) },
    { id: 'auth', label: 'Authentication', count: ws.authentication.length, render: () => authTab(ctx) },
    { id: 'network', label: 'Network', count: ws.network.length, render: () => networkTab(ctx) },
    { id: 'related', label: 'Related', count: ws.related_alerts.length, render: () => relatedTab(ctx) },
    { id: 'timeline', label: 'Timeline', count: ws.timeline.length, render: () => renderTimeline(ctx) },
    { id: 'evidence', label: 'Evidence', count: inv.evidence.length, render: () => renderEvidence(ctx) },
    { id: 'mitre', label: 'MITRE', count: ws.mitre.length, render: () => mitreTab(ctx) },
    { id: 'work', label: 'Analyst work', render: () => renderWork(ctx) },
    { id: 'report', label: 'Report', render: () => renderReportTab(ctx) },
  ], { active: lastTab[caseId] || new URLSearchParams(location.hash.split('?')[1] || '').get('tab') || 'overview', onChange: (id) => { lastTab[caseId] = id; } });
  root.append(t.el);
}

// ---------- tabs ----------
function indicatorRow(i) {
  return h('div', { class: 'ind' + (i.kind === 'context' ? ' ctx' : '') }, sevBadge(i.kind === 'context' ? 'LOW' : i.severity),
    h('div', null, h('span', { class: 't' }, (i.kind === 'context' ? 'Mitigating: ' : '') + i.title), ' ', i.rule ? h('span', { class: 'ruleid' }, i.rule) : null, i.supporting ? chip('supporting evidence') : null),
    h('span', { class: 'faint small' }, i.source), h('div', { class: 'd' }, i.description));
}

function overview(ctx, getTabs) {
  const { alert: a, ws } = ctx;
  const p = ws.priority;
  const risk = ws.indicators.filter((i) => i.kind === 'risk'), ctxInd = ws.indicators.filter((i) => i.kind === 'context');
  const color = { 'VERY HIGH': 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)' }[p.label];
  return h('div', { class: 'grid g-main' },
    h('div', { class: 'stack' },
      card('Alert summary', kv([['Alert ID', h('span', { class: 'mono' }, a.alert_id)], ['Detection rule', a.detection_rule], ['Category', a.category], ['Time (UTC)', fmtTs(a.timestamp)], ['Log source', a.log_source], ['Event ID', a.event_id],
        ['Process', a.process ? h('span', { class: 'mono' }, a.process) : null], ['Description', a.description]])),
      card(`Risk indicators (${risk.length})`, risk.length ? h('div', null, risk.map(indicatorRow)) : h('div', { class: 'empty' }, 'No risk indicators were produced for this alert.'), { flush: true }),
      ctxInd.length ? card('Mitigating context', h('div', null, ctxInd.map(indicatorRow)), { flush: true }) : null),
    h('div', { class: 'stack' },
      card('Investigation priority', h('div', { class: 'stack' },
        h('div', { class: 'row', style: { alignItems: 'baseline', gap: '12px' } }, h('span', { class: 'score', style: { color } }, p.score), h('span', { class: 'faint' }, '/ 100'), h('b', { style: { color, letterSpacing: '.06em' } }, p.label)),
        h('div', { class: 'meter' }, h('span', { style: { width: p.score + '%', background: color } })),
        h('div', { class: 'callout warn' }, h('b', null, 'Heuristic, not a verdict. '), p.note),
        h('details', null, h('summary', { class: 'muted small', style: { cursor: 'pointer' } }, 'How the score was built'),
          h('div', { class: 'stack', style: { gap: '4px', marginTop: '8px' } }, p.breakdown.map((b) => h('div', { class: 'row small', style: { justifyContent: 'space-between' } }, h('span', null, b.title), h('span', { class: 'mono' }, b.effect))))))),
      card('Correlation rules triggered', ws.rules_triggered.length ? h('div', { class: 'stack', style: { gap: '6px' } }, ws.rules_triggered.map((r) => h('div', { class: 'row rule-row' }, h('span', { class: 'ruleid' }, r.id), h('span', { class: 'small' }, r.name)))) : h('span', { class: 'faint' }, 'None')),
      card('Analyst decision', kv([['Verdict', verdictBadge(ctx.inv.verdict)], ['Status', statusBadge(ctx.inv.status)], ['Recommended action', ctx.inv.recommended_actions.length ? h('div', { class: 'row' }, ctx.inv.recommended_actions.map((x) => chip(x))) : null],
        ['Evidence selected', ctx.inv.evidence.length]]), { actions: h('button', { class: 'btn sm', onClick: () => getTabs().show('work') }, 'Open analyst work') })));
}

function entities(ctx) {
  const { ws } = ctx;
  return h('div', { class: 'stack' }, h('div', { class: 'grid g3' }, userCard(ws.user), hostCard(ws.host), ipCard(ws.source_ip, 'Source IP')),
    ws.destination_ip ? ipCard(ws.destination_ip, 'Destination IP') : null,
    ws.threat_intel.filter((x) => x.type === 'domain').length ? card('Domain intelligence', h('div', { class: 'stack' }, ws.threat_intel.filter((x) => x.type === 'domain').map((x) => h('div', null, h('div', { class: 'label', style: { marginBottom: '6px' } }, x.indicator), tiCard(x))))) : null);
}

function processTab(ctx) {
  const { ws } = ctx;
  const p = ws.process, c = ws.command_analysis;
  if (!p) return h('div', { class: 'callout' }, 'This alert is not tied to a process (for example an authentication alert), so there is no process, command line or process tree to show.');
  return h('div', { class: 'stack' },
    h('div', { class: 'grid g2' },
      card('Process information', h('div', { class: 'stack' }, kv([['Process', h('b', { class: 'mono' }, p.name)], ['PID', p.pid], ['Parent process', p.parent_name], ['Parent PID', p.parent_pid], ['User', entityLink('user', p.user)], ['Host', entityLink('host', p.host)], ['Start time (UTC)', fmtTs(p.start_time)]]),
        p.found ? null : h('div', { class: 'callout warn' }, 'No matching process record was found in endpoint telemetry; values come from the alert only.'),
        p.command_line ? h('div', null, h('div', { class: 'label', style: { marginBottom: '6px' } }, 'Command line'), h('div', { class: 'code' }, p.command_line)) : null)),
      card('Command-line analysis', h('div', { class: 'stack' },
        c.flags.length ? [h('div', { class: 'label' }, 'Suspicious indicators detected'), h('div', { class: 'flags' }, c.flags.map((f) => h('div', { class: 'flag', title: f.description }, f.title, ' ', sevBadge(f.severity))))]
          : h('div', { class: 'callout' }, 'No suspicious command-line patterns were found.'),
        c.decoded ? h('div', null, h('div', { class: 'label', style: { margin: '4px 0 6px' } }, 'Decoded -EncodedCommand payload'), h('div', { class: 'code' }, c.decoded), h('div', { class: 'faint small', style: { marginTop: '4px' } }, 'Static Base64 decode for reading only \u2014 nothing is executed.')) : null,
        c.urls.length ? h('div', null, h('div', { class: 'label', style: { margin: '4px 0 6px' } }, 'URLs referenced'), c.urls.map((u) => h('div', { class: 'mono small' }, u))) : null,
        h('div', { class: 'faint small' }, 'These are indicators for the analyst to weigh \u2014 the platform does not label the command malicious.')))),
    card('Process tree', processTree(ws.process_tree)));
}

function authTab(ctx) {
  const { ws } = ctx;
  const r3 = ws.indicators.find((i) => i.rule === 'R3');
  return h('div', { class: 'stack' },
    r3 ? h('div', { class: 'callout warn' }, h('b', null, 'Pattern: '), 'Multiple failed logins \u2192 successful login \u2192 suspicious process. ', r3.description) : null,
    card(`Authentication events (${ws.authentication.length})`, table({
      columns: [{ label: 'Time (UTC)', cls: 'mono small nowrap', render: (e) => fmtTs(e.timestamp) },
        { label: 'Result', render: (e) => h('span', { class: 'badge ' + (e.status === 'SUCCESS' ? 'sev-low' : 'sev-high') }, e.status) },
        { label: 'User', render: (e) => entityLink('user', e.username) }, { label: 'Type', key: 'auth_type' }, { label: 'Source IP', render: (e) => h('span', null, entityLink('ip', e.source_ip), e.external_source ? chip('external') : null) },
        { label: 'Host', render: (e) => entityLink('host', e.host) }, { label: 'Event', cls: 'mono', key: 'event_id' }, { label: 'Reason', key: 'failure_reason' },
        { label: 'Matched on', render: (e) => h('div', { class: 'row' }, e.matched_on.map((m) => chip(m))) }],
      rows: ws.authentication, rowClass: (e) => (e.status === 'FAILURE' ? 'stripe-high' : ''), empty: 'No authentication events in the investigation window.' }), { flush: true }));
}

function networkTab(ctx) {
  const { ws } = ctx;
  const ti = Object.fromEntries(ws.threat_intel.map((x) => [x.indicator, x]));
  const rep = (ip) => { const r = ti[ip]; return r && r.reputation !== 'unknown' && r.reputation !== 'internal' ? h('span', { class: 'badge ' + ({ malicious: 'sev-critical', suspicious: 'sev-medium', benign: 'sev-low' }[r.reputation] || 'st') }, r.reputation.toUpperCase()) : null; };
  return card(`Network activity (${ws.network.length})`, table({
    columns: [{ label: 'Time (UTC)', cls: 'mono small nowrap', render: (e) => fmtTs(e.timestamp) }, { label: 'Source', render: (e) => entityLink('ip', e.source_ip) },
      { label: 'Destination', render: (e) => h('div', { class: 'row' }, entityLink('ip', e.destination_ip), e.external ? chip('external') : null, rep(e.destination_ip)) },
      { label: 'Port', cls: 'mono', key: 'port' }, { label: 'Proto', key: 'protocol' }, { label: 'Domain', cls: 'mono small', key: 'domain' }, { label: 'Process', key: 'process' }, { label: 'Status', key: 'status' }],
    rows: ws.network, rowClass: (e) => (e.external ? 'stripe-medium' : ''), empty: 'No network events in the investigation window.' }), { flush: true });
}

function relatedTab(ctx) {
  const { ws } = ctx;
  return card(`Related alerts (${ws.related_alerts.length})`, table({
    columns: [{ label: 'Severity', render: (r) => sevBadge(r.severity) }, { label: 'Alert', render: (r) => h('div', null, h('div', { class: 't-title' }, r.title), h('div', { class: 't-sub' }, r.alert_id)) },
      { label: 'Matched on', render: (r) => h('div', { class: 'row' }, r.matched_on.map((m) => chip(m))) }, { label: 'Host', render: (r) => entityLink('host', r.host) }, { label: 'User', render: (r) => entityLink('user', r.username) },
      { label: 'Offset', cls: 'mono small nowrap', render: (r) => `${r.delta_minutes > 0 ? '+' : ''}${r.delta_minutes} min` }, { label: 'Status', render: (r) => statusBadge(r.status) },
      { label: 'Case', render: (r) => (r.case_id ? h('a', { class: 'mono', href: '#/investigations/' + r.case_id }, r.case_id) : orDash(null)) }],
    rows: ws.related_alerts, rowClass: (r) => stripe(r.severity), onRow: (r) => go('/alerts/' + r.alert_id), empty: 'No other alerts involve this host, user or IP.' }), { flush: true });
}

function mitreTab(ctx) {
  const { ws } = ctx;
  return h('div', { class: 'stack' }, h('div', { class: 'callout' }, 'Techniques are mapped from the detection rule, command-line analysis and triggered correlation rules \u2014 each row shows the evidence it is based on.'),
    card('MITRE ATT&CK mapping', table({
      columns: [{ label: 'Technique', render: (m) => h('a', { class: 'mono', href: m.url, target: '_blank', rel: 'noopener noreferrer' }, m.id) }, { label: 'Name', key: 'name' }, { label: 'Tactic', render: (m) => chip(m.tactic) },
        { label: 'Based on', render: (m) => h('div', { class: 'stack', style: { gap: '2px' } }, m.because.map((b) => h('div', { class: 'small' }, '\u2022 ' + b))) }],
      rows: ws.mitre, empty: 'No techniques could be mapped from the available evidence.' }), { flush: true }));
}

void titleCase;
