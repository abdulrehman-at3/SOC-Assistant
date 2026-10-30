// Investigation reports (spec section 30): on-screen preview + PDF / JSON / CSV export.
import { get, reportUrl } from '../assets/js/api.js';
import { go, setHeader } from '../assets/js/shell.js';
import { card, chip, errorBox, fmtTs, h, icon, kv, pager, sevBadge, spinner, statusBadge, stripe, table, verdictBadge } from '../assets/js/ui.js';

const exportLinks = (caseId) => h('div', { class: 'row no-print' }, ['pdf', 'json', 'csv'].map((f) =>
  h('a', { class: 'btn sm', href: reportUrl(caseId, f), download: '' }, icon('download'), f.toUpperCase())));

function section(title, body) { return h('div', { class: 'stack', style: { gap: '8px' } }, h('h3', { style: { fontSize: '13px', letterSpacing: '.08em', textTransform: 'uppercase', color: 'var(--accent)' } }, title), body); }

export function reportPreview(r) {
  const c = r.case, s = r.summary;
  return h('div', { class: 'stack', style: { gap: '22px' } },
    h('div', null, h('h2', { style: { fontSize: '22px' } }, r.report.title), h('div', { class: 'muted' }, `Case ${c.case_id} \u00B7 generated ${fmtTs(r.report.generated_at)} UTC by ${r.report.generated_by}`)),
    kv([['Case ID', h('b', { class: 'mono' }, c.case_id)], ['Alert', s.alert_title], ['Severity', sevBadge(s.severity)], ['Host', s.host], ['User', s.user], ['Source IP', s.source_ip], ['Status', statusBadge(c.status)]]),
    section('Alert summary', kv([['Alert ID', r.alert.alert_id], ['Detection rule', r.alert.detection_rule], ['Event time (UTC)', fmtTs(r.alert.timestamp)], ['Log source', r.alert.log_source], ['Description', r.alert.description],
      ['Command line', r.alert.command_line ? h('div', { class: 'code' }, r.alert.command_line) : null], ['Decoded payload', r.command_analysis.decoded_command ? h('div', { class: 'code' }, r.command_analysis.decoded_command) : null]])),
    section('Evidence', table({ columns: [{ label: 'Type', render: (e) => chip(e.evidence_type) }, { label: 'Severity', render: (e) => (e.severity ? sevBadge(e.severity) : null) }, { label: 'Evidence', key: 'description' }, { label: 'Source', key: 'source' }],
      rows: r.evidence, empty: 'No evidence has been selected yet.' })),
    section('Risk indicators', h('div', { class: 'stack', style: { gap: '4px' } }, h('div', null, `Investigation priority ${r.priority.score}/100 (${r.priority.label}) \u2014 heuristic, not a verdict.`),
      r.indicators.map((i) => h('div', { class: 'row' }, sevBadge(i.kind === 'context' ? 'LOW' : i.severity), (i.kind === 'context' ? 'Mitigating: ' : '') + i.title)))),
    section('Timeline', table({ columns: [{ label: 'Time', cls: 'mono small nowrap', render: (t) => fmtTs(t.timestamp) }, { label: 'Type', key: 'type' }, { label: 'Event', render: (t) => `${t.title}${t.detail ? ' \u2014 ' + t.detail : ''}` }], rows: r.timeline })),
    section('Related events', table({ columns: [{ label: 'Alert', key: 'alert_id', cls: 'mono' }, { label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'Title', key: 'title' }, { label: 'Host', key: 'host' }], rows: r.related.alerts, empty: 'No related alerts.' })),
    section('Threat intelligence (supporting only)', table({ columns: [{ label: 'Indicator', key: 'indicator', cls: 'mono' }, { label: 'Reputation', key: 'reputation' }, { label: 'Confidence', key: 'confidence' }, { label: 'Source', key: 'source' }], rows: r.threat_intelligence, empty: 'No external indicators.' })),
    section('MITRE ATT&CK mapping', table({ columns: [{ label: 'Technique', render: (m) => `${m.id} ${m.name}` }, { label: 'Tactic', key: 'tactic' }], rows: r.mitre, empty: 'No techniques mapped.' })),
    section('Analyst findings', h('p', { style: { margin: 0, whiteSpace: 'pre-wrap' } }, r.findings || 'No findings recorded yet.')),
    section('Analyst notes', r.notes.length ? h('div', { class: 'stack', style: { gap: '6px' } }, r.notes.map((n) => h('div', null, h('b', null, n.author), h('span', { class: 'faint' }, ` \u00B7 ${fmtTs(n.created_at)}${n.edited ? ' (edited)' : ''}`), h('div', { style: { whiteSpace: 'pre-wrap' } }, n.note)))) : h('span', { class: 'faint' }, 'No notes recorded.')),
    section('Recommended action', r.recommended_actions.length ? h('div', { class: 'row' }, r.recommended_actions.map((a) => chip(a))) : h('span', { class: 'faint' }, 'None recorded yet.')),
    section('Final verdict', h('div', { class: 'row' }, verdictBadge(r.verdict.value), r.verdict.set_by ? h('span', { class: 'muted' }, `set by ${r.verdict.set_by}`) : null)),
    kv([['Analyst', r.analyst], ['Investigation date', r.investigation_date]]));
}

export async function renderReportTab(ctx) {
  const rep = await get(`/investigations/${encodeURIComponent(ctx.caseId)}/report`, { format: 'json' });
  return card('Investigation report', reportPreview(rep), { actions: h('div', { class: 'row no-print' }, exportLinks(ctx.caseId), h('button', { class: 'btn sm', onClick: () => window.print() }, icon('print'), 'Print')) });
}

export async function list(root, args, query) {
  setHeader({ title: 'Reports', subtitle: 'Export investigation reports as PDF, JSON or CSV' });
  const out = h('div');
  let page = 1;
  async function load() {
    out.replaceChildren(spinner());
    try {
      const res = await get('/investigations', { page, per_page: 20, sort: 'updated_at', order: 'desc', status: query.get('status') || '' });
      out.replaceChildren(table({
        columns: [{ label: 'Case', render: (c) => h('a', { class: 'mono', href: '#/investigations/' + c.case_id }, c.case_id) }, { label: 'Alert', render: (c) => h('div', null, h('div', { class: 't-title' }, c.alert_title), h('div', { class: 't-sub' }, c.host || '')) },
          { label: 'Severity', render: (c) => sevBadge(c.severity) }, { label: 'Status', render: (c) => statusBadge(c.status) }, { label: 'Verdict', render: (c) => verdictBadge(c.verdict) },
          { label: 'Updated', cls: 'mono small nowrap', render: (c) => fmtTs(c.updated_at) }, { label: 'Export', render: (c) => exportLinks(c.case_id) }],
        rows: res.items, rowClass: (c) => stripe(c.severity), onRow: (c) => go('/investigations/' + c.case_id + '?tab=report'), empty: 'No investigations yet \u2014 open a case from the alert queue.',
      }), pager(res, (p) => { page = p; load(); }));
    } catch (e) { out.replaceChildren(errorBox(e, load)); }
  }
  root.append(card(null, out, { flush: true }));
  load();
}
