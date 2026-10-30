// Dashboard (spec section 5): KPI cards, severity/verdict charts, trend, categories, sources, recent alerts.
import { get } from '../assets/js/api.js';
import { donut, hbars, trend } from '../assets/js/charts.js';
import { go, setHeader } from '../assets/js/shell.js';
import { button, card, entityLink, fmtDur, fmtTs, h, sevBadge, statusBadge, stripe, table } from '../assets/js/ui.js';

const OPEN = 'NEW,ASSIGNED,INVESTIGATING,PENDING,ESCALATED';

export async function render(root) {
  setHeader({ title: 'Dashboard', subtitle: 'Current situation across all monitored alerts and investigations' });
  const d = await get('/dashboard');
  const c = d.cards;
  const kpi = (label, value, note, color, path) => h('div', { class: 'card kpi', style: { '--k': color }, role: 'link', tabindex: 0, onClick: () => go(path), onKeydown: (e) => { if (e.key === 'Enter') go(path); } },
    h('div', { class: 'label' }, label), h('div', { class: 'val' }, value), h('div', { class: 'kpi-note' }, note));
  const sev = d.alerts_by_severity;
  const v = d.verdicts;
  const inv = d.investigations;
  const invTotal = Math.max(1, inv.open + inv.closed);

  root.append(
    h('div', { class: 'grid g4' },
      kpi('Open alerts', c.open_alerts, 'Not yet resolved or closed', 'var(--accent)', '/alerts?status=' + OPEN),
      kpi('Critical alerts', c.critical_alerts, 'Open and severity CRITICAL', 'var(--crit)', '/alerts?severity=CRITICAL&status=' + OPEN),
      kpi('Investigating', c.investigating, 'Cases in progress', 'var(--med)', '/alerts?status=INVESTIGATING'),
      kpi('Closed today', c.closed_24h, 'Resolved or closed in the last 24 h', 'var(--ok)', '/investigations?status=RESOLVED,CLOSED')),
    h('div', { class: 'grid g3' },
      card('Alerts by severity', donut([
        { label: 'Critical', value: sev.CRITICAL, cls: 'c-crit' }, { label: 'High', value: sev.HIGH, cls: 'c-high' },
        { label: 'Medium', value: sev.MEDIUM, cls: 'c-med' }, { label: 'Low', value: sev.LOW, cls: 'c-low' }], 'alerts')),
      card('Analyst verdicts', donut([
        { label: 'True positive', value: v.TRUE_POSITIVE, cls: 'c-tp' }, { label: 'False positive', value: v.FALSE_POSITIVE, cls: 'c-fp' },
        { label: 'Benign', value: v.BENIGN, cls: 'c-benign' }, { label: 'Needs investigation', value: v.NEEDS_INVESTIGATION, cls: 'c-ni' }], 'verdicts')),
      card('Investigations', h('div', { class: 'stack' },
        h('div', null, h('div', { class: 'label' }, 'Average investigation time'), h('div', { class: 'score', style: { fontSize: '34px' } }, fmtDur(d.avg_investigation_minutes))),
        h('div', null, h('div', { class: 'row', style: { justifyContent: 'space-between' } }, h('span', { class: 'label' }, 'Open vs closed'), h('span', { class: 'mono small' }, `${inv.open} open / ${inv.closed} closed`)),
          h('div', { class: 'meter', style: { marginTop: '6px' } }, h('span', { style: { width: (inv.closed / invTotal) * 100 + '%', background: 'var(--ok)' } }))),
        h('div', { class: 'faint small' }, 'Average is calculated from case creation to resolution.')))),
    h('div', { class: 'grid g4' },
      card('Alerts \u2014 last 7 days', trend(d.trend)),
      card('By category', hbars(d.alerts_by_category, { onClick: (i) => go('/alerts?category=' + encodeURIComponent(i.label)) })),
      card('By log source', hbars(d.alerts_by_source, { onClick: (i) => go('/alerts?log_source=' + encodeURIComponent(i.label)) })),
      card('Most affected hosts', hbars(d.top_hosts, { onClick: (i) => go('/alerts?host=' + encodeURIComponent(i.label)) }))),
    card('Most recent alerts', table({
      columns: [
        { label: 'Severity', render: (a) => sevBadge(a.severity) },
        { label: 'Alert', render: (a) => h('div', null, h('div', { class: 't-title' }, a.title), h('div', { class: 't-sub' }, a.alert_id)) },
        { label: 'Host', render: (a) => entityLink('host', a.host) }, { label: 'User', render: (a) => entityLink('user', a.username) },
        { label: 'Source IP', render: (a) => entityLink('ip', a.source_ip) },
        { label: 'Status', render: (a) => statusBadge(a.status) }, { label: 'Time (UTC)', cls: 'nowrap mono small', render: (a) => fmtTs(a.timestamp) }],
      rows: d.recent_alerts, rowClass: (a) => stripe(a.severity), onRow: (a) => go('/alerts/' + encodeURIComponent(a.alert_id)),
    }), { flush: true, actions: button('All alerts', { class: 'sm', onClick: () => go('/alerts') }) }));
}
