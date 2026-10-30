// Entity investigation (spec sections 9-12): user, host and IP profiles + global search results.
import { get } from '../assets/js/api.js';
import { go, setHeader } from '../assets/js/shell.js';
import { card, chip, entityLink, fmtTs, h, kv, sevBadge, statusBadge, stripe, table, titleCase, trunc } from '../assets/js/ui.js';

const repBadge = (rep) => h('span', { class: 'badge ' + ({ malicious: 'sev-critical', suspicious: 'sev-medium', benign: 'sev-low' }[rep] || 'st') }, (rep || 'unknown').toUpperCase());
const resultBadge = (s) => h('span', { class: 'badge ' + (s === 'SUCCESS' ? 'sev-low' : 'sev-high') }, s);
const goAlert = (a) => go('/alerts/' + encodeURIComponent(a.alert_id));

export const miniAlerts = (rows, empty = 'No alerts') => table({
  columns: [{ label: 'Sev', render: (a) => sevBadge(a.severity) }, { label: 'Alert', render: (a) => h('div', null, h('div', { class: 't-title' }, trunc(a.title, 44)), h('div', { class: 't-sub' }, a.alert_id)) },
    { label: 'Time', cls: 'mono small nowrap', render: (a) => fmtTs(a.timestamp) }, { label: 'Status', render: (a) => statusBadge(a.status) }],
  rows: rows.slice(0, 6), rowClass: (a) => stripe(a.severity), onRow: goAlert, empty });
const miniAuth = (rows) => table({
  columns: [{ label: 'Time', cls: 'mono small nowrap', render: (e) => fmtTs(e.timestamp) }, { label: 'Result', render: (e) => resultBadge(e.status) },
    { label: 'Type', key: 'auth_type' }, { label: 'From', render: (e) => entityLink('ip', e.source_ip) }, { label: 'Host', key: 'host' }],
  rows: rows.slice(0, 6), empty: 'No authentication events' });
const sub = (label, node) => h('div', null, h('div', { class: 'label', style: { margin: '14px 0 6px' } }, label), node);

export function userCard(p) {
  if (!p) return card('User', h('div', { class: 'empty' }, 'No user in this alert'));
  return card('User \u2014 ' + p.username, h('div', null,
    kv([['Full name', p.full_name], ['Department', p.department], ['Title', p.title], ['E-mail', p.email], ['Account status', p.account_status],
      ['In directory', p.in_directory ? 'Yes' : 'No \u2014 account not found'], ['Last login', fmtTs(p.last_login)], ['Failed logins', p.failed_login_count]]),
    sub('Risk indicators', p.risk_indicators.length ? h('div', { class: 'row' }, p.risk_indicators.map((r) => h('span', { class: 'row' }, sevBadge(r.severity), r.title))) : h('span', { class: 'faint' }, 'None identified')),
    sub('Hosts used', h('div', { class: 'row' }, p.hosts_used.length ? p.hosts_used.map((x) => entityLink('host', x)) : h('span', { class: 'faint' }, 'None recorded'))),
    sub('Recent authentication events', miniAuth(p.recent_auth)), sub('Recent alerts', miniAlerts(p.recent_alerts))));
}

export function hostCard(p) {
  if (!p) return card('Host', h('div', { class: 'empty' }, 'No host in this alert'));
  const sec = p.security_status || {};
  return card('Host \u2014 ' + p.hostname, h('div', null,
    kv([['IP address', entityLink('ip', p.ip_address)], ['Operating system', p.operating_system], ['Role', p.role], ['Status', p.status], ['Last seen', fmtTs(p.last_seen)],
      ['Logged-in user', entityLink('user', p.logged_in_user)], ['Security status', Object.keys(sec).length ? h('div', { class: 'row' }, Object.entries(sec).map(([k, v]) => chip(`${titleCase(k)}: ${v}`))) : null]]),
    p.suspicious_activity.length ? sub('Recent suspicious activity', h('div', { class: 'stack', style: { gap: '4px' } }, p.suspicious_activity.map((t) => h('div', { class: 'row' }, h('span', { style: { color: 'var(--crit)', fontWeight: 800 } }, '\u2713'), t)))) : null,
    sub('Running processes', table({ columns: [{ label: 'Process', render: (x) => h('b', { class: 'mono' }, x.process_name) }, { label: 'PID', key: 'pid', cls: 'mono' }, { label: 'User', key: 'user' }, { label: 'Started', cls: 'mono small nowrap', render: (x) => fmtTs(x.timestamp) }], rows: p.processes.slice(0, 6), empty: 'None recorded' })),
    sub('Network connections', table({ columns: [{ label: 'Time', cls: 'mono small nowrap', render: (e) => fmtTs(e.timestamp) }, { label: 'Process', key: 'process' }, { label: 'Destination', cls: 'mono small', render: (e) => `${e.destination_ip}:${e.port}` }, { label: '', render: (e) => (e.external ? chip('external') : null) }], rows: p.network_connections.slice(0, 6), empty: 'None recorded' })),
    sub('Recent alerts', miniAlerts(p.recent_alerts))));
}

export function tiCard(res) {
  return h('div', { class: 'stack', style: { gap: '8px' } },
    kv([['Reputation', repBadge(res.reputation)], ['Confidence', res.confidence === null || res.confidence === undefined ? null : res.confidence + '%'], ['Country', res.country === 'ZZ' ? 'Unknown (simulated)' : res.country],
      ['ASN', res.asn], ['ISP', res.isp], ['Abuse reports', res.abuse_reports], ['Malware reports', res.malware_reports], ['Last reported', fmtTs(res.last_reported)],
      ['Labels', res.labels && res.labels.length ? h('div', { class: 'row' }, res.labels.map((l) => chip(l))) : null], ['Source', res.source]]),
    res.available === false ? h('div', { class: 'callout warn' }, 'The threat-intelligence provider is unavailable \u2014 the investigation continues with local evidence only.') : null,
    h('div', { class: 'faint small' }, res.note || ''));
}

export function ipCard(p, title) {
  if (!p) return card(title || 'IP address', h('div', { class: 'empty' }, 'No IP address'));
  const ti = p.threat_intel;
  return card((title || 'IP') + ' \u2014 ' + p.ip, h('div', null,
    h('div', { class: 'row' }, p.tags.map((t) => chip(t, t === 'Known malicious' ? 'sev-critical' : ''))),
    h('div', { style: { height: '10px' } }),
    p.external ? tiCard(ti) : kv([['Classification', p.scope], ['Reputation', 'Not applicable to private addresses']]),
    p.external ? h('div', { class: 'callout', style: { marginTop: '10px' } }, 'Reputation is supporting evidence only \u2014 it is never treated as the single source of truth.') : null,
    kv([['Alerts involving IP', p.alerts.length], ['Logon events', `${p.auth_summary.total} (${p.auth_summary.failures} failed, ${p.auth_summary.users} user(s))`], ['Network events', `${p.network_summary.total} across ${p.network_summary.hosts} host(s)`],
      ['Assigned hosts', p.assigned_hosts.length ? h('div', { class: 'row' }, p.assigned_hosts.map((x) => entityLink('host', x))) : null]]),
    sub('Alerts involving this IP', miniAlerts(p.alerts))));
}

export async function user(root, [name]) {
  setHeader({ crumbs: h('a', { href: '#/alerts' }, '\u2190 Alerts'), title: name, subtitle: 'User investigation' });
  root.append(userCard(await get('/users/' + encodeURIComponent(name))));
}
export async function host(root, [name]) {
  setHeader({ crumbs: h('a', { href: '#/alerts' }, '\u2190 Alerts'), title: name, subtitle: 'Host investigation' });
  root.append(hostCard(await get('/hosts/' + encodeURIComponent(name))));
}
export async function ip(root, [addr]) {
  setHeader({ crumbs: h('a', { href: '#/alerts' }, '\u2190 Alerts'), title: addr, subtitle: 'IP investigation' });
  root.append(ipCard(await get('/ip/' + encodeURIComponent(addr))));
}

export async function search(root, args, query) {
  const q = query.get('q') || '';
  setHeader({ title: 'Search', subtitle: `Results for \u201C${q}\u201D` });
  const r = await get('/search', { q });
  const none = !(r.alerts.length || r.investigations.length || r.hosts.length || r.users.length || r.ips.length);
  if (none) { root.append(card(null, h('div', { class: 'empty' }, 'Nothing matched. Try a hostname, username, IP address, alert ID or keyword.'))); return; }
  root.append(
    r.alerts.length ? card(`Alerts (${r.alerts.length})`, table({ columns: [{ label: 'Severity', render: (a) => sevBadge(a.severity) }, { label: 'Alert', render: (a) => h('div', null, h('div', { class: 't-title' }, a.title), h('div', { class: 't-sub' }, a.alert_id)) }, { label: 'Host', render: (a) => entityLink('host', a.host) }, { label: 'User', render: (a) => entityLink('user', a.username) }, { label: 'Status', render: (a) => statusBadge(a.status) }], rows: r.alerts, rowClass: (a) => stripe(a.severity), onRow: goAlert }), { flush: true }) : null,
    r.investigations.length ? card(`Investigations (${r.investigations.length})`, table({ columns: [{ label: 'Case', render: (c) => h('a', { class: 'mono', href: '#/investigations/' + c.case_id }, c.case_id) }, { label: 'Alert', key: 'alert_title' }, { label: 'Status', render: (c) => statusBadge(c.status) }], rows: r.investigations }), { flush: true }) : null,
    r.hosts.length || r.users.length || r.ips.length ? card('Entities', h('div', { class: 'stack' },
      r.hosts.length ? h('div', { class: 'row' }, h('span', { class: 'label' }, 'Hosts'), r.hosts.map((x) => entityLink('host', x.hostname))) : null,
      r.users.length ? h('div', { class: 'row' }, h('span', { class: 'label' }, 'Users'), r.users.map((x) => entityLink('user', x.username))) : null,
      r.ips.length ? h('div', { class: 'row' }, h('span', { class: 'label' }, 'IP'), r.ips.map((x) => entityLink('ip', x.ip))) : null)) : null);
}
