// Process tree (HTML) and evidence graph (SVG). Layouts are deterministic - no physics library needed.
import { chip, h, svg, trunc } from './ui.js';

export function processTree(tree) {
  if (!tree) return h('div', { class: 'empty' }, 'No process telemetry matched this alert, so a process tree cannot be built.');
  const node = (n) => h('li', null,
    h('div', { class: 'pnode' + (n.is_alert ? ' alert' : '') + (n.suspicious ? ' sus' : '') },
      h('div', { class: 'row' }, h('b', null, n.name), h('span', { class: 'faint mono small' }, 'PID ' + n.pid),
        n.is_alert ? h('span', { class: 'badge sev-high' }, 'ALERT PROCESS') : null,
        n.anomaly ? h('span', { class: 'badge sev-medium', title: n.anomaly[0] }, 'UNUSUAL PARENT') : null,
        (n.flags || []).slice(0, 3).map((f) => chip(f))),
      n.command_line ? h('div', { class: 'cmd' }, trunc(n.command_line, 240)) : null,
      (n.network || []).filter((c) => c.external).slice(0, 3).map((c) =>
        h('div', { class: 'net' }, `\u2192 ${c.destination_ip}:${c.port}${c.domain ? ' (' + c.domain + ')' : ''}  ${c.timestamp.slice(11, 19)}`)),
      n.network_count > 3 ? h('div', { class: 'faint small' }, `+${n.network_count - 3} more connection(s)`) : null),
    n.children && n.children.length ? h('ul', null, n.children.map(node)) : null);
  return h('ul', { class: 'tree' }, node(tree.root));
}

const W = 780, H = 480, BW = 128, BH = 42;

export function evidenceGraph(graph) {
  const by = (t) => graph.nodes.filter((n) => n.type === t);
  const pos = {};
  const spread = (list, y, x0, x1) => list.forEach((n, i) => { pos[n.id] = [list.length === 1 ? (x0 + x1) / 2 : x0 + (i * (x1 - x0)) / (list.length - 1), y]; });
  const column = (list, x, y0, y1) => list.forEach((n, i) => { pos[n.id] = [x, list.length === 1 ? (y0 + y1) / 2 : y0 + (i * (y1 - y0)) / (list.length - 1)]; });
  by('alert').forEach((n) => { pos[n.id] = [W / 2, 190]; });
  spread(by('related'), 52, 130, W - 130);
  column([...by('user'), ...by('host')], 100, 120, 270);
  column(by('ip'), W - 100, 110, 190);
  column(by('ext_ip'), W - 100, 260, 330);
  column(by('domain'), W - 100, 400, 400);
  const procs = by('process');                       // chain along the bottom; zig-zag when crowded so boxes never overlap
  procs.forEach((n, i) => {
    const x0 = 80, x1 = W - 270;
    pos[n.id] = [procs.length === 1 ? (x0 + x1) / 2 : x0 + (i * (x1 - x0)) / (procs.length - 1), 352 + (procs.length > 4 && i % 2 ? 58 : 0)];
  });
  const edges = graph.edges.filter((e) => pos[e.from] && pos[e.to]).map((e) => {
    const [x1, y1] = pos[e.from], [x2, y2] = pos[e.to];
    return svg('g', null, svg('path', { class: 'edge', d: `M${x1} ${y1} L${x2} ${y2}` }),
      svg('text', { class: 'elabel', x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 4 }, e.label));
  });
  const nodes = graph.nodes.filter((n) => pos[n.id]).map((n) => {
    const [x, y] = pos[n.id];
    const risk = n.risk === 'malicious' || n.risk === 'suspicious' ? ' risk' : '';
    return svg('g', { class: `node n-${n.type}${risk}`, transform: `translate(${x - BW / 2} ${y - BH / 2})` },
      svg('title', null, `${n.label}${n.sub ? ' - ' + n.sub : ''}`),
      svg('rect', { width: BW, height: BH }),
      svg('text', { x: BW / 2, y: n.sub ? 18 : 25 }, trunc(n.label, 17)),
      n.sub ? svg('text', { class: 's', x: BW / 2, y: 32 }, trunc(n.sub, 20)) : null);
  });
  return svg('svg', { class: 'graph', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Evidence graph' }, edges, nodes);
}
