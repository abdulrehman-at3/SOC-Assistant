// Investigation timeline (spec section 18): chronological story of the incident, filterable by event type.
import { get } from '../assets/js/api.js';
import { button, card, chip, clear, fmtTime, h, offsetLabel, select, sevBadge, toast } from '../assets/js/ui.js';

const TYPES = [['authentication', 'Authentication'], ['process', 'Process'], ['network', 'Network'], ['alert', 'Related alerts'], ['alert_generated', 'Alert generated']];

export function renderTimeline(ctx) {
  let data = { timeline: ctx.ws.timeline, window: ctx.ws.window };
  const on = Object.fromEntries(TYPES.map(([t]) => [t, true]));
  const list = h('div', { class: 'tl' });
  const summary = h('span', { class: 'faint small' });

  function draw() {
    clear(list);
    let lastDay = null;
    const shown = data.timeline.filter((e) => on[e.type]);
    shown.forEach((ev) => {
      const day = ev.timestamp.slice(0, 10);
      if (day !== lastDay) { list.append(h('div', { class: 'label', style: { margin: '2px 0 10px -26px' } }, day + ' (UTC)')); lastDay = day; }
      list.append(h('div', { class: `tl-item ${ev.type}${ev.suspicious ? ' sus' : ''}${ev.key ? ' key' : ''}` },
        h('div', { class: 'tl-time' }, h('b', null, fmtTime(ev.timestamp)), h('span', { class: 'off' }, offsetLabel(ev.offset_seconds)), ev.severity ? sevBadge(ev.severity) : null,
          chip(ev.type.replace('_', ' ')), ev.suspicious ? h('span', { class: 'badge sev-high' }, 'SUSPICIOUS') : null, ev.key && ev.type === 'process' ? h('span', { class: 'badge sev-medium' }, 'ALERT PROCESS') : null),
        h('div', { class: 'tl-title' }, ev.title), ev.detail ? h('div', { class: 'tl-detail' }, ev.detail) : null));
    });
    if (!shown.length) list.append(h('div', { class: 'empty' }, 'No events for the selected types.'));
    summary.textContent = `${shown.length} of ${data.timeline.length} events \u00B7 window ${data.window.from.replace('T', ' ')} \u2192 ${data.window.to.replace('T', ' ')} UTC`;
  }

  const before = select([[15, '15 min'], [30, '30 min'], [60, '60 min'], [120, '2 h'], [240, '4 h']], 60);
  const after = select([[5, '5 min'], [15, '15 min'], [30, '30 min'], [60, '60 min']], 15);
  const apply = async () => {
    try { data = await get(`/investigations/${encodeURIComponent(ctx.caseId)}/timeline`, { before: before.value, after: after.value }); draw(); }
    catch (e) { toast(e.message, 'err'); }
  };
  const filters = h('div', { class: 'row' }, TYPES.map(([t, label]) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: true, onChange: (e) => { on[t] = e.target.checked; draw(); } }), label)));
  draw();
  return card('Timeline', h('div', { class: 'stack' },
    h('div', { class: 'row', style: { justifyContent: 'space-between' } }, filters,
      h('div', { class: 'row' }, h('span', { class: 'muted small' }, 'Before alert'), before, h('span', { class: 'muted small' }, 'After'), after, button('Apply', { class: 'sm', onClick: apply }))),
    summary, list), {});
}
