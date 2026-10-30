// Analyst evidence panel (spec section 22) + evidence graph (section 40).
import { del, post } from '../assets/js/api.js';
import { evidenceGraph } from '../assets/js/graph.js';
import { button, card, chip, field, fmtTs, h, select, SEVERITIES, sevBadge, table, toast } from '../assets/js/ui.js';

const TYPES = ['Manual', 'Process', 'Authentication', 'Network', 'Correlation', 'Threat Intelligence', 'Context'];

async function act(ctx, fn, message) {
  try { await fn(); toast(message, 'ok'); const y = window.scrollY; await ctx.reload('evidence'); window.scrollTo(0, y); }
  catch (e) { toast(e.message + (e.fields ? ' \u2014 ' + Object.values(e.fields).join('; ') : ''), 'err'); }
}

export function renderEvidence(ctx) {
  const { inv, ws, caseId } = ctx;
  const can = inv.can_edit;
  const base = '/investigations/' + encodeURIComponent(caseId);

  // ---- candidate indicators from the correlation engine ----
  const rows = ws.indicators.map((i) => {
    const box = h('input', { type: 'checkbox', checked: i.selected, disabled: i.selected || !can, dataset: { key: i.key }, 'aria-label': 'Select ' + i.title });
    return { i, box, el: h('label', { class: 'ind' + (i.kind === 'context' ? ' ctx' : ''), style: { cursor: can && !i.selected ? 'pointer' : 'default' } }, box,
      h('div', null, h('span', { class: 't' }, (i.kind === 'context' ? 'Mitigating: ' : '') + i.title), ' ', i.selected ? h('span', { class: 'badge sev-low' }, 'ADDED') : null),
      sevBadge(i.kind === 'context' ? 'LOW' : i.severity), h('div', { class: 'd' }, i.description)) };
  });
  const addBtn = button('Add selected evidence', { class: 'primary sm', disabled: !can, onClick: () => {
    const keys = rows.filter((r) => r.box.checked && !r.i.selected).map((r) => r.i.key);
    if (!keys.length) { toast('Tick at least one new indicator first', 'err'); return; }
    act(ctx, () => post(base + '/evidence', { indicator_keys: keys }), `${keys.length} evidence item(s) added`);
  } });
  const selectAll = button('Select all new', { class: 'sm', disabled: !can, onClick: () => rows.forEach((r) => { if (!r.box.disabled) r.box.checked = true; }) });

  // ---- evidence already in the case ----
  const added = table({
    columns: [{ label: 'Type', render: (e) => chip(e.evidence_type) }, { label: 'Severity', render: (e) => (e.severity ? sevBadge(e.severity) : null) }, { label: 'Evidence', key: 'description' },
      { label: 'Source', key: 'source' }, { label: 'Time', cls: 'mono small nowrap', render: (e) => fmtTs(e.timestamp) }, { label: 'Added by', key: 'added_by_name' },
      { label: '', render: (e) => (can ? button('Remove', { class: 'sm danger', onClick: () => act(ctx, () => del(`${base}/evidence/${e.id}`), 'Evidence removed') }) : null) }],
    rows: inv.evidence, empty: 'No evidence selected yet. Tick indicators above and add them to the investigation record.' });

  // ---- manual evidence ----
  const type = select(TYPES, 'Manual'), sev = select([['', 'No severity'], ...SEVERITIES], ''), desc = h('input', { class: 'input', placeholder: 'e.g. User confirmed they did not run PowerShell', maxlength: 1000 }), src = h('input', { class: 'input', placeholder: 'e.g. Phone call with user' });
  const manual = h('div', { class: 'grid g4', style: { alignItems: 'end' } }, field('Type', type), field('Severity', sev), field('Description', desc), field('Source', src),
    button('Add manual evidence', { class: 'sm', disabled: !can, onClick: () => { if (desc.value.trim().length < 3) { toast('Describe the evidence first', 'err'); return; }
      act(ctx, () => post(base + '/evidence', { evidence_type: type.value, severity: sev.value || null, description: desc.value, source: src.value }), 'Evidence added'); } }));

  return h('div', { class: 'stack' },
    card('Evidence panel \u2014 select what supports your conclusion', h('div', null, rows.map((r) => r.el)), { flush: true, actions: h('div', { class: 'row' }, selectAll, addBtn) }),
    card(`Evidence in this investigation (${inv.evidence.length})`, added, { flush: true }),
    card('Add your own evidence', manual),
    card('Evidence graph', h('div', { class: 'stack' }, evidenceGraph(ws.graph),
      h('div', { class: 'faint small' }, 'Alert at the centre; users, hosts and IPs it involves; the process chain below; external destinations on the right. Red outlines mark suspicious or malicious entities.'))));
}
