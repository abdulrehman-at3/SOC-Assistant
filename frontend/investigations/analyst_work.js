// Analyst work (spec sections 23-28): findings, notes with edit history, recommended actions, verdict, status.
import { get, post, put } from '../assets/js/api.js';
import { isAdmin, state } from '../assets/js/shell.js';
import { button, card, chip, confirmBox, field, fmtTs, h, select, statusBadge, toast, verdictBadge } from '../assets/js/ui.js';

const ACTIONS = ['Monitor host', 'Isolate endpoint', 'Disable account', 'Reset password', 'Block IP', 'Block domain', 'Kill suspicious process',
  'Collect additional logs', 'Escalate to Tier-2', 'Escalate to Incident Response', 'Close as benign', 'Continue monitoring'];
const VERDICTS = [
  ['TRUE_POSITIVE', 'True Positive', 'Confirmed security issue'], ['FALSE_POSITIVE', 'False Positive', 'Detection was incorrect'],
  ['BENIGN', 'Benign', 'Activity was legitimate'], ['NEEDS_INVESTIGATION', 'Needs Investigation', 'More evidence required']];
const TRANSITION_LABEL = { ASSIGNED: 'Mark assigned', INVESTIGATING: 'Back to investigating', PENDING: 'Mark pending', ESCALATED: 'Escalate case', RESOLVED: 'Resolve', CLOSED: 'Close case' };

async function refresh(ctx) {
  const y = window.scrollY;
  await ctx.reload('work');
  window.scrollTo(0, y);
}
async function run(ctx, fn, message) {
  try { await fn(); toast(message, 'ok'); await refresh(ctx); } catch (e) { toast(e.message + (e.fields ? ' \u2014 ' + Object.values(e.fields).join('; ') : ''), 'err'); }
}

export function renderWork(ctx) {
  const { inv, caseId } = ctx;
  const can = inv.can_edit;
  const base = '/investigations/' + encodeURIComponent(caseId);
  const ro = (node) => { if (!can) node.querySelectorAll('input,textarea,button.vcard,button.act').forEach((el) => { el.disabled = true; }); return node; };

  // ---- findings ----
  const findings = h('textarea', { rows: 8, maxlength: 8000, placeholder: 'PowerShell was executed by WINWORD.EXE under employee01. The command contained an encoded payload and execution policy bypass\u2026' });
  findings.value = inv.findings || '';
  const findingsCard = card('Findings', h('div', { class: 'stack' }, findings,
    h('div', { class: 'row' }, button('Save findings', { class: 'primary sm', disabled: !can, onClick: () => run(ctx, () => put(base, { findings: findings.value }), 'Findings saved') }),
      h('span', { class: 'faint small' }, 'Formal conclusion of the investigation. Required (20+ characters) before a case can be resolved or closed.'))));

  // ---- verdict ----
  let chosen = inv.verdict;
  const note = h('input', { class: 'input', maxlength: 1000, placeholder: 'Optional justification for the verdict', value: inv.verdict_note || '' });
  const cards = VERDICTS.map(([v, label, desc]) => h('button', { type: 'button', class: 'vcard' + (inv.verdict === v ? ' sel' : ''), dataset: { v }, onClick: (e) => {
    chosen = v; cards.forEach((c) => c.classList.toggle('sel', c.dataset.v === v));
  } }, h('b', null, label), h('span', null, desc)));
  const verdictCard = card('Final verdict', h('div', { class: 'stack' },
    h('div', { class: 'callout' }, 'The verdict is always the analyst\u2019s decision \u2014 SOCAssist never selects it automatically.'),
    h('div', { class: 'verdicts' }, cards), note,
    h('div', { class: 'row' }, button('Set verdict', { class: 'primary sm', disabled: !can, onClick: async () => {
      if (!chosen) { toast('Choose one of the four verdicts first', 'err'); return; }
      run(ctx, () => post(base + '/verdict', { verdict: chosen, note: note.value }), 'Verdict recorded');
    } }), h('span', { class: 'faint small' }, 'Current: '), verdictBadge(inv.verdict))));

  // ---- recommended actions ----
  const boxes = ACTIONS.map((a) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: inv.recommended_actions.includes(a), dataset: { a } }), a));
  const actionNotes = h('textarea', { rows: 3, maxlength: 2000, placeholder: 'Add specifics or write your own action\u2026' });
  actionNotes.value = inv.action_notes || '';
  const actionsCard = card('Recommended action', h('div', { class: 'stack' }, h('div', { class: 'actions-grid' }, boxes), actionNotes,
    button('Save actions', { class: 'primary sm', disabled: !can, onClick: () => run(ctx, () => put(base, {
      recommended_actions: boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => i.dataset.a), action_notes: actionNotes.value }), 'Actions saved') })));

  // ---- status ----
  const statusBody = h('div', { class: 'stack' }, h('div', { class: 'row' }, h('span', { class: 'muted' }, 'Current status'), statusBadge(inv.status)),
    inv.allowed_transitions.length ? h('div', { class: 'row' }, inv.allowed_transitions.map((s) => button(TRANSITION_LABEL[s] || s, {
      class: ['RESOLVED', 'CLOSED', 'ESCALATED'].includes(s) ? 'primary sm' : 'sm',
      onClick: async () => {
        if (s === 'CLOSED' && !(await confirmBox('Close this case? Closed cases become read-only until an admin reopens them.', { confirmText: 'Close case' }))) return;
        run(ctx, () => put(base, { status: s }), `Status changed to ${s}`);
      } })))
      : h('span', { class: 'faint small' }, can ? 'No further transitions available.' : 'You cannot change this case.'),
    h('div', { class: 'faint small' }, 'Flow: NEW \u2192 ASSIGNED \u2192 INVESTIGATING \u2192 PENDING \u2192 ESCALATED \u2192 RESOLVED \u2192 CLOSED. Resolving requires a final verdict and findings.'));
  const reassign = h('div', { class: 'row' });
  if (isAdmin()) {
    get('/admin/analysts').then((r) => {
      const sel = select(r.items.filter((a) => a.active).map((a) => [a.id, `${a.full_name} (${a.username})`]), inv.analyst_id);
      reassign.append(h('span', { class: 'muted small' }, 'Reassign to'), sel, button('Reassign', { class: 'sm', onClick: () => run(ctx, () => put(base, { analyst_id: Number(sel.value) }), 'Case reassigned') }));
    }).catch(() => {});
  }
  const statusCard = card('Case status', h('div', { class: 'stack' }, statusBody, reassign));

  // ---- notes ----
  const noteBox = h('textarea', { rows: 3, maxlength: 4000, placeholder: 'e.g. User confirmed that they did not intentionally execute PowerShell.' });
  const list = inv.notes.length ? inv.notes.map((n) => noteItem(ctx, n, base, can)) : [h('div', { class: 'empty' }, 'No notes yet.')];
  const notesCard = card(`Analyst notes (${inv.notes.length})`, h('div', null, h('div', null, list),
    h('div', { class: 'stack', style: { padding: '12px 14px', borderTop: '1px solid var(--line)' } }, noteBox,
      h('div', null, button('Add note', { class: 'primary sm', disabled: !can, onClick: () => { if (!noteBox.value.trim()) { toast('Write a note first', 'err'); return; } run(ctx, () => post(base + '/notes', { note: noteBox.value }), 'Note added'); } })))), { flush: true });

  return ro(h('div', { class: 'grid g2' }, h('div', { class: 'stack' }, statusCard, verdictCard, actionsCard), h('div', { class: 'stack' }, findingsCard, notesCard)));
}

function noteItem(ctx, n, base, can) {
  const me = state.user;
  const mine = n.analyst_id === me.id || isAdmin();
  const body = h('p', null, n.note);
  const hist = h('div', { class: 'stack', style: { display: 'none', gap: '4px', marginTop: '6px' } },
    n.history.map((x) => h('div', { class: 'faint small' }, `Earlier version (${fmtTs(x.edited_at)} by ${x.editor_name || '?'}): `, x.previous_text)));
  const wrap = h('div', { class: 'note' }, h('div', { class: 'meta' }, h('b', null, n.author_name), fmtTs(n.created_at),
    n.edited ? h('a', { href: '#', onClick: (e) => { e.preventDefault(); hist.style.display = hist.style.display === 'none' ? 'flex' : 'none'; } }, `edited ${n.history.length}\u00D7`) : null,
    can && mine ? h('a', { href: '#', style: { marginLeft: 'auto' }, onClick: (e) => {
      e.preventDefault();
      const ta = h('textarea', { rows: 3, maxlength: 4000 }); ta.value = n.note;
      body.replaceWith(h('div', { class: 'stack', style: { marginTop: '6px' } }, ta, h('div', { class: 'row' },
        button('Save', { class: 'primary sm', onClick: () => run(ctx, () => put(`${base}/notes/${n.id}`, { note: ta.value }), 'Note updated') }), button('Cancel', { class: 'sm', onClick: () => ctx.reload('work') }))));
    } }, 'Edit') : null), body, hist);
  return wrap;
}

void chip; void field;
