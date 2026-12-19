// Email tools (docs/EMAIL_TOOLS.md): cards added to the Email tools page. Loaded by
// pages-extra.js on first use. Every value is escaped.

const j = (method, body) => ({ method, body: JSON.stringify(body) });
const byId = (id) => document.getElementById(id);

// card: title, body and actions are markup from the caller.
const card = (title, body, actions = '') =>
  `<div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><h2>${title}</h2><div>${actions}</div></div>${body}</div>`;
// table: column names and the empty text are escaped here; render(item) escapes its own values.
const table = (esc, cols, list, render, empty) =>
  `<div class="table-wrap"><table><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${list.map(render).join('') || `<tr><td colspan="${cols.length}" class="muted">${esc(empty)}</td></tr>`}</tbody></table></div>`;
const options = (esc, list, value, label, selected) =>
  list
    .map((x) => `<option value="${esc(x[value])}" ${x[value] === selected ? 'selected' : ''}>${esc(x[label])}</option>`)
    .join('');

// slot: a place on the page for one card, so a slow or failing card never holds up the others.
async function slot(content, ui, title, draw) {
  const el = document.createElement('div');
  content.append(el);
  const render = async () => {
    try {
      await draw(el, render);
    } catch (e) {
      el.innerHTML = card(ui.esc(title), `<p class="small muted">${ui.esc(e.message)}</p>`);
    }
  };
  await render();
}

// run: a button's work; the button is off meanwhile and an error shows as a message.
const run = (ui, id, fn) => {
  const el = byId(id);
  if (!el) return;
  el.onclick = async () => {
    el.disabled = true;
    try {
      await fn();
    } catch (e) {
      ui.toast(e.message);
    } finally {
      el.disabled = false;
    }
  };
};

// emailTools adds the cards. ctx: accountId (0 = the signed-in account), domains and mailboxes.
export async function emailTools(content, ui, ctx) {
  await Promise.all([slot(content, ui, 'Forward a whole domain', (el, again) => domainForward(el, ui, ctx, again))]);
}

// ---- Forward a whole domain ------------------------------------------------------------------
async function domainForward(el, ui, ctx, again) {
  const { esc } = ui;
  const ids = new Set(ctx.domains.map((d) => d.id));
  const items = (await ui.api('/api/mail/domain-forwards')).items.filter((d) => ids.has(d.id));
  el.innerHTML = card(
    'Forward a whole domain',
    `<p class="small muted">Mail to any address of one domain goes to the same name on another of your domains: info@one.example goes to info@two.example.</p>
    <p class="small">Who gets a message, in this order:</p>
    <ol class="small"><li>a mailbox, mailing list or forwarder with exactly that address on the first domain;</li><li>the same name on the other domain, if it exists there;</li><li>the default address (catch-all) of the first domain, or else that of the other domain;</li><li>nobody: the sender is told at once that the address does not exist.</li></ol>
    ${
      items.length > 1
        ? `<div class="grid cols-3"><div class="field"><label for="df-from">Mail for</label><select id="df-from">${options(esc, items, 'id', 'domain')}</select></div><div class="field"><label for="df-to">Goes to</label><select id="df-to"></select></div><div class="field"><label>&nbsp;</label><button class="btn primary" id="df-save">Save</button></div></div>`
        : '<p class="small muted">You need two mail domains for this.</p>'
    }
    ${table(
      esc,
      ['Mail for', 'Goes to', ''],
      items.filter((d) => d.target),
      (d) =>
        `<tr><td class="mono small">@${esc(d.domain)}</td><td class="mono small">@${esc(d.target)}</td><td><button class="btn sm danger" data-df-del="${d.id}">Remove</button></td></tr>`,
      'No domain is forwarded.',
    )}`,
  );
  const save = async (id, target) => {
    await ui.api(`/api/mail/domains/${id}/forward`, j('PUT', { target }));
    ui.toast(target ? 'Domain forwarded' : 'Forward removed');
    await again();
  };
  el.querySelectorAll('[data-df-del]').forEach((b) => {
    b.onclick = () => save(b.dataset.dfDel, '').catch((e) => ui.toast(e.message));
  });
  if (items.length < 2) return;
  const fill = () => {
    const from = items.find((d) => String(d.id) === byId('df-from').value);
    const to = items.filter((d) => d.id !== from.id && d.accountId === from.accountId && d.routing === 'local');
    byId('df-to').innerHTML =
      options(esc, to, 'domain', 'domain', from.target) || '<option value="">No other domain</option>';
  };
  fill();
  byId('df-from').onchange = fill;
  run(ui, 'df-save', async () => {
    if (!byId('df-to').value) throw new Error('Choose the other domain');
    await save(byId('df-from').value, byId('df-to').value);
  });
}
