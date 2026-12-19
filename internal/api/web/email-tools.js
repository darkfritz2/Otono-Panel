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

// download saves text as a file, made in the browser.
const download = (name, text) => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(['\ufeff' + text], { type: 'text/csv;charset=utf-8' }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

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
  await Promise.all([
    slot(content, ui, 'Forward a whole domain', (el, again) => domainForward(el, ui, ctx, again)),
    slot(content, ui, 'Add from a CSV file', (el) => csvImport(el, ui, ctx)),
  ]);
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

// ---- Mailboxes and forwarders from a CSV file ------------------------------------------------
const CSV_KINDS = {
  mailboxes: {
    columns: 'address, password, size in MB',
    help: 'Leave the password empty and the panel makes one; you get those in a file once, right after. Leave the size empty for the size below.',
    example: (d) => `email,password,quota_mb\r\ninfo@${d},,500\r\nsales@${d},,\r\n`,
  },
  forwarders: {
    columns: 'address, destination',
    help: 'Each address forwards to one destination. For several people, make a mailing list.',
    example: (d) => `address,destination\r\ninfo@${d},someone@example.com\r\n`,
  },
};

async function csvImport(el, ui, ctx) {
  const { esc } = ui;
  if (!ctx.domains.length) return;
  el.innerHTML = card(
    'Add from a CSV file',
    `<p class="small muted">Add many mailboxes or forwarders at once from a spreadsheet, up to 500 lines. You see every line and its problem first; nothing is made until you press Create.</p>
    <div class="grid cols-3"><div class="field"><label for="csv-kind">What to add</label><select id="csv-kind"><option value="mailboxes">Mailboxes</option><option value="forwarders">Forwarders</option></select></div>
    <div class="field"><label for="csv-file">File</label><input id="csv-file" type="file" accept=".csv,.txt,text/csv,text/plain"></div>
    <div class="field" id="csv-quota-field"><label for="csv-quota">Size for lines without one (MB, 0 = no limit)</label><input id="csv-quota" type="number" min="0" value="500"></div></div>
    <div class="field"><label for="csv-text">Or paste the lines here</label><textarea id="csv-text" rows="5" class="mono" spellcheck="false" autocomplete="off"></textarea></div>
    <p class="small muted" id="csv-help"></p><div id="csv-out" aria-live="polite"></div>`,
    '<button class="btn sm" id="csv-example">Example file</button> <button class="btn sm primary" id="csv-preview">Check the lines</button>',
  );
  const kind = () => byId('csv-kind').value;
  const clear = () => (byId('csv-out').innerHTML = '');
  const help = () => {
    byId('csv-help').textContent = `Columns: ${CSV_KINDS[kind()].columns}. ${CSV_KINDS[kind()].help}`;
    byId('csv-quota-field').hidden = kind() !== 'mailboxes';
    clear();
  };
  help();
  byId('csv-kind').onchange = help;
  byId('csv-text').oninput = clear;
  byId('csv-quota').oninput = clear;
  byId('csv-file').onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 512 * 1024) return ui.toast('The file is larger than 512 KB');
    byId('csv-text').value = await file.text();
    clear();
  };
  byId('csv-example').onclick = () =>
    download(`${kind()}-example.csv`, CSV_KINDS[kind()].example(ctx.domains[0].domain));

  const send = (create) =>
    ui.api(
      `/api/mail/import/${kind()}`,
      j('POST', {
        accountId: ctx.accountId,
        csv: byId('csv-text').value,
        quotaMb: Number(byId('csv-quota').value || 0),
        create,
      }),
    );
  const show = (r, done) => {
    const boxes = kind() === 'mailboxes';
    const result = (x) => {
      if (x.error) return `<span class="badge danger">Problem</span> ${esc(x.error)}`;
      if (x.created) return '<span class="badge ok">Created</span>';
      return '<span class="badge ok">Ready</span>';
    };
    byId('csv-out').innerHTML =
      `<p class="small"><strong>${done ? `${r.created} created` : `${r.good} ready`}${r.bad ? `, ${r.bad} with a problem` : ''}.</strong>${done && r.items.some((x) => x.password) ? ' The new passwords are shown only now: save them.' : ''}</p>
      <div style="max-height:360px;overflow:auto">${table(
        esc,
        ['Line', 'Address', boxes ? 'Size' : 'Goes to', boxes ? 'Password' : '', 'Result'],
        r.items,
        (x) =>
          `<tr><td>${x.line}</td><td class="mono small">${esc(x.address)}</td><td class="small">${boxes ? (x.quotaMb ? `${x.quotaMb} MB` : 'no limit') : esc(x.destination || '')}</td><td class="small">${boxes && !x.error ? (x.generated ? 'made by the panel' : 'from the file') : ''}</td><td class="small">${result(x)}</td></tr>`,
        'No lines.',
      )}</div>
      ${!done && r.good ? `<p><button class="btn primary" id="csv-create">Create ${r.good}</button></p>` : ''}${done && r.items.some((x) => x.password) ? '<p><button class="btn primary" id="csv-passwords">Save the passwords</button></p>' : ''}`;
  };
  run(ui, 'csv-preview', async () => {
    if (!byId('csv-text').value.trim()) throw new Error('Choose a file or paste the lines first');
    show(await send(false), false);
    run(ui, 'csv-create', async () => {
      const r = await send(true);
      show(r, true);
      byId('csv-text').value = '';
      byId('csv-file').value = '';
      const made = r.items.filter((x) => x.password);
      const save = () =>
        download(
          'new-mailbox-passwords.csv',
          `email,password\r\n${made.map((x) => `${x.address},${x.password}`).join('\r\n')}\r\n`,
        );
      if (made.length) {
        byId('csv-passwords').onclick = save;
        save();
      }
      ui.toast(`${r.created} created`);
    });
  });
}
