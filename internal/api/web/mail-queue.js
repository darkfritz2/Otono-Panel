// Email › Mail queues (docs/EMAIL_SUITE.md): choose queued mail in the box on top, then view, deliver
// or delete it, one message or many. Senders, subjects and texts come from mail, also hostile mail:
// every value goes through esc().

const post = (ui, body) => ui.api('/api/mail/queue', { method: 'POST', body: JSON.stringify(body) });
const QUEUES = {
  deferred: ['Deferred', 'delivery failed for now; Postfix tries again'],
  active: ['Active', 'being delivered at this moment'],
  incoming: ['Incoming', 'just arrived, not looked at yet'],
  hold: ['On hold', 'waits until it is released'],
  maildrop: ['Maildrop', 'handed over by a program on this server'],
};
const KINDS = [
  ['', 'All emails', 'every queued message'],
  ['incoming', 'Incoming emails', 'to a mailbox or forwarder on this server'],
  ['outgoing', 'Outgoing emails', 'to other servers, forwarded mail too'],
  ['bounces', 'Bounce emails', 'delivery reports without a sender'],
];
const UNITS = { minutes: 1, hours: 60, days: 1440 };
const DONE = {
  deliver: 'Delivery started',
  delete: 'Deleted',
  hold: 'On hold',
  release: 'Released',
  requeue: 'Queued anew',
};

// The question before an action on every email found, or on the whole queue.
const ASK = {
  deliver: (n) => `Deliver all ${n} emails found?`,
  delete: (n) => `Delete all ${n} emails found? They cannot be recovered.`,
  hold: (n) => `Hold all ${n} emails found?`,
  release: (n) => `Release all ${n} emails found?`,
  requeue: (n) => `Requeue all ${n} emails found?`,
};
const ASK_EVERY = {
  deliver: (n) => `Deliver EVERY email in the queue (${n})?`,
  delete: (n) => `Delete EVERY email in the queue (${n})? They cannot be recovered.`,
  hold: (n) => `Hold EVERY email in the queue (${n})?`,
  release: (n) => `Release EVERY email in the queue (${n})?`,
  requeue: (n) => `Requeue EVERY email in the queue (${n})?`,
};

const size = (n) =>
  n < 1024 ? `${n} B` : n < 1048576 ? `${Math.round(n / 1024)} KB` : `${(n / 1048576).toFixed(1)} MB`;
const age = (arrival) => {
  const m = Math.max(0, Math.round((Date.now() - new Date(arrival)) / 60000));
  return m < 60 ? `${m} min` : m < 2880 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${Math.floor(m / 1440)} days`;
};

export async function mailQueue(content, ui) {
  const { esc } = ui;
  // The choice lives in the page address, so a refresh, a bookmark or Back keeps it.
  const p = new URLSearchParams(location.search);
  const one = (key, allowed, other = '') => (allowed.includes(p.get(key)) ? p.get(key) : other);
  const nobody = p.get('sender') === '<>'; // an old bookmark for bounces
  const f = {
    queue: one('queue', Object.keys(QUEUES)),
    kind: one(
      'kind',
      KINDS.map(([k]) => k),
      nobody ? 'bounces' : '',
    ),
    account: (p.get('account') || '').match(/^\d{1,10}$/)?.[0] || '',
    older: (p.get('older') || p.get('olderHours') || '').match(/^\d{1,5}$/)?.[0] || '',
    unit: one('unit', Object.keys(UNITS), 'hours'),
    not: p.get('not') === '1' ? '1' : '',
    match: one('match', ['contain', 'begin', 'end', 'equal'], 'contain'),
    field: one('field', ['from', 'to', 'subject', 'id'], 'from'),
    text: p.get('text') || '',
    sender: nobody ? '' : p.get('sender') || '',
    recipient: p.get('recipient') || '',
    subjects: p.get('subjects') === '1' ? '1' : '',
  };
  const filter = {
    queue: f.queue,
    direction: f.kind === 'bounces' ? '' : f.kind,
    bounces: f.kind === 'bounces',
    account: Number(f.account) || 0,
    olderMinutes: (Number(f.older) || 0) * UNITS[f.unit],
    sender: f.sender,
    recipient: f.recipient,
    ...(f.text ? { field: f.field, match: f.match, text: f.text, not: !!f.not } : {}),
  };
  const everything = !Object.values(filter).some(Boolean);
  const query = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...filter, subjects: !!f.subjects })) if (v) query.set(k, v === true ? '1' : v);

  const accounts = await ui.api('/api/accounts');
  let data = { entries: [], byQueue: {}, count: 0 };
  let failed = '';
  try {
    data = await ui.api(`/api/mail/queue?${query}`);
  } catch (e) {
    failed = e.message;
  }
  const { entries } = data;
  const total = Object.values(data.byQueue).reduce((a, b) => a + b, 0);

  const radio = (name, value, label, note) =>
    `<label style="display:block;padding:5px 0"><input type="radio" name="${name}" value="${value}" ${f[name] === value ? 'checked' : ''}> ${label} <span class="small muted">${note}</span></label>`;
  const select = (name, options, label) =>
    `<select name="${name}" aria-label="${label}" style="width:auto">${options.map(([v, l]) => `<option value="${esc(v)}" ${f[name] === String(v) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
  const line = (html) =>
    `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:6px 0">${html}</div>`;
  const top = (title, list) =>
    `<div><h3 class="small">${title}</h3><p class="small">${(list || []).map((x) => `${esc(x.name)} <span class="muted">${x.count}</span>`).join('<br>') || '<span class="muted">none</span>'}</p></div>`;
  const narrowed = [f.sender && `sender contains “${f.sender}”`, f.recipient && `recipient contains “${f.recipient}”`];

  content.innerHTML = `${ui.head('Mail queues', 'Mail that Postfix has accepted and not delivered yet: find it, read it, try it again or delete it.')}
    ${data.software ? `<div class="alert">${esc(data.software)}</div>` : ''}
    <div class="card"><h2>Queue queries</h2><form id="mq-form">
      <div class="grid cols-2">
        <fieldset style="border:0;padding:0;margin:0"><legend class="small muted">Queue</legend>
          ${radio('queue', '', 'All queues', failed ? '' : `${total} emails`)}
          ${Object.entries(QUEUES)
            .filter(([k]) => k !== 'maildrop' || data.byQueue[k] || f.queue === k)
            .map(([k, [l, note]]) =>
              radio(
                'queue',
                k,
                l,
                `${failed ? '' : `${data.byQueue[k] || 0} emails · `}${k === 'hold' && data.scanner ? 'waiting for MailScanner' : note}`,
              ),
            )
            .join('')}
        </fieldset>
        <fieldset style="border:0;padding:0;margin:0"><legend class="small muted">Emails</legend>${KINDS.map(([k, l, note]) => radio('kind', k, l, note)).join('')}</fieldset>
      </div>
      ${line(
        `<label for="mq-older">Emails older than</label> <input id="mq-older" name="older" type="number" min="0" max="99999" value="${esc(f.older)}" style="width:90px"> ${select(
          'unit',
          Object.keys(UNITS).map((u) => [u, u]),
          'Unit of the age',
        )}`,
      )}
      ${line(
        `<span>Emails whose</span> ${select(
          'field',
          [
            ['from', 'sender'],
            ['to', 'recipient'],
            ['subject', 'subject'],
            ['id', 'email ID'],
          ],
          'Part of the email',
        )} ${select(
          'not',
          [
            ['', 'does'],
            ['1', 'does not'],
          ],
          'Does or does not',
        )} ${select(
          'match',
          [
            ['contain', 'contain'],
            ['begin', 'begin with'],
            ['end', 'end with'],
            ['equal', 'equal'],
          ],
          'How to compare',
        )} <input name="text" value="${esc(f.text)}" maxlength="300" aria-label="Text to look for" style="flex:1;min-width:180px">`,
      )}
      ${line(`<label for="mq-account">Emails sent by the account</label> <input id="mq-account-q" placeholder="Search" aria-label="Search accounts" style="width:120px"> <select name="account" id="mq-account" style="width:auto"><option value="">any</option>${(accounts.items || []).map((a) => `<option value="${a.id}" ${String(a.id) === f.account ? 'selected' : ''}>${esc(a.domain)} (${esc(a.username)})</option>`).join('')}</select>`)}
      ${line(`<label><input type="checkbox" name="subjects" value="1" ${f.subjects ? 'checked' : ''}> Show the subjects <span class="small muted">opens every email listed, which takes longer</span></label>`)}
      ${narrowed.some(Boolean) ? `<p class="small">Also: ${esc(narrowed.filter(Boolean).join(', '))}. <a href="/mailqueue">Clear</a></p><input type="hidden" name="sender" value="${esc(f.sender)}"><input type="hidden" name="recipient" value="${esc(f.recipient)}">` : ''}
      <button class="btn primary">View emails</button> <button type="button" class="btn danger" id="mq-delete-all" ${data.count ? '' : 'disabled'}>Delete these ${data.count} emails</button>
    </form></div>

    <div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:center"><h2>Emails</h2><span class="small muted" ${failed ? 'hidden' : ''}>${data.count} found${data.count > entries.length ? `, the first ${entries.length} shown` : ''}</span></div>
      ${failed ? `<div class="alert" role="alert">${esc(failed)}</div>` : ''}
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px"><select id="mq-scope" aria-label="Which emails" style="width:auto"><option value="selected">Selected emails</option><option value="bulk">All ${data.count} found</option></select>
        <button class="btn sm" data-mq-op="deliver">Deliver now</button><button class="btn sm" data-mq-op="hold" ${data.scanner ? 'disabled' : ''}>Hold</button><button class="btn sm" data-mq-op="release" ${data.scanner ? 'disabled' : ''}>Release</button><button class="btn sm" data-mq-op="requeue" title="Look up the routes and rewrites again">Requeue</button><button class="btn sm danger" data-mq-op="delete">Delete</button>
        <span class="small muted" id="mq-count" aria-live="polite">0 selected</span>${data.scanner ? '<span class="small muted">MailScanner uses the hold queue, so mail cannot be held or released here.</span>' : ''}</div>
      <div class="table-wrap"><table><thead><tr><th><input type="checkbox" id="mq-all" aria-label="Select every email shown"></th><th>Email ID</th><th>Queue</th><th>Age</th><th>Size</th><th>From</th><th>To</th>${f.subjects ? '<th>Subject</th>' : ''}<th>Last answer</th></tr></thead><tbody>${
        entries
          .map(
            (m, i) =>
              `<tr><td><input type="checkbox" data-mq-pick="${i}" aria-label="Select ${esc(m.id)}"></td><td><button class="btn sm mono" data-mq-view="${esc(m.id)}">${esc(m.id)}</button></td><td class="small">${esc((QUEUES[m.queue] || [m.queue])[0])}</td><td class="small" title="${esc(new Date(m.arrival).toLocaleString())}" style="white-space:nowrap">${esc(age(m.arrival))}</td><td class="small" style="white-space:nowrap">${esc(size(Number(m.size)))}</td><td class="small" style="overflow-wrap:anywhere">${esc(m.sender)}</td><td class="small" style="overflow-wrap:anywhere">${m.recipients.slice(0, 5).map(esc).join('<br>')}${m.recipients.length > 5 ? `<br><span class="muted" data-i18n>and ${m.recipients.length - 5} more</span>` : ''}</td>${f.subjects ? `<td class="small" style="overflow-wrap:anywhere">${esc(m.subject || '')}</td>` : ''}<td class="small muted" style="overflow-wrap:anywhere">${esc(m.reason)}</td></tr>`,
          )
          .join('') ||
        `<tr><td colspan="9" class="muted">${failed ? 'Not listed.' : total ? 'No queued email matches.' : 'The queue is empty.'}</td></tr>`
      }</tbody></table></div><div id="mq-view"></div></div>

    <div class="grid cols-2" style="margin-top:14px">
      <div class="card"><h2>Search the delivery log</h2><p class="small muted">Every email Postfix handled, also those already delivered or refused.</p><form id="mq-log" style="display:flex;gap:8px"><input name="q" required placeholder="Address, domain or email ID" aria-label="Search the delivery log" style="flex:1"><button class="btn">Search</button></form></div>
      <div class="card"><h2>Queue run</h2><p class="small muted">Tries every deferred email again now, whatever its next planned try. A run on a big queue takes a while: do not start several.</p><button class="btn" id="mq-flush">Deliver all now</button></div>
    </div>
    ${total ? `<div class="card" style="margin-top:14px"><h2>What fills the queue</h2><div class="grid cols-2">${top('Senders', data.topSenders)}${top('Recipient domains', data.topDomains)}</div></div>` : ''}`;

  const byId = (id) => document.getElementById(id);
  const run = async (button, work) => {
    button.disabled = true;
    try {
      await work();
    } catch (e) {
      ui.toast(e.message);
      button.disabled = false;
    }
  };
  const act = (button, body) =>
    run(button, async () => {
      const r = await post(ui, body);
      ui.toast(`${DONE[body.op]} · ${r.count} email(s)`);
      ui.renderPage();
    });
  const bulk = (button, op) => {
    if (!data.count) return ui.toast('No email matches');
    if (!confirm((everything ? ASK_EVERY : ASK)[op](data.count))) return;
    act(button, { action: 'bulk', op, ...filter, all: everything && op === 'delete' });
  };
  const picked = () => [...content.querySelectorAll('[data-mq-pick]:checked')].map((c) => entries[c.dataset.mqPick]);
  const count = () => (byId('mq-count').textContent = `${picked().length} selected`);

  ui.selectSearch('mq-account-q', 'mq-account', (v) => (byId('mq-account').value = v));
  byId('mq-form').onsubmit = (e) => {
    e.preventDefault();
    const next = new URLSearchParams();
    const values = Object.fromEntries(new FormData(e.target));
    if (!values.older || values.older === '0') delete values.unit;
    if (!values.text.trim()) for (const k of ['field', 'not', 'match', 'text']) delete values[k];
    for (const [k, v] of Object.entries(values)) if (v.trim() && v !== '0') next.set(k, v.trim());
    const address = `/mailqueue${next.size ? `?${next}` : ''}`;
    if (address === location.pathname + location.search) ui.renderPage();
    else ui.navigate(address);
  };
  byId('mq-delete-all').onclick = (e) => bulk(e.target, 'delete');
  byId('mq-all').onchange = (e) => {
    content.querySelectorAll('[data-mq-pick]').forEach((c) => (c.checked = e.target.checked));
    count();
  };
  content.querySelectorAll('[data-mq-pick]').forEach((c) => (c.onchange = count));
  content.querySelectorAll('[data-mq-op]').forEach((b) => {
    b.onclick = () => {
      const op = b.dataset.mqOp;
      if (byId('mq-scope').value === 'bulk') return bulk(b, op);
      const list = picked();
      if (!list.length) return ui.toast('Select emails first');
      if (op === 'delete' && !confirm(`Delete ${list.length} selected email(s)? They cannot be recovered.`)) return;
      act(b, { action: 'selected', op, selected: list.map(({ id, arrival }) => ({ id, arrival })) });
    };
  });
  byId('mq-log').onsubmit = (e) => {
    e.preventDefault();
    Object.assign(ui.state, { trackQuery: new FormData(e.target).get('q').trim(), trackStatus: '' });
    ui.navigate('/mailtracking');
  };
  byId('mq-flush').onclick = (e) =>
    run(e.target, async () => {
      await post(ui, { action: 'flush' });
      ui.toast('Queue run started');
      ui.renderSoon(3000);
    });

  const pre = (text) =>
    `<pre class="mono small" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto">${esc(text)}</pre>`;
  content.querySelectorAll('[data-mq-view]').forEach((b) => {
    b.onclick = () =>
      run(b, async () => {
        const r = await ui.api(`/api/mail/queue?${new URLSearchParams({ id: b.dataset.mqView })}`);
        const m = r.message;
        const files = r.view.attachments || [];
        byId('mq-view').innerHTML =
          `<section aria-label="Email ${esc(m.id)}" tabindex="-1" style="border-top:1px solid var(--line);margin-top:14px;padding-top:14px">
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between"><h3>Email <span class="mono">${esc(m.id)}</span></h3><div style="display:flex;gap:6px"><button class="btn sm" id="mq-one-deliver" ${m.queue === 'deferred' ? '' : 'disabled title="Only deferred email can be tried again"'}>Deliver email</button><button class="btn sm danger" id="mq-one-delete">Delete email</button><button class="btn sm" id="mq-close">Close</button></div></div>
          <p class="small muted">Shown as plain text; nothing in it is loaded.${r.cut ? ' Only the first 1 MB was read.' : ''}</p>
          ${files.length ? `<p class="small"><strong>Attachments:</strong> ${files.map((a) => `${esc(a.name || 'no name')} <span class="muted">${esc(a.type)}, ${esc(size(Number(a.size)))}</span>`).join(', ')}</p>` : ''}
          <h4 class="small">Headers</h4>${pre(r.view.headers)}<h4 class="small">Text</h4>${pre(r.view.text || 'No text part')}
          <h4 class="small">Delivery log</h4>${pre(r.log.join('\n') || 'The current mail log has no line about it.')}
          <details><summary class="small">Envelope (who handed it over)</summary>${pre(r.envelope)}</details></section>`;
        b.disabled = false;
        byId('mq-view').firstElementChild.focus();
        const only = [{ id: m.id, arrival: m.arrival }];
        byId('mq-one-deliver').onclick = (e) => act(e.target, { action: 'selected', op: 'deliver', selected: only });
        byId('mq-one-delete').onclick = (e) =>
          confirm('Delete this email? It cannot be recovered.') &&
          act(e.target, { action: 'selected', op: 'delete', selected: only });
        byId('mq-close').onclick = () => {
          byId('mq-view').innerHTML = '';
          b.focus();
        };
      });
  });
}
