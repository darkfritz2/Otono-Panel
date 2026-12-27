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
    slot(content, ui, 'Mail archive', (el, again) => archive(el, ui, ctx, again)),
    slot(content, ui, 'Shared calendars', (el) => calendars(el, ui, ctx)),
    slot(content, ui, 'Repair mailboxes', (el) => repair(el, ui, ctx)),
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
          `<tr><td>${x.line}</td><td class="mono small">${esc(x.address)}</td><td class="small">${boxes ? (x.quotaMb ? `${x.quotaMb} MB` : 'no limit') : esc(x.destination || '')}</td><td class="small" data-i18n>${boxes && !x.error ? (x.generated ? 'made by the panel' : 'from the file') : ''}</td><td class="small">${result(x)}</td></tr>`,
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

// ---- Mail archive per domain -----------------------------------------------------------------
async function archive(el, ui, ctx, again) {
  const { esc } = ui;
  const ids = new Set(ctx.domains.map((d) => d.id));
  const items = (await ui.api('/api/mail/archives')).items.filter((d) => ids.has(d.id));
  const kinds = (a) =>
    [a.incoming && 'incoming', a.outgoing && 'outgoing', a.internal && 'internal'].filter(Boolean).join(', ');
  el.innerHTML = card(
    'Mail archive',
    `<p class="small muted">Keeps a copy of a domain's mail in a mailbox of its own, which you open like any other. The copies count in your disk space and are deleted after the number of days you choose. If the archive is full, new copies are left out; your mail itself always arrives.</p>${table(
      esc,
      ['Domain', 'Copies', 'Kept', 'Size', ''],
      items,
      (d) => {
        const a = d.archive;
        const state = !a
          ? '<span class="muted">off</span>'
          : `${esc(kinds(a) || 'none, old copies stay until they expire')}${a.status === 'active' ? '' : ` ${ui.badge(a.status)}`}${a.problem ? `<div class="small"><span class="badge warn">Problem</span> ${esc(a.problem)}</div>` : ''}`;
        return `<tr><td class="mono small">${esc(d.domain)}</td><td class="small">${state}</td><td class="small">${a ? `${a.days} days` : ''}</td><td class="small" data-i18n>${a ? (a.quotaMb ? `${a.quotaMb} MB` : 'no limit') : ''}</td><td style="white-space:nowrap"><button class="btn sm" data-ar-set="${d.id}">${a ? 'Change' : 'Turn on'}</button>${a && a.status === 'active' ? ` <button class="btn sm primary" data-ar-open="${a.mailboxId}">Open</button>` : ''}${a ? ` <button class="btn sm danger" data-ar-del="${a.mailboxId}" data-email="${esc(a.email)}">Delete</button>` : ''}</td></tr>`;
      },
      'No mail domains.',
    )}`,
  );
  const tick = (name, label, on) =>
    `<label class="small" style="display:block;margin:6px 0"><input type="checkbox" name="${name}" ${on ? 'checked' : ''}> ${label}</label>`;
  el.querySelectorAll('[data-ar-set]').forEach((b) => {
    const d = items.find((x) => String(x.id) === b.dataset.arSet);
    const a = d.archive || { incoming: true, outgoing: true, internal: true, days: 365 };
    b.onclick = () =>
      ui.openModal(
        'Mail archive',
        d.domain,
        tick('incoming', 'Mail that comes in from elsewhere', a.incoming) +
          tick('outgoing', 'Mail sent to other domains', a.outgoing) +
          tick('internal', 'Mail between mailboxes of this domain', a.internal) +
          ui.field('days', 'Keep the copies for (days)', a.days, 'number') +
          (d.archive
            ? '<p class="small muted">Change the size with the Quota button of the archive mailbox on the Email accounts page.</p>'
            : ui.field('quotaMb', 'Size of the archive (MB)', 1000, 'number')),
        async (v) => {
          const put = (useExisting) =>
            ui.api(
              `/api/mail/domains/${d.id}/archive`,
              j('PUT', {
                incoming: !!v.incoming,
                outgoing: !!v.outgoing,
                internal: !!v.internal,
                days: Number(v.days),
                quotaMb: Number(v.quotaMb || 0),
                useExisting,
              }),
            );
          try {
            await put(false);
          } catch (e) {
            if (e.code !== 'mailbox_exists') throw e;
            const ask = `The mailbox mail-archive@${d.domain} exists already. As the archive it no longer takes mail, and messages older than ${Number(v.days)} days in its folders Incoming, Outgoing and Internal are deleted. Use it?`;
            if (!confirm(ask)) return;
            await put(true);
          }
          ui.toast('Archive saved');
          await again();
        },
      );
  });
  el.querySelectorAll('[data-ar-open]').forEach((b) => {
    b.onclick = async () => {
      const tab = window.open('', '_blank'); // on the click itself, so popup blockers allow it
      try {
        const r = await ui.api(`/api/mail/mailboxes/${b.dataset.arOpen}/webmail`, { method: 'POST' });
        if (tab) {
          tab.opener = null;
          tab.location = r.url;
        } else location.href = r.url;
      } catch (e) {
        if (tab) tab.close();
        ui.toast(e.message);
      }
    };
  });
  el.querySelectorAll('[data-ar-del]').forEach((b) => {
    b.onclick = async () => {
      if (!confirm(`Delete the archive ${b.dataset.email} with every copy in it? This cannot be undone.`)) return;
      try {
        await ui.api(`/api/mail/mailboxes/${b.dataset.arDel}`, { method: 'DELETE' });
        ui.toast('Archive deletion queued');
        await again();
      } catch (e) {
        ui.toast(e.message);
      }
    };
  });
}

// mailServerTools adds the cards of the administrator's Mail server settings page.
export async function mailServerTools(content, ui) {
  await slot(content, ui, 'Mail by country', (el, again) => countryFilter(el, ui, again));
}

// ---- Mail by country -------------------------------------------------------------------------
// ISO 3166 codes; the browser knows the names.
const countryCodes =
  'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW'.split(
    ' ',
  );
async function countryFilter(el, ui, again) {
  const { esc } = ui;
  const d = await ui.api('/api/mail/country-filter');
  const names = new Intl.DisplayNames(['en'], { type: 'region' });
  const name = (code) => names.of(code) || code;
  const all = countryCodes.map((code) => ({ code, name: name(code) })).sort((a, b) => a.name.localeCompare(b.name));
  const chosen = new Map([...d.refuse.map((c) => [c, 'refuse']), ...d.junk.map((c) => [c, 'junk'])]);
  el.innerHTML = card(
    'Mail by country',
    `<p class="small muted">Refuses mail from other mail servers in the countries you choose, or files it in the Junk folder. This applies to every domain on this server. People who sign in to send, this server's own programs and mail to postmaster@ are never checked. When the country of an address is not known, the mail is accepted.</p>
    <p class="small">What counts is where the sending mail server stands, not the person: mail from Gmail or Outlook mostly comes from the United States or Europe.</p>
    ${d.database ? `<p class="small muted">Country database of ${esc(d.databaseDate || 'unknown date')} (IP geolocation by DB-IP).</p>` : '<p class="small"><span class="badge warn">Not working</span> The country database is not on this server, so no mail is checked. Download it on the GeoIP page first.</p>'}
    <div class="grid cols-3"><div class="field"><label for="cf-q">Find a country</label><input id="cf-q" placeholder="Type a name"></div><div class="field"><label for="cf-code">Country</label><select id="cf-code">${all.map((c) => `<option value="${c.code}">${esc(c.name)} (${c.code})</option>`).join('')}</select></div><div class="field"><label for="cf-act">Its mail is</label><select id="cf-act"><option value="refuse">refused</option><option value="junk">filed in Junk</option></select></div></div>
    <button class="btn sm" id="cf-add">Add country</button>
    <div id="cf-list" style="margin-top:10px"></div>
    <div class="field" style="margin-top:10px"><label for="cf-allow">Always accept from these addresses (one IP address or range per line)</label><textarea id="cf-allow" rows="4" class="mono">${esc(d.allow.join('\n'))}</textarea></div>
    <button class="btn sm primary" id="cf-save">Save</button>`,
  );
  const draw = () => {
    byId('cf-list').innerHTML = table(
      esc,
      ['Country', 'Its mail is', ''],
      [...chosen].sort((a, b) => name(a[0]).localeCompare(name(b[0]))),
      ([code, act]) =>
        `<tr><td>${esc(name(code))} (${esc(code)})</td><td data-i18n>${act === 'refuse' ? 'refused' : 'filed in Junk'}</td><td><button class="btn sm danger" data-cf-del="${esc(code)}">Remove</button></td></tr>`,
      'No country chosen: mail is accepted from everywhere.',
    );
    el.querySelectorAll('[data-cf-del]').forEach((b) => {
      b.onclick = () => {
        chosen.delete(b.dataset.cfDel);
        draw();
      };
    });
  };
  draw();
  ui.selectSearch('cf-q', 'cf-code', (v) => (byId('cf-code').value = v));
  byId('cf-add').onclick = () => {
    chosen.set(byId('cf-code').value, byId('cf-act').value);
    draw();
  };
  run(ui, 'cf-save', async () => {
    const pick = (act) => [...chosen].filter((c) => c[1] === act).map((c) => c[0]);
    await ui.api(
      '/api/mail/country-filter',
      j('PUT', { refuse: pick('refuse'), junk: pick('junk'), allow: byId('cf-allow').value.split('\n') }),
    );
    ui.toast('Mail by country saved');
    await again();
  });
}

// ---- Repair mailboxes ------------------------------------------------------------------------
async function repair(el, ui, ctx) {
  const { esc } = ui;
  const boxes = ctx.mailboxes.filter((b) => b.status === 'active');
  if (!boxes.length) {
    el.innerHTML = card('Repair mailboxes', '<p class="small muted">No mailboxes.</p>');
    return;
  }
  const domains = ctx.domains.filter((d) => boxes.some((b) => b.domainId === d.id));
  const owners = [...new Set(domains.map((d) => d.accountId))];
  const ownerName = (id) => {
    const d = domains.find((x) => x.accountId === id);
    return d.account;
  };
  el.innerHTML = card(
    'Repair mailboxes',
    `<p class="small muted">For a mailbox that does not open, does not take mail or shows a wrong number of messages, for example after files were copied by hand. Sets the right owner, permissions and security label on its files and makes the mail server read them again. No message is changed or deleted. Mail programs may download the list of messages again.</p>
    <div class="grid cols-3"><div class="field"><label for="rp-q">Find</label><input id="rp-q" placeholder="Type an address"></div><div class="field"><label for="rp-what">Repair</label><select id="rp-what">${owners.map((id) => `<option value="a${id}">All mailboxes${owners.length > 1 ? ` of account ${esc(ownerName(id))}` : ''}</option>`).join('')}${domains.map((d) => `<option value="d${d.id}">All of @${esc(d.domain)}</option>`).join('')}${boxes.map((b) => `<option value="m${b.id}">${esc(b.email)}</option>`).join('')}</select></div><div class="field"><label>&nbsp;</label><button class="btn primary" id="rp-go">Repair</button></div></div>
    <p id="rp-now" class="small" role="status"></p><div id="rp-out"></div>`,
  );
  ui.selectSearch('rp-q', 'rp-what', (v) => (byId('rp-what').value = v));
  run(ui, 'rp-go', async () => {
    const what = byId('rp-what').value;
    const id = Number(what.slice(1));
    const inAccount = new Set(domains.filter((d) => d.accountId === id).map((d) => d.id));
    const todo = boxes.filter((b) =>
      what[0] === 'm' ? b.id === id : what[0] === 'd' ? b.domainId === id : inAccount.has(b.domainId),
    );
    const now = byId('rp-now');
    const out = byId('rp-out');
    const done = [];
    const show = () => {
      out.innerHTML = table(
        esc,
        ['Mailbox', 'Files checked', 'Corrected', ''],
        done,
        (r) => {
          const fixed = [
            r.owner && `${r.owner} owner`,
            r.mode && `${r.mode} permissions`,
            r.label && `${r.label} security label`,
          ].filter(Boolean);
          const trouble = r.error || r.index;
          return `<tr><td class="mono small">${esc(r.email)}</td><td>${r.checked || 0}</td><td class="small" data-i18n>${esc(fixed.join(', ') || (r.error ? '' : 'nothing was wrong'))}${r.skipped ? `<div class="muted" data-i18n>${r.skipped} left alone</div>` : ''}${trouble ? `<div><span class="badge warn">Problem</span> ${esc(trouble)}</div>` : ''}</td><td>${(r.items || []).length ? `<details><summary class="small">Details</summary><pre class="mono small" style="max-height:240px;overflow:auto">${esc(r.items.join('\n'))}</pre></details>` : ''}</td></tr>`;
        },
        '',
      );
    };
    for (const b of todo) {
      now.textContent = `Repairing ${b.email} (${done.length + 1} of ${todo.length}). Keep this page open.`;
      try {
        let { report } = await ui.api(`/api/mail/mailboxes/${b.id}/repair`, { method: 'POST' });
        while (report.running) {
          await new Promise((next) => setTimeout(next, 1000));
          if (!el.isConnected) return; // left the page
          ({ report } = await ui.api(`/api/mail/mailboxes/${b.id}/repair`));
        }
        done.push(report);
      } catch (e) {
        done.push({ email: b.email, error: e.message });
      }
      show();
    }
    now.textContent = `Done: ${todo.length} mailbox${todo.length === 1 ? '' : 'es'}.`;
  });
}

// ---- Shared calendars and address books ------------------------------------------------------
async function calendars(el, ui, ctx) {
  const { esc } = ui;
  const boxes = ctx.mailboxes.filter((b) => b.status === 'active');
  const intro =
    '<p class="small muted">Show a calendar or address book of one mailbox in another mailbox of the same account. The other person finds it in their calendar app, next to their own, and needs no password of yours.</p>';
  if (!boxes.length) {
    el.innerHTML = card('Shared calendars', `${intro}<p class="small muted">No mailboxes.</p>`);
    return;
  }
  el.innerHTML = card(
    'Shared calendars',
    `${intro}<div class="grid cols-3"><div class="field"><label for="ca-q">Find</label><input id="ca-q" placeholder="Type an address"></div><div class="field"><label for="ca-box">Calendars of</label><select id="ca-box">${options(esc, boxes, 'id', 'email')}</select></div></div><div id="ca-out"><p class="small muted">Loading…</p></div>`,
  );
  const accountOf = (b) => ctx.domains.find((d) => d.id === b.domainId)?.accountId;
  const load = async () => {
    const out = byId('ca-out');
    const box = boxes.find((b) => String(b.id) === byId('ca-box').value);
    let d;
    try {
      d = await ui.api(`/api/mail/mailboxes/${box.id}/calendars`);
    } catch (e) {
      out.innerHTML = `<p class="small">${esc(e.message)}</p>`;
      return;
    }
    if (String(box.id) !== byId('ca-box').value) return; // another mailbox was chosen meanwhile
    if (!d.on) {
      out.innerHTML = `<p class="small"><span class="badge warn">Off</span> Sharing is not turned on in this server's calendar service. ${esc(d.reason || '')}</p>${!d.reason && ui.state.user.role === 'admin' ? '<button class="btn primary" id="ca-on">Turn on sharing</button> <span class="small muted">The calendar service restarts once, for some seconds.</span>' : d.reason ? '' : '<p class="small">Ask your administrator to turn it on.</p>'}`;
      run(ui, 'ca-on', async () => {
        await ui.api('/api/mail/calendar-sharing', { method: 'POST' });
        ui.toast('Sharing is on');
        await load();
      });
      return;
    }
    const put = async (body) => {
      await ui.api(`/api/mail/mailboxes/${box.id}/calendars`, j('PUT', body));
      ui.toast(body.access ? 'Shared' : 'No longer shared');
      await load();
    };
    const kind = (c) => (c.contacts ? 'address book' : 'calendar');
    const title = (s) => d.collections.find((c) => c.name === s.collection)?.title;
    out.innerHTML =
      table(
        esc,
        ['Name', 'Kind', ''],
        d.collections,
        (c) =>
          `<tr><td>${esc(c.title)}</td><td class="small">${kind(c)}</td><td><button class="btn sm" data-ca-share="${esc(c.name)}">Share</button></td></tr>`,
        'No calendars yet. They appear here once a calendar app has made one in this mailbox.',
      ) +
      (d.given.length
        ? `<h3 style="margin-top:14px">Shared with others</h3>${table(
            esc,
            ['Name', 'With', 'May', ''],
            d.given,
            (s, i) =>
              `<tr><td>${title(s) ? esc(title(s)) : '<span class="muted" data-i18n>deleted calendar</span>'}</td><td class="mono small">${esc(s.with)}</td><td class="small" data-i18n>${s.write ? 'read and change' : 'read only'}</td><td><button class="btn sm danger" data-ca-del="${i}">Stop sharing</button></td></tr>`,
            '',
          )}`
        : '') +
      (d.received.length
        ? `<h3 style="margin-top:14px">Shared with this mailbox</h3>${table(
            esc,
            ['Name', 'May'],
            d.received,
            (s) =>
              `<tr><td>${esc(s.title)}</td><td class="small" data-i18n>${s.write ? 'read and change' : 'read only'}</td></tr>`,
            '',
          )}`
        : '');
    const others = boxes.filter((b) => b.id !== box.id && accountOf(b) === accountOf(box));
    out.querySelectorAll('[data-ca-share]').forEach((b) => {
      b.onclick = () => {
        if (!others.length) return ui.toast('This account has no other mailbox to share with');
        return ui.openModal(
          'Share',
          title({ collection: b.dataset.caShare }),
          ui.field(
            'mailboxId',
            'With',
            others[0].id,
            'text',
            true,
            others.map((o) => ({ value: o.id, label: o.email })),
          ) +
            ui.field('access', 'They may', 'read', 'text', true, [
              { value: 'read', label: 'read only' },
              { value: 'write', label: 'read and change' },
            ]),
          (v) => put({ collection: b.dataset.caShare, mailboxId: Number(v.mailboxId), access: v.access }),
        );
      };
    });
    out.querySelectorAll('[data-ca-del]').forEach((b) => {
      const s = d.given[Number(b.dataset.caDel)];
      const other = ctx.mailboxes.find((m) => m.email === s.with);
      b.onclick = () =>
        put({ collection: s.collection, mailboxId: other ? other.id : 0, access: '' }).catch((e) =>
          ui.toast(e.message),
        );
    });
  };
  const pick = (v) => {
    byId('ca-box').value = v;
    load();
  };
  ui.selectSearch('ca-q', 'ca-box', pick);
  byId('ca-box').onchange = load;
  await load();
}
