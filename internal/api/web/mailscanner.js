// Parts of Email › Mail filtering for the administrator (docs/MAIL_FEATURES.md): Service, the
// lists and MailScanner.conf. Every option on that page, and its explanation, comes from the installed
// MailScanner.conf, so the page follows an update of MailScanner.

const api = '/api/mail/mailscanner';
const post = (ui, body) => ui.api(api, { method: 'POST', body: JSON.stringify(body) });
const card = (title, body) => `<div class="card" style="margin-bottom:14px"><h2>${title}</h2>${body}</div>`;
const note = (text) => `<p class="small muted">${text}</p>`;
const row = 'display:flex;gap:8px;flex-wrap:wrap;align-items:center';
const pre = (esc, text) =>
  `<pre class="mono small" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:360px;overflow:auto">${esc(text)}</pre>`;

// again draws this tab once more. mailFilter clears the timer on every draw, so a form on another tab
// that was opened meanwhile is not emptied.
const again = (ui, ms) => {
  clearTimeout(ui.state.mfTimer);
  ui.state.mfTimer = setTimeout(() => ui.state.route === 'mailfilter' && ui.renderPage(), ms);
};

// taskLine shows what a change that runs in the background is doing.
const taskLine = (esc, t) =>
  t.busy
    ? `<div class="alert" role="status">Working: ${esc(t.step || 'starting')}…</div>`
    : t.error
      ? `<div class="alert" role="alert">The last change failed: ${esc(t.error)}</div>`
      : '';

export async function service(body, ui) {
  const { esc } = ui;
  const [ms, queue] = await Promise.all([ui.api(api), ui.api('/api/mail/queue').catch(() => null)]);
  const t = ms.task || {};
  const on = ms.engine || ms.disabling;
  const st = ms.settings || { orgName: '', virusScanning: true };
  const light = (ok, yes, no) => `<span class="badge ${ok ? 'ok' : 'warn'}">${ok ? yes : no}</span>`;
  const button = (action, label, kind, allowed) =>
    `<button class="btn ${kind}" data-ms="${action}" ${allowed && !t.busy ? '' : 'disabled'}>${label}</button>`;
  const count = (k) => Number(queue?.byQueue?.[k] || 0);
  body.innerHTML =
    (ms.software ? `<div class="alert">${esc(ms.software)}</div>` : '') +
    taskLine(esc, t) +
    card(
      'MailScanner service',
      `<p style="${row}">${light(ms.holding, 'Mail goes through MailScanner', 'Mail does not go through MailScanner')} ${light(ms.running, 'Running', 'Not running')} ${light(ms.clamd && st.virusScanning, 'Virus scan on', 'No virus scan')} <span class="small muted">${ms.installed ? `Version ${esc(ms.version)}` : 'Not installed'}, ${esc(ms.held)} waiting to be scanned</span></p>
      <div style="${row}">${on ? '' : button('enable', ms.installed ? 'Start' : 'Install and start', 'primary', true)}${on ? button('disable', 'Stop', 'danger', true) : ''}${button('restart', 'Restart', '', ms.engine)}</div>
      ${note('Start sends all incoming mail through MailScanner, turns Mail filtering on and switches the separate spam and virus scanners off; Stop finishes the waiting mail and puts all of it back. If MailScanner fails while it is on, mail waits and is not lost.')}
      <form id="ms-form"><div class="grid cols-2">${ui.field('orgName', 'Organisation name (in mail headers)', st.orgName, 'text', false)}<label class="small" style="align-self:center"><input type="checkbox" name="virusScanning" ${st.virusScanning ? 'checked' : ''} ${t.busy ? 'disabled' : ''}> Scan for viruses, with ClamAV when it runs</label></div><button class="btn" ${ms.installed && !t.busy ? '' : 'disabled'}>Save</button></form>`,
    ) +
    card(
      'Health check',
      `${note("MailScanner's own check: configuration, Perl modules, virus scanner and SpamAssassin. It does not touch mail.")}${button('lint', 'Test that everything is OK', 'primary', ms.installed)}${t.lint ? `<details style="margin-top:10px" ${t.error ? 'open' : ''}><summary class="small">Result of the last check</summary>${pre(esc, t.lint)}</details>` : ''}`,
    ) +
    card(
      'Mail queues',
      queue
        ? `<p>To be scanned or on hold: <strong>${count('hold')}</strong>, being delivered: <strong>${count('active') + count('incoming')}</strong>, to be tried again: <strong>${count('deferred')}</strong></p><a class="btn" href="/mailqueue">Open the mail queues</a>`
        : '<p class="muted">The queue could not be read.</p>',
    );

  document.getElementById('ms-form').orgName.disabled = !!t.busy; // the page redraws meanwhile
  const settings = () => {
    const form = document.getElementById('ms-form');
    const virusScanning = form.virusScanning.checked;
    const orgName = form.orgName.value.trim();
    return orgName ? { orgName, virusScanning } : { virusScanning }; // the agent has a default name
  };
  const send = async (change, done) => {
    try {
      await post(ui, change);
      ui.toast(done);
      again(ui, 3000);
    } catch (e) {
      ui.toast(e.message);
    }
  };
  const ask = {
    enable: `${ms.installed ? 'Start' : 'Install and start'} MailScanner?${ms.installed ? '' : '\n\nIts package and the Perl modules it needs are downloaded first.'}\n\nAll incoming mail then goes through it, and Mail filtering is on for you and for every account.`,
    disable:
      'Stop MailScanner? Waiting mail is finished or released, and the scanners that were on before come back. Mail filtering goes off with it, for you and for every account; mail in quarantine cannot be opened until it is on again, and is still deleted after its number of days.',
    restart: 'Restart MailScanner? Mail waits for a few seconds.',
  };
  body.querySelectorAll('[data-ms]').forEach((b) => {
    b.onclick = () => {
      const action = b.dataset.ms;
      if (ask[action] && !confirm(ask[action])) return;
      send(
        action === 'enable' ? { action, settings: settings() } : { action },
        'Started; this page shows the progress',
      );
    };
  });
  document.getElementById('ms-form').onsubmit = (e) => {
    e.preventDefault();
    send({ action: 'settings', settings: settings() }, 'Checking and saving');
  };
  if (t.busy) again(ui, 4000);
}

export async function lists(body, ui, cfg) {
  const d = cfg.config.default || {};
  body.innerHTML = `<form id="ms-lists">${card(
    'Lists for the whole server',
    `${note('One entry per line: user@example.com, @example.com or *.example.com. The lists of one domain are under Rules per domain.')}
    <div class="grid cols-2">${ui.field('allow', 'Whitelist: never treated as spam', (d.allow || []).join('\n'), 'textarea', false)}${ui.field('block', 'Blacklist: always treated as high-score spam', (d.block || []).join('\n'), 'textarea', false)}</div>
    <button class="btn primary" ${cfg.broken ? 'disabled' : ''}>Save and apply</button>`,
  )}</form>`;
  body.querySelectorAll('textarea').forEach((x) => {
    x.rows = 14;
    x.classList.add('mono');
  });
  document.getElementById('ms-lists').onsubmit = async (e) => {
    e.preventDefault();
    const list = (name) =>
      e.target[name].value
        .toLowerCase()
        .split(/[\s,]+/)
        .filter(Boolean);
    // Read again: only the two lists change, not what another page saved meanwhile.
    try {
      const { config } = await ui.api('/api/mailfilter/config');
      config.default = { ...config.default, allow: list('allow'), block: list('block') };
      await ui.api('/api/mailfilter/config', { method: 'PUT', body: JSON.stringify(config) });
      ui.toast('Saved');
      ui.renderPage();
    } catch (err) {
      ui.toast(err.message);
    }
  };
}

export async function config(body, ui) {
  const { esc } = ui;
  const ms = await ui.api(api);
  if (!ms.installed) {
    body.innerHTML = card(
      'Configuration file',
      '<p>MailScanner is not installed, so there is no MailScanner.conf yet. Install it under Service.</p>',
    );
    return;
  }
  const t = ms.task || {};
  const data = await ui.api(`${api}?view=config`);
  let section = '';
  const option = (o, i) => {
    const head = o.section !== section ? `<h3 style="margin:18px 0 4px">${esc((section = o.section))}</h3>` : '';
    return `${head}<div data-ms-row="${i}" style="padding:10px 0;border-bottom:1px solid var(--line)">
      ${o.help ? `<div class="small muted" style="white-space:pre-wrap;overflow-wrap:anywhere;margin-bottom:6px">${esc(o.help)}</div>` : ''}
      <div style="${row}"><label for="ms-o${i}" style="flex:1 1 220px;min-width:0"><strong>${esc(o.key)}</strong></label><input id="ms-o${i}" data-ms-opt="${i}" value="${esc(o.value)}" ${o.fixed || t.busy ? 'disabled' : ''} style="flex:2 1 260px;min-width:0"></div>
      ${o.fixed ? `<div class="small muted">${esc(o.fixed)}</div>` : ''}</div>`;
  };
  body.innerHTML =
    (ms.software ? `<div class="alert">${esc(ms.software)}</div>` : '') +
    taskLine(esc, t) +
    (data.newFile
      ? `<div class="alert">An update of MailScanner left ${esc(data.path)}.rpmnew: it holds the new version's options. Compare the two files.</div>`
      : '') +
    card(
      'Configuration file',
      `${note(`${esc(data.path)}: every option of the installed MailScanner with the explanation from the file. A change is checked by MailScanner first and then loaded; when the check fails, the old file comes back.`)}
      <div style="${row}"><input id="ms-find" type="search" placeholder="Filter settings" aria-label="Filter settings" style="flex:1;min-width:180px"><label class="small"><input type="checkbox" id="ms-free"> Only what can be changed here</label><button class="btn primary" id="ms-save" disabled>Save changes</button></div>
      <div id="ms-options" style="max-height:60vh;overflow:auto;margin-top:10px">${data.options.map(option).join('')}</div>`,
    ) +
    card(
      'Rulesets',
      `${note('Files an option can point to instead of one value for everybody, as %rules-dir%/name.rules. Shown only; change them as root.')}<div style="${row}">${data.rulesets.map((r) => `<button class="btn sm" data-ms-ruleset="${esc(r.name)}">${esc(r.name)} (${esc(r.size)} B)</button>`).join('') || '<span class="muted">None</span>'}</div><div id="ms-ruleset"></div>`,
    );

  const inputs = [...body.querySelectorAll('[data-ms-opt]')];
  const save = document.getElementById('ms-save');
  const changed = () =>
    Object.fromEntries(
      inputs
        .filter((x) => !x.disabled && x.value.trim() !== data.options[x.dataset.msOpt].value)
        .map((x) => [data.options[x.dataset.msOpt].key, x.value.trim()]),
    );
  const recount = () => {
    const n = Object.keys(changed()).length;
    save.disabled = !n;
    save.textContent = n ? `Save ${n} change${n > 1 ? 's' : ''}` : 'Save changes';
  };
  document.getElementById('ms-options').oninput = recount;
  // The check runs in the background. When it failed, what was typed comes back to be corrected.
  if (!t.busy && t.error && ui.state.msDraft) {
    for (const x of inputs) {
      const typed = ui.state.msDraft[data.options[x.dataset.msOpt].key];
      if (typed !== undefined && !x.disabled) x.value = typed;
    }
    recount();
  } else if (!t.busy) delete ui.state.msDraft;
  const filter = () => {
    const q = document.getElementById('ms-find').value.trim().toLowerCase();
    const free = document.getElementById('ms-free').checked;
    body.querySelectorAll('[data-ms-row]').forEach((x) => {
      const o = data.options[x.dataset.msRow];
      x.hidden = (free && !!o.fixed) || !`${o.key} ${o.value} ${o.help}`.toLowerCase().includes(q);
    });
    body.querySelectorAll('#ms-options h3').forEach((h) => (h.hidden = !!q || free));
  };
  document.getElementById('ms-find').oninput = filter;
  document.getElementById('ms-free').onchange = filter;
  save.onclick = async () => {
    const changes = changed();
    const text = Object.entries(changes)
      .map(([k, v]) => `${k} = ${v}`)
      .join('\n');
    if (!confirm(`Save these changes${ms.engine ? ' and restart MailScanner' : ''}?\n\n${text}`)) return;
    save.disabled = true;
    try {
      await post(ui, { action: 'change', changes });
      ui.state.msDraft = changes;
      ui.toast('Checking and saving');
      again(ui, 3000);
    } catch (e) {
      ui.toast(e.message);
      save.disabled = false;
    }
  };
  body.querySelectorAll('[data-ms-ruleset]').forEach((b) => {
    b.onclick = async () => {
      try {
        const r = await ui.api(`${api}?${new URLSearchParams({ view: 'config', ruleset: b.dataset.msRuleset })}`);
        document.getElementById('ms-ruleset').innerHTML = `<h3 class="small">${esc(r.name)}</h3>${pre(esc, r.text)}`;
      } catch (e) {
        ui.toast(e.message);
      }
    };
  });
  if (t.busy) again(ui, 4000);
}
