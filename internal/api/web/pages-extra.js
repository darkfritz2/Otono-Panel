import { detections } from './detections.js';

// Pages for API features that had no screen yet. app.js calls pages[route](content, ui) for
// routes it does not render itself; ui carries its helpers (api, head, field, openModal, ...).

// Small helpers shared by the pages below.
// j: the body option for ui.api, as JSON.
const j = (body) => ({ body: JSON.stringify(body) });

// on: set the click handler of the element with this id. It does nothing when the page did not draw
// that element.
const on = (id, fn) => {
  const el = document.getElementById(id);
  if (el) el.onclick = fn;
};

// each: set a click handler on every element that has data-<attr>. fn gets the value of the
// attribute and the element.
const each = (root, attr, fn) =>
  root.querySelectorAll(`[data-${attr}]`).forEach((el) => {
    el.onclick = () => fn(el.dataset[attr.replace(/-([a-z])/g, (_, c) => c.toUpperCase())], el);
  });

// rows: a table. Column names and the empty text are escaped here. render(item) returns a finished
// <tr> and must escape its own values.
const rows = (ui, list, cols, render, empty) =>
  `<div class="table-wrap"><table><thead><tr>${cols.map((c) => `<th>${ui.esc(c)}</th>`).join('')}</tr></thead><tbody>${list.map(render).join('') || `<tr><td colspan="${cols.length}" class="muted">${ui.esc(empty)}</td></tr>`}</tbody></table></div>`;

// card: a box with a title. title, body and actions are markup from the caller; nothing is escaped
// here. id (a fixed name from the caller) lets a link jump to the card (/page#id).
const card = (title, body, actions = '', id = '') =>
  `<div class="card"${id ? ` id="${id}"` : ''} style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><h2>${title}</h2><div>${actions}</div></div>${body}</div>`;

// pre: escaped text in a scrolling block, for command output, logs and message text.
const pre = (ui, text) =>
  `<pre class="mono small" style="white-space:pre-wrap;max-height:360px;overflow:auto">${ui.esc(text)}</pre>`;

// when: a server time as local text, or nothing. Callers still escape the result.
const when = (v) => (v ? new Date(v).toLocaleString() : '');

// lines: the value of an input, split on new lines and commas, trimmed, without empty entries.
const lines = (id) =>
  (document.getElementById(id)?.value || '')
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

// accountScope: account users act on their own account; admins and resellers pick one.
async function accountScope(ui, key) {
  if (ui.state.user.role === 'account') return { id: 0, q: '', qa: '', picker: '' };
  const accounts = ((await ui.api('/api/accounts')).items || []).filter((a) => a.status !== 'terminated');
  if (!accounts.length) return null;
  const id = Number(ui.state[key] || accounts[0].id);
  const picker = `<label class="small">Account <select id="scope-account">${accounts.map((a) => `<option value="${a.id}" ${a.id === id ? 'selected' : ''}>${ui.esc(a.domain || a.username)}</option>`).join('')}</select></label>`;
  return {
    id,
    q: `?accountId=${id}`,
    qa: `&accountId=${id}`,
    picker,
    bind: () => {
      const s = document.getElementById('scope-account');
      if (s)
        s.onchange = (e) => {
          ui.state[key] = Number(e.target.value);
          ui.renderPage();
        };
    },
  };
}

// sitesFor: the sites of the account in scope.
async function sitesFor(ui, scope) {
  if (ui.state.user.role === 'account') return (await ui.api('/api/account/sites')).items || [];
  return ((await ui.api('/api/sites')).items || []).filter((s) => Number(s.accountId) === scope.id);
}

// ---- Admin: security center ---------------------------------------------------------------
async function securityCenter(content, ui) {
  const [c, ha, aa] = await Promise.all([
    ui.api('/api/security/center'),
    ui.api('/api/security/host-access'),
    ui.api('/api/settings/admin-addresses'),
  ]);
  const { esc } = ui;
  const actionBadge = (a) => `<span class="badge ${a === 'allow' ? 'ok' : 'danger'}">${esc(a)}</span>`;
  content.innerHTML = ui.head(
    'Security center',
    'Process limits, compiler access, outbound SMTP and host access rules. Account isolation and resource limits are on the Isolation page.',
  );
  content.innerHTML += `<div class="grid cols-2">${card('Shell fork bomb protection', `<p class="small">${c.forkBomb.enabled ? 'On' : 'Off'}: process limits for account logins.</p><div class="grid cols-2"><div class="field"><label>Soft limit</label><input id="fb-soft" type="number" value="${c.forkBomb.soft || 200}"></div><div class="field"><label>Hard limit</label><input id="fb-hard" type="number" value="${c.forkBomb.hard || 300}"></div></div>`, `<button class="btn sm" id="fb-save">${c.forkBomb.enabled ? 'Update' : 'Turn on'}</button> ${c.forkBomb.enabled ? '<button class="btn sm danger" id="fb-off">Turn off</button>' : ''}`)}
    ${card('Compiler access', `<p class="small">${c.compilers.restricted ? 'Restricted' : 'Open to every user'} · ${c.compilers.found} compilers found</p><div class="field"><label>Users still allowed (comma separated)</label><input id="cc-users" value="${esc((c.compilers.allowUsers || []).join(', '))}"></div>`, `<button class="btn sm" id="cc-save">${c.compilers.restricted ? 'Update' : 'Restrict'}</button> ${c.compilers.restricted ? '<button class="btn sm danger" id="cc-open">Open to all</button>' : ''}`)}</div>`;
  content.innerHTML += `<div class="grid cols-2">${card(
    'Outbound SMTP restriction',
    `<p class="small">${c.smtp.enabled ? 'On' : 'Off'}: only the mail server and root may connect to remote SMTP ports.</p>`,
    `<button class="btn sm" id="smtp-check">Check</button> <button class="btn sm" id="smtp-toggle">${c.smtp.enabled ? 'Turn off' : 'Turn on'}</button>`,
    'smtp-restriction',
  )}
    ${card('Background process killer', `<p class="small">${c.processKiller.enabled ? 'On' : 'Off'}: kills listed process names run by accounts.</p><div class="field"><label>Process names (comma separated)</label><input id="pk-names" value="${esc((c.processKiller.names || []).join(', '))}"></div><label class="small"><input type="checkbox" id="pk-enabled" ${c.processKiller.enabled ? 'checked' : ''}> Enabled</label>`, '<button class="btn sm" id="pk-save">Save</button> <button class="btn sm" id="pk-run">Run now</button>')}</div>`;
  content.innerHTML += card(
    'Administrator sign-in',
    `<p class="small">${aa.addresses.length ? 'Administrators may sign in only from the addresses below.' : 'Administrators may sign in from any address.'} Resellers and customers are not affected. An API token with its own address list follows that list. Your address: <span class="mono">${esc(aa.yours)}</span></p>
    <div class="field"><label for="aa-list">Addresses or networks, one per line (empty: any address)</label><textarea id="aa-list" rows="4" class="mono">${esc(aa.addresses.join('\n'))}</textarea></div>
    <p class="small muted">Locked out? Run this on the server as root: <code>otono api -X PUT settings/admin-addresses '{"addresses":[]}'</code></p>`,
    '<button class="btn sm primary" id="aa-save">Save</button>',
    'admin-addresses',
  );
  content.innerHTML += card(
    'Host access control',
    `<p class="small muted">Ordered rules, first match wins; no match allows. Rules that would lock out your own address are refused.</p>${rows(ui, ha.rules, ['#', 'Service', 'Action', 'Address', 'Comment', ''], (r, i) => `<tr><td>${i + 1}</td><td>${esc(r.service)}</td><td>${actionBadge(r.action)}</td><td class="mono">${esc(r.address)}</td><td>${esc(r.comment)}</td><td><button class="btn sm danger" data-ha-del="${i}">Remove</button></td></tr>`, 'No rules: every address may connect.')}`,
    '<button class="btn sm primary" id="ha-add">Add rule</button>',
  );
  const area = async (name, body, msg) => {
    const r = await ui.api(`/api/security/center/${name}`, { method: 'POST', ...j(body) });
    ui.toast(msg);
    return r;
  };
  on('fb-save', async () => {
    await area(
      'forkbomb',
      {
        enable: true,
        soft: Number(document.getElementById('fb-soft').value),
        hard: Number(document.getElementById('fb-hard').value),
      },
      'Fork bomb protection on',
    );
    ui.renderPage();
  });
  on('fb-off', async () => {
    await area('forkbomb', { enable: false }, 'Fork bomb protection off');
    ui.renderPage();
  });
  on('cc-save', async () => {
    await area('compilers', { restrict: true, allowUsers: lines('cc-users') }, 'Compilers restricted');
    ui.renderPage();
  });
  on('cc-open', async () => {
    await area('compilers', { restrict: false, allowUsers: [] }, 'Compilers open');
    ui.renderPage();
  });
  on('smtp-check', async () => {
    const r = await area('smtp', { enable: !c.smtp.enabled, check: true }, 'Checked');
    ui.openModal(
      'SMTP restriction check',
      'What the change would do.',
      pre(ui, JSON.stringify(r, null, 2)),
      async () => {},
    );
  });
  on('smtp-toggle', async () => {
    await area('smtp', { enable: !c.smtp.enabled }, 'Saved');
    ui.renderPage();
  });
  on('pk-save', async () => {
    await area(
      'process-killer',
      { enable: document.getElementById('pk-enabled').checked, names: lines('pk-names') },
      'Saved',
    );
    ui.renderPage();
  });
  on('pk-run', async () => {
    const r = await area('process-killer-run', {}, 'Done');
    ui.openModal('Process killer', 'Processes found and killed.', pre(ui, JSON.stringify(r, null, 2)), async () => {});
  });
  on('aa-save', async () => {
    await ui.api('/api/settings/admin-addresses', { method: 'PUT', ...j({ addresses: lines('aa-list') }) });
    ui.toast('Saved');
    ui.renderPage();
  });
  const putRules = async (rules) => {
    await ui.api('/api/security/host-access', { method: 'PUT', ...j({ rules }) });
    ui.toast('Rules applied');
    ui.renderPage();
  };
  each(content, 'ha-del', async (i) => {
    const gone = ha.rules[Number(i)];
    if (!confirm('Remove this host access rule?')) return;
    // From the server's list, not this page's copy: a rule added elsewhere since then stays.
    const now = (await ui.api('/api/security/host-access')).rules || [];
    const at = now.findIndex((r) => JSON.stringify(r) === JSON.stringify(gone));
    if (at < 0) throw new Error('The rules changed: reload the page');
    await putRules(now.filter((_, n) => n !== at));
  });
  on('ha-add', () =>
    ui.openModal(
      'Add host access rule',
      'Added at the end of the list (first match wins).',
      ui.field(
        'service',
        'Service',
        'all',
        'text',
        true,
        ha.services.map((s) => ({ value: s, label: s })),
      ) +
        ui.field('action', 'Action', 'deny', 'text', true, [
          { value: 'deny', label: 'deny' },
          { value: 'allow', label: 'allow' },
        ]) +
        ui.field('address', 'IP or CIDR') +
        ui.field('comment', 'Comment', '', 'text', false),
      (v) => putRules([...ha.rules, v]),
    ),
  );
}

// ---- Admin: webhooks ----------------------------------------------------------------------
async function webhooks(content, ui) {
  const data = await ui.api('/api/webhooks');
  const { esc } = ui;
  content.innerHTML = ui.head(
    'Webhooks',
    'POST a signed JSON event to your URL when accounts and packages change. Blocking hooks (pre.*) are asked before an account action and can refuse it.',
    '<button class="btn primary" id="wh-add">Add webhook</button>',
  );
  content.innerHTML += card(
    'Endpoints',
    rows(
      ui,
      data.items,
      ['URL', 'Events', 'Status', 'Deliveries', ''],
      (w) =>
        `<tr><td class="mono small">${esc(w.url)}<div class="muted">${esc(w.description)}</div></td><td class="small" data-i18n>${esc((w.events || []).join(', ') || 'all')}${w.failClosed ? '<div class="muted" data-i18n>fails closed</div>' : ''}</td><td>${w.enabled ? ui.badge('active') : ui.badge('disabled')}</td><td class="small" data-i18n>${w.failed} failed · ${w.pending} pending</td><td style="white-space:nowrap"><button class="btn sm" data-wh-test="${w.id}">Test</button> <button class="btn sm" data-wh-log="${w.id}">Log</button> <button class="btn sm" data-wh-toggle="${w.id}">${w.enabled ? 'Disable' : 'Enable'}</button> <button class="btn sm" data-wh-secret="${w.id}">New secret</button> <button class="btn sm danger" data-wh-del="${w.id}">Delete</button></td></tr>`,
      'No webhooks.',
    ),
  );
  const box = (e) =>
    `<label class="small" style="display:block"><input type="checkbox" name="ev:${esc(e)}"> ${esc(e)}</label>`;
  const eventsField = () =>
    `<div class="field"><label>Notifications, after the action (none = all)</label>${data.events.map(box).join('')}</div>` +
    `<div class="field"><label>Blocking hooks, before the action: answer {"allow": false, "reason": "..."} to refuse it</label>${(data.preEvents || []).map(box).join('')}` +
    `<label class="small" style="display:block;margin-top:6px"><input type="checkbox" name="failClosed"> Refuse the action when this URL does not answer (fail closed)</label></div>`;
  // No box ticked means every notification ("*"); blocking hooks are never implied by "*".
  const pick = (v) => {
    const events = Object.keys(v)
      .filter((k) => k.startsWith('ev:'))
      .map((k) => k.slice(3));
    return events.length ? events : ['*'];
  };
  const showSecret = (secret) =>
    ui.openModal(
      'Signing secret',
      'Shown once: store it to verify the signature header.',
      pre(ui, secret),
      async () => {},
    );
  on('wh-add', () =>
    ui.openModal(
      'Add webhook',
      'HTTPS URL that receives the events.',
      ui.field('url', 'URL', 'https://') + ui.field('description', 'Description', '', 'text', false) + eventsField(),
      async (v) => {
        const r = await ui.api('/api/webhooks', {
          method: 'POST',
          ...j({
            url: v.url,
            description: v.description,
            events: pick(v),
            enabled: true,
            failClosed: Boolean(v.failClosed),
          }),
        });
        ui.renderPage();
        // openModal closes the dialog when this callback returns, so the secret dialog must open
        // just after that.
        setTimeout(() => showSecret(r.secret), 50);
      },
    ),
  );
  each(content, 'wh-test', async (id) => {
    const r = await ui.api(`/api/webhooks/${id}/test`, { method: 'POST' });
    ui.toast(r.delivered ? `Delivered (${r.responseCode})` : `Failed: ${r.error || r.responseCode}`);
  });
  each(content, 'wh-toggle', async (id) => {
    const w = data.items.find((x) => String(x.id) === id);
    await ui.api(`/api/webhooks/${id}`, {
      method: 'PATCH',
      ...j({ url: w.url, events: w.events, description: w.description, enabled: !w.enabled }),
    });
    ui.renderPage();
  });
  each(content, 'wh-secret', async (id) => {
    const r = await ui.api(`/api/webhooks/${id}/secret`, { method: 'POST' });
    showSecret(r.secret);
  });
  each(content, 'wh-del', async (id) => {
    if (!confirm('Delete this webhook?')) return;
    await ui.api(`/api/webhooks/${id}`, { method: 'DELETE' });
    ui.toast('Deleted');
    ui.renderPage();
  });
  each(content, 'wh-log', async (id) => {
    const r = await ui.api(`/api/webhooks/${id}/deliveries`);
    ui.openModal(
      'Recent deliveries',
      '',
      rows(
        ui,
        r.items,
        ['Event', 'Status', 'Tries', 'Code', 'When'],
        (d) =>
          `<tr><td>${esc(d.event)}</td><td data-i18n>${esc(d.status)}<div class="small muted" data-i18n>${esc(d.error)}</div></td><td>${d.attempts}</td><td>${d.responseCode || ''}</td><td class="small">${when(d.createdAt)}</td></tr>`,
        'No deliveries.',
      ),
      async () => {},
    );
  });
}

// osUpdatesCard fills the System updates card after the page is there: dnf takes some seconds.
async function osUpdatesCard(box, ui) {
  const { esc } = ui;
  if (!box) return;
  // One server at a time, the name servers included.
  box.servers ||= ((await ui.api('/api/nodes').catch(() => ({}))).items || []).filter((n) => n.status !== 'joining');
  const path = `/api/server/os-updates${box.node ? `?node=${box.node}` : ''}`;
  const pick =
    box.servers.length > 1
      ? `<div class="field" style="max-width:320px"><label for="os-node">Server</label><select id="os-node">${box.servers.map((n) => `<option value="${n.isLocal ? 0 : n.id}" ${(n.isLocal ? 0 : n.id) === (box.node || 0) ? 'selected' : ''}>${esc(n.name)}</option>`).join('')}</select></div>`
      : '';
  const choose = () =>
    box.querySelector('#os-node')?.addEventListener('change', (event) => {
      box.node = Number(event.target.value);
      clearTimeout(box.refreshTimer);
      box.querySelector('#os-body').textContent = 'Reading the package list…';
      osUpdatesCard(box, ui);
    });
  let d;
  const asked = box.node;
  try {
    d = await ui.api(path);
  } catch (e) {
    if (asked !== box.node) return;
    box.innerHTML = `${pick}<p class="small" id="os-body">${esc(e.message)}</p>`;
    choose();
    return;
  }
  if (asked !== box.node) return; // another server was chosen meanwhile
  const packages = d.packages || [];
  const security = packages.filter((p) => p.security).length;
  const state = { completed: 'completed', failed: 'failed', running: 'running or cut off' };
  box.innerHTML =
    `${pick}<div id="os-body">` +
    (d.running
      ? '<p class="small"><strong>Running…</strong> Services restart on their own; the page refreshes.</p>'
      : `<p class="small">${packages.length} update(s), ${security} for security. ${d.rebootNeeded ? '<strong>A reboot is needed</strong> to finish earlier updates.' : 'No reboot needed.'}</p>`) +
    (d.error ? `<p class="small" data-i18n>${esc(d.error)}</p>` : '') +
    (d.rebootScheduled ? '<p class="small"><strong>The server restarts within a minute.</strong></p>' : '') +
    (packages.length
      ? `<details><summary class="small">Packages</summary><div class="table-wrap" style="max-height:320px;overflow:auto"><table><thead><tr><th>Package</th><th>New version</th><th>Repository</th><th></th></tr></thead><tbody>${packages.map((p) => `<tr><td class="mono small">${esc(p.name)}</td><td class="mono small">${esc(p.version)}</td><td class="small">${esc(p.repo)}</td><td>${p.security ? '<span class="badge warn">security</span>' : ''}</td></tr>`).join('')}</tbody></table></div></details>`
      : '') +
    (d.last
      ? `<details><summary class="small">Last run: ${esc(state[d.last.state] || d.last.state)}, ${new Date(d.last.time).toLocaleString()}</summary><pre class="mono small" style="max-height:240px;overflow:auto">${esc(d.last.log)}</pre></details>`
      : '') +
    (d.running
      ? ''
      : `<p><button class="btn sm" data-os="check">Check now</button> ${security ? '<button class="btn sm" data-os="security">Install security updates</button> ' : ''}${packages.length ? '<button class="btn sm primary" data-os="all">Install all</button> ' : ''}${d.rebootScheduled ? '<button class="btn sm" data-os="cancel-reboot">Cancel the reboot</button>' : '<button class="btn sm danger" data-os="reboot">Restart the server</button>'}</p>`) +
    '</div>';
  choose();
  const send = async (action, confirm = '') => {
    await ui.api(path, { method: 'POST', ...j({ action, confirm }) });
    osUpdatesCard(box, ui);
  };
  each(box, 'os', (action) => {
    if (action === 'reboot')
      return ui.openModal(
        'Restart the server',
        `${box.node ? 'Everything on this server is' : 'Every site and mailbox on this server and the panel are'} offline until it is back, usually some minutes. You can cancel within one minute.`,
        ui.field('confirm', `Type ${d.server} to confirm`, ''),
        (v) => send('reboot', v.confirm.trim()),
        'Restart',
      );
    if (
      (action === 'all' || action === 'security') &&
      !window.confirm('Install the updates now? Web, mail and database services can restart for a moment.')
    )
      return undefined;
    return send(action).catch((e) => ui.toast(e.message));
  });
  // One refresh chain per card: a button that redraws the card must not start a second one.
  clearTimeout(box.refreshTimer);
  if (d.running) box.refreshTimer = setTimeout(() => box.isConnected && osUpdatesCard(box, ui), 5000);
}

// ---- Admin: server configuration (time, updates, skeleton, service configs, PHP-FPM) -------
// and, as its own page under Email, the mail server settings. One function renders both
// (section 'server' or 'mail') because the cards share their handlers.
const serverConfig = (content, ui) => serverConfigPage(content, ui, 'server');
const mailServerSettings = async (content, ui) => {
  await serverConfigPage(content, ui, 'mail');
  await (await import('./email-tools.js')).mailServerTools(content, ui);
};
// webServersCard: the web server of every server for accounts, and one choice for the ticked ones.
// A server that was given another web server than the common one starts unticked.
const webServersCard = (ui, fleet) => {
  const { esc } = ui;
  const busy = fleet.servers.some((s) => s.job === 'queued' || s.job === 'running');
  const line = (s) => {
    const differs = fleet.common && s.stack !== fleet.common;
    const state =
      s.job === 'queued' || s.job === 'running'
        ? '<strong>switching…</strong>'
        : s.job === 'failed'
          ? `<span style="color:var(--danger)">Last switch failed: ${esc((s.error || '').split(' | ')[0])}</span>`
          : differs
            ? 'Differs from the choice for all servers'
            : '';
    const online = s.isLocal || s.status === 'online';
    return `<tr><td><input type="checkbox" data-web-node="${Number(s.id)}" aria-label="Choose ${esc(s.name)}" ${online && !differs ? 'checked' : ''} ${online ? '' : 'disabled'}></td><td><strong>${esc(s.name)}</strong>${online ? '' : ` ${ui.badge(s.status)}`}</td><td>${esc(s.label)}</td><td>${Number(s.sites)}</td><td class="small">${state}</td></tr>`;
  };
  return card(
    'Web servers',
    `<p class="small muted">Visitors reach these servers directly, so this is the web server that counts for the sites. The ticked servers are switched one after the other: the next one starts only when the one before it answers as before. A server that joins later gets the same web server. The firewall needs no change: ports 80 and 443 stay the same.</p>
    <div class="table-wrap"><table><thead><tr><th><span class="muted">Choose</span></th><th>Server</th><th>Web server</th><th>Sites</th><th></th></tr></thead><tbody>${fleet.servers.map(line).join('')}</tbody></table></div>
    <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center;margin-top:10px"><label for="web-choice" class="small">Web server</label><select id="web-choice" style="max-width:220px">${fleet.choices.map((c) => `<option value="${esc(c.stack)}" ${c.stack === (fleet.common || fleet.servers[0].stack) ? 'selected' : ''}>${esc(c.label)}</option>`).join('')}</select><button class="btn sm primary" id="web-switch" ${busy ? 'disabled' : ''}>Switch the ticked servers</button></div>
    <p class="small muted" id="web-lost"></p><p class="small muted">Choose one server above this page to see what a switch changes for its sites, and its log.</p>`,
    '',
    'web-servers',
  );
};

const bindWebServers = (content, ui, fleet) => {
  const choice = content.querySelector('#web-choice');
  if (!choice) return;
  const lost = () => {
    const names = fleet.choices.find((c) => c.stack === choice.value)?.unavailable || [];
    content.querySelector('#web-lost').textContent = names.length ? `Not available on it: ${names.join(', ')}` : '';
    return names;
  };
  choice.onchange = lost;
  lost();
  content.querySelector('#web-switch').onclick = async (e) => {
    const nodes = [...content.querySelectorAll('[data-web-node]:checked')].map((b) => Number(b.dataset.webNode));
    if (!nodes.length) return ui.toast('Tick at least one server');
    const names = fleet.servers.filter((s) => nodes.includes(s.id)).map((s) => s.name);
    const label = choice.selectedOptions[0].textContent;
    if (
      !confirm(
        `Use ${label} on ${names.join(', ')}? Sites on each server are briefly unavailable while it is switched.${lost().length ? `\n\nNot available on it: ${lost().join(', ')}.` : ''}`,
      )
    )
      return null;
    e.target.disabled = true;
    try {
      const r = await ui.api('/api/server/webstacks', { method: 'POST', ...j({ stack: choice.value, nodes }) });
      ui.toast(r.switching ? `Started: ${r.message}` : 'Saved: these servers run it already');
      ui.renderSoon(2000);
    } catch (error) {
      if (!error.shown) ui.toast(error.message);
      e.target.disabled = false;
    }
    return null;
  };
  // Until the last one is done.
  if (fleet.servers.some((s) => s.job === 'queued' || s.job === 'running')) ui.renderSoon(10000);
};

async function serverConfigPage(content, ui, section) {
  const { esc } = ui;
  const mail = section === 'mail';
  // Another server: its web server and log retention only. The other cards are about the panel's own.
  const own = !mail && !ui.state.server;
  const none = Promise.resolve(null);
  const get = (path, want) => (want ? ui.api(path).catch(() => null) : none);
  // Asked together, because each one waits for the server. What depends on an answer follows below.
  const [time, upd, skel, addr, drift, logret, stack, fleet, watch, postfix, scanners, mscan, smtp, relay, mtls] =
    await Promise.all([
      get('/api/server/time', own),
      get('/api/server/updates', own),
      get('/api/server/skeleton', own),
      get('/api/server/address', own),
      get('/api/server/drift', own),
      get('/api/server/log-retention', !mail),
      get('/api/server/webstack', !mail),
      get('/api/server/webstacks', !mail), // the web server of every server at once, when there is another one
      get('/api/server/watchdog', !mail),
      get('/api/server/config/postfix', mail),
      get('/api/mail/scanners', mail),
      get('/api/mail/mailscanner', mail),
      get('/api/mail/smtp-checks', mail),
      get('/api/mail/relay', mail),
      get('/api/mail/tls', mail),
    ]);
  const many = own && fleet?.servers?.some((s) => !s.isLocal);
  const nginx =
    stack && (many ? fleet.servers.some((s) => s.stack === 'nginx_apache') : stack.stack === 'nginx_apache');
  const [ngx, lsws] = await Promise.all([get('/api/server/nginx', nginx), get('/api/server/litespeed', stack)]);
  const lsa = await get('/api/server/lsadmin', own && lsws?.product);
  content.innerHTML = mail
    ? ui.head(
        'Mail server settings',
        'Spam and virus checks, SMTP checks, mail TLS and Postfix settings for the whole server.',
      ) +
      card(
        'Two ways to scan mail',
        '<p class="small"><strong>Spam and virus checks during delivery</strong> run SpamAssassin and ClamAV while the sending server is still connected: spam is scored and tagged, infected mail is refused before it is accepted.</p><p class="small"><strong>MailScanner</strong> scans mail after it is accepted, from a hold queue, with the same SpamAssassin and ClamAV, and can quarantine messages and send digests (Mail filtering). Only one runs at a time: turning MailScanner on replaces the checks during delivery, and turning it off brings them back. Pick the first for a light setup, MailScanner when you need quarantine.</p>',
      )
    : ui.head(
        'Server configuration',
        'Clock and NTP, panel updates, the web server, the new-account skeleton and service settings.',
      );
  if (logret) {
    const mb = (n) => (n ? `${Math.round(n / 1048576)} MB` : '?');
    const sz = logret.sizes || {};
    const unit = { daily: 'days', weekly: 'weeks', monthly: 'months' }[logret.period] || 'rotations';
    content.innerHTML += card(
      'Log retention',
      `<p class="small muted">How long the web logs (every site's access and error log), the system and mail logs and PHP-FPM's logs are kept. Now: rotated ${esc(logret.period)}, ${esc(String(logret.rotate))} old ones kept (${esc(String(logret.rotate))} ${unit})${logret.compress ? ', compressed' : ''}. Space used: web logs ${mb(sz.web)}, all of /var/log ${mb(sz.all)}. Services with their own rule (MariaDB) keep it.</p>
      <div class="grid cols-2"><div class="field"><label>Rotate</label><select id="logret-period">${['daily', 'weekly', 'monthly'].map((p) => `<option value="${p}" ${p === logret.period ? 'selected' : ''}>${p}</option>`).join('')}</select></div>${ui.field('logret-rotate', 'Old logs kept (1 to 400)', String(logret.rotate), 'number')}</div>
      <label class="small" style="display:block"><input type="checkbox" id="logret-compress" ${logret.compress ? 'checked' : ''}> Compress old logs</label>`,
      '<button class="btn sm primary" id="logret-save">Save</button>',
    );
  }
  if (drift) {
    const rep = drift.report || {};
    const items = rep.items || [];
    const rows = items
      .map(
        (d) =>
          `<tr><td class="small" data-i18n>${esc(d.kind)}</td><td class="mono small">${esc(d.name)}</td><td class="small" data-i18n>${esc(d.problem)}</td><td class="small">${esc(d.node)}</td><td>${['site', 'dns zone', 'mail domain'].includes(d.kind) && String(d.problem).startsWith('in the panel') ? `<button class="btn sm" data-drift-kind="${esc(d.kind)}" data-drift-name="${esc(d.name)}">Write again</button>` : ''}</td></tr>`,
      )
      .join('');
    const when = rep.checked ? new Date(rep.checked).toLocaleString() : 'never';
    content.innerHTML += card(
      'Panel and server in step',
      `<p class="small muted">Every 6 hours the panel compares its accounts, sites, DNS zones and mail domains with what the server has. Differences are listed. Write again re-creates a site, zone or mail domain the server is missing from the panel's data; what only the server has is left for you to check (removing it could delete data). Last check: ${esc(when)}${drift.checking ? ' (a check is running)' : ''}.</p>${(rep.unreachable || []).length ? `<p class="small" style="color:var(--danger)">Not reached: ${esc(rep.unreachable.join('; '))}</p>` : ''}${items.length ? `<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Name</th><th>Problem</th><th>Server</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : rep.checked ? '<p class="small">No differences.</p>' : ''}`,
      '<button class="btn sm" id="drift-check">Check now</button>',
    );
  }
  if (addr) {
    const own = (addr.addresses || []).map((a) => a.address).filter((a) => !a.startsWith('127.'));
    const free = own.filter((a) => !(addr.reserved || []).includes(a));
    content.innerHTML += card(
      'Server IP address',
      `<p class="small muted">The public IPv4 address of this server. DNS zones made from now on (new accounts, migrations) point their A records (the domain, ns1, ns2, mail) to it. Existing zones keep their records: change those under DNS.${addr.serverIp ? '' : ' <strong>Not set: new zones point to 127.0.0.1, which no one outside can reach.</strong>'}</p><div class="field"><label for="server-ip">IP address</label><input id="server-ip" value="${esc(addr.serverIp || free[0] || '')}" list="server-ip-list" inputmode="decimal" autocomplete="off"><datalist id="server-ip-list">${free.map((a) => `<option value="${esc(a)}">`).join('')}</datalist></div><p class="small muted">Addresses on this server: <span class="mono">${esc(own.join(', ') || 'none found')}</span>. Behind NAT, enter the public address instead.</p>`,
      '<button class="btn sm primary" id="server-ip-save">Save</button>',
    );
  }
  if (own)
    content.innerHTML += `<div class="grid cols-2">${card('Server time', `<p class="small">Now: <span class="mono">${esc(time.now)}</span> · ${time.synchronized ? 'synchronised' : 'not synchronised'}</p><div class="field"><label for="tz">Time zone</label><input id="tz-q" type="search" placeholder="Search time zones" aria-label="Search time zones" style="margin-bottom:6px"><select id="tz">${(time.zones?.length ? time.zones : Intl.supportedValuesOf ? Intl.supportedValuesOf('timeZone') : ['UTC']).map((z) => `<option value="${esc(z)}" ${z === time.timezone ? 'selected' : ''}>${esc(z.replaceAll('_', ' '))}</option>`).join('')}</select></div><div class="field"><label>NTP servers (comma separated, empty = distribution default)</label><input id="ntp" value="${esc((time.servers || []).join(', '))}"></div>${pre(ui, time.sources || '')}`, '<button class="btn sm" id="time-sync">Sync now</button> <button class="btn sm primary" id="time-save">Save</button>')}
    ${card(
      'Panel updates',
      `<p class="small">Installed ${esc(upd.current)}${upd.latest ? ` · latest ${esc(upd.latest.version || upd.latest)}` : ''}${upd.checkError ? ` · ${esc(upd.checkError)}` : ''}</p>${upd.status ? `<p class="small">Last update: ${esc(upd.status.state)} ${esc(upd.status.from)} → ${esc(upd.status.to)}<br><span class="muted">${esc(upd.status.message || '')}</span></p>` : ''}<div class="grid cols-2"><div class="field"><label>Mode</label><select id="upd-mode">${['manual', 'notify', 'auto'].map((m) => `<option ${m === upd.mode ? 'selected' : ''}>${m}</option>`).join('')}</select></div><div class="field"><label>Hour (UTC)</label><input id="upd-hour" type="number" min="0" max="23" value="${upd.hour}"></div></div><div class="grid cols-2"><div class="field"><label>Release URL</label><input id="upd-url" value="${esc(upd.url)}"></div><div class="field"><label>Channel</label><select id="upd-channel">${[
        ['', 'URL as given'],
        ['stable', 'stable'],
        ['edge', 'edge (early releases)'],
      ]
        .map(([v, l]) => `<option value="${v}" ${v === (upd.channel || '') ? 'selected' : ''}>${l}</option>`)
        .join('')}</select></div></div>`,
      `<button class="btn sm" id="upd-check">Check</button> ${upd.available ? '<button class="btn sm primary" id="upd-install">Install</button>' : ''} <button class="btn sm" id="upd-save">Save</button>`,
    )}</div>`;
  if (own)
    content.innerHTML += card(
      'System updates',
      '<div id="os-updates"><p class="small muted">Reading the package list…</p></div>',
    );
  if (scanners) {
    const task = scanners.task || {};
    const row = (key, name, note) => {
      const x = scanners[key] || {};
      const state = x.enabled
        ? ui.badge('active')
        : x.milter
          ? `<span class="small">on, but ${x.running ? 'Postfix cannot reach it' : 'not running'}</span>`
          : '<span class="small muted">off</span>';
      return `<tr><td><strong>${name}</strong><div class="small muted">${note}</div></td><td>${state}${x.installed ? '' : '<div class="small muted" data-i18n>not installed</div>'}</td><td><button class="btn sm${x.milter ? ' danger' : ' primary'}" data-scan="${key}|${x.milter ? 'off' : 'on'}" ${task.busy ? 'disabled' : ''}>${x.milter ? 'Turn off' : 'Turn on'}</button></td></tr>`;
    };
    content.innerHTML += card(
      'Spam and virus checks during delivery',
      `<p class="small muted">Optional and server-wide. Without them mail still gets SPF, DKIM and DMARC checks, and the SMTP checks below. Turning one on installs it when missing and can take several minutes.</p>${task.busy ? '<p class="small"><strong>A change is running.</strong> Reload this page to see when it ends.</p>' : ''}${task.error ? `<p class="small" style="color:var(--danger)">Last change failed: ${esc(task.error)}</p>` : ''}<div class="table-wrap"><table><tbody>${row('spam', 'Spam filter', 'SpamAssassin, about 350 MB of memory. Scores and tags incoming mail.')}${row('antivirus', 'Antivirus', 'ClamAV, about 1.2 to 1.5 GB of memory. Rejects infected incoming mail.')}</tbody></table></div>`,
      '',
      'spam-checks',
    );
  }
  if (smtp) {
    const custom = smtp.rbls.filter((z) => !smtp.known.includes(z));
    content.innerHTML += card(
      'SMTP checks',
      `<p class="small muted">Server-wide, applied when a sending server connects. Mail from signed-in users is not checked.</p>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-grey" ${smtp.greylisting ? 'checked' : ''}> Greylisting: unknown senders are asked to retry later (delays their first message by a few minutes)</label>
      <p class="small" style="margin:10px 0 4px"><strong>DNS blocklists</strong>: mail from a listed server is rejected.</p>
      <label class="small" style="display:block"><input type="checkbox" data-smtp-rbl="zen.spamhaus.org" ${smtp.rbls.includes('zen.spamhaus.org') ? 'checked' : ''}> Spamhaus ZEN (zen.spamhaus.org). Free for small, non-commercial use. Spamhaus does not answer public resolvers such as 8.8.8.8, and then nothing is rejected: use a local resolver, or a Spamhaus DQS zone below.</label>
      <label class="small" style="display:block"><input type="checkbox" data-smtp-rbl="bl.spamcop.net" ${smtp.rbls.includes('bl.spamcop.net') ? 'checked' : ''}> SpamCop (bl.spamcop.net)</label>
      <div class="field" style="margin-top:8px"><label>Other blocklists, one per line: zone, or zone=127.0.0.N to match one answer</label><textarea id="smtp-custom" rows="3">${esc(custom.join('\n'))}</textarea></div>
      ${ui.field('smtp-archive', 'Copy every message to (empty = off)', smtp.archive || '')}
      <div class="grid cols-2">${ui.field('smtp-sendlimit', 'Messages per hour per domain, signed-in senders (0 = no limit)', String(smtp.sendLimitPerHour || 0), 'number')}${ui.field('smtp-spamrcpt', 'Spammer alert: different recipients per hour per login (0 = off)', String(smtp.spamRcptPerHour || 0), 'number')}</div>
      <p class="small muted">Over the limit, further mail from signed-in users is refused until the next hour (their mail app retries) and the admin is alerted. Mail from an account's scripts (PHP mail(), sendmail) over the limit is kept in the account's Outgoing mail list until an admin sends or deletes it; it no longer leaves by itself the next hour. Programs that send over local SMTP without signing in are refused over the limit. A package or an account can have its own limit for scripts and programs (Packages, Isolation).</p>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-autohold" ${smtp.autoHold ? 'checked' : ''}> Hold automatically: a mailbox over the spammer threshold, an account whose scripts reach the hourly limit or the spammer threshold, or an account with 5 outgoing spam messages caught in an hour is held, its mail already in the queue is moved to its Outgoing mail list, and the admin is notified.</label>
      <p class="small" style="margin:10px 0 4px"><strong>Hardening</strong></p>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-tlsauth" ${smtp.tlsAuthOnly ? 'checked' : ''}> Require TLS before passwords on port 25. Ports 587 and 465 always do; webmail is switched to STARTTLS. Devices and scripts that sign in on port 25 without TLS (printers, old SMTP plugins) must then use STARTTLS or port 587.</label>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-helo" ${smtp.heloChecks ? 'checked' : ''}> HELO checks: outside servers must greet with a valid, full hostname. Signed-in users are exempt.</label>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-slow" ${smtp.slowFailures ? 'checked' : ''}> Dictionary attack protection: after 5 errors in one connection (such as unknown addresses) each further one waits 3 s, after 15 the client is disconnected; at most 120 connections a minute per address (also on 587 and 465).</label>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-host" ${smtp.rejectHostname ? 'checked' : ''}> Refuse outside mail sent to the server's hostname (such as root@${esc(smtp.hostname || 'the hostname')}), except postmaster@ and abuse@. Local programs still can; bounces to scripts that send as user@ the hostname are lost.</label>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-srs" ${smtp.srs ? 'checked' : ''}> SRS for forwarders: mail from outside that a forwarder sends on to another server gets a sender at ${esc(smtp.hostname || 'the hostname')} (SRS0=…), so SPF passes there; bounces come back here and go to the original sender.</label>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-outspam" ${smtp.outgoingSpamScan ? 'checked' : ''}> Scan outgoing mail: spam sent from this server (signed-in users, scripts) to other servers is kept in the sending account's Outgoing mail list instead of leaving. Needs the SpamAssassin check above.</label>
      <label class="small" style="display:block"><input type="checkbox" id="smtp-othersenders" ${smtp.allowOtherSenders ? 'checked' : ''}> Allow sender addresses of other accounts: a mailbox or script may send as an address at a mail domain of another account on this server. Off, such mail is refused or kept in the sending account's Outgoing mail list.</label>
      ${ui.field('smtp-maxrcpt', 'Recipients per message, at most (0 = Postfix default, 1000; else 10 to 1000)', String(smtp.maxRecipients || 0), 'number')}
      <button class="btn sm primary" id="smtp-save">Save</button>`,
      '',
      'smtp-checks',
    );
  }
  if (relay) {
    content.innerHTML += card(
      'Smarthost (outgoing relay)',
      `<p class="small muted">Off: mail leaves directly to each recipient's server. On: all mail for other servers leaves through this relay, signed in with the username and password (TLS is required for every connection to the relay). Mail from the account's IP address must be off.</p>
      <label class="small" style="display:block"><input type="checkbox" id="relay-on" ${relay.enabled ? 'checked' : ''}> Send outgoing mail through a smarthost</label>
      <div class="grid cols-2">${ui.field('relay-host', 'Relay host name or IP', relay.host || '')}${ui.field('relay-port', 'Port (587 with STARTTLS, or 25)', String(relay.port || 587), 'number')}</div>
      <div class="grid cols-2">${ui.field('relay-user', 'Username', relay.username || '')}${ui.field('relay-pass', relay.hasPassword ? 'Password (empty = keep the saved one)' : 'Password', '', 'password')}</div>
      <button class="btn sm primary" id="relay-save">Save</button>`,
    );
  }
  if (mtls) {
    const m = mtls.main || {};
    const day = (t) => (t ? esc(String(t).slice(0, 10)) : '?');
    const mainLine = !m.path
      ? '<strong style="color:var(--danger)">none: mail has no TLS</strong>'
      : `<span class="mono">${esc((m.names || []).join(', ') || m.path)}</span> · valid until ${day(m.notAfter)}${m.automatic ? ' · picked automatically' : ''}${m.selfSigned ? ' · <strong>self-signed</strong>: mail apps warn' : ''}${m.coversHostname === false ? ` · <strong>does not cover ${esc(mtls.hostname)}</strong>` : ''}`;
    content.innerHTML += card(
      'Mail TLS',
      `<p class="small muted">Picked by name from the panel's SSL certificates: a valid certificate for the mail hostname (${esc(mtls.hostname)}) becomes the main one, and each mail domain with its own certificate (for example.com or mail.example.com) gets it when a mail app asks for that name. Checked hourly and after each certificate is issued. Certificates issued here (AutoSSL or Issue) also cover mail.&lt;domain&gt; when that name points at this server.</p>
      <p class="small">Main certificate: ${mainLine}</p>
      <p class="small">Domains with their own: ${(mtls.domains || []).map((d) => `<span class="mono">${esc(d.name)}</span> (until ${day(d.notAfter)})`).join(', ') || '<span class="muted">none</span>'}</p>
      ${mtls.hostnamePublic ? '' : `<p class="small muted">${esc(mtls.hostname)} is not a public name, so no certificate can be issued for it: set the server hostname first.</p>`}`,
      `<button class="btn sm${m.automatic && !m.selfSigned && m.coversHostname ? '' : ' primary'}" id="mtls-host" ${mtls.hostnamePublic ? '' : 'disabled'}>Issue certificate for ${esc(mtls.hostname)}</button>`,
    );
  }
  if (mscan) {
    const t = mscan.task || {};
    const st = mscan.settings || { orgName: '', virusScanning: true };
    const state = mscan.disabling
      ? '<strong style="color:var(--danger)">turning off did not finish: turn it off again</strong>'
      : mscan.engine
        ? mscan.running && mscan.holding
          ? ui.badge('active')
          : `<strong style="color:var(--danger)">${mscan.running ? 'not holding incoming mail' : 'not running: incoming mail waits in the hold queue'}</strong>`
        : '<span class="muted">off</span>';
    const body = `<p class="small muted">MailScanner (upstream ${esc(mscan.pinned)}, GPL) takes incoming mail from Postfix's hold queue and scans it with SpamAssassin and, when ClamAV runs, for viruses (infected attachments are removed). It replaces the scanner milters above. What happens to spam and viruses is decided under Mail filtering: its log, quarantine, policies, lists and spam learning work on MailScanner's results, so turn Mail filtering on too. BoxTrapper, mailing lists and the diagnostic inbox keep working. The first start installs it with the Perl modules it needs. If MailScanner stops, incoming mail waits in the hold queue (nothing is lost, but nothing is delivered, mail alerts included) until it runs again or is turned off here.</p>
      <p class="small">State: ${state}${mscan.installed ? ` · installed ${esc(mscan.version || '')}` : ' · not installed'} · held now: ${mscan.held}${mscan.held ? ` · the oldest for ${Math.round(mscan.oldestHeldSeconds / 60)} min` : ''}${mscan.clamd ? '' : ' · ClamAV not running: no virus scan'}</p>
      ${t.busy ? `<p class="small"><strong>Working:</strong> <span>${esc(t.step || '')}</span> <span>Reload to follow.</span></p>` : ''}${t.error ? `<p class="small" style="color:var(--danger)">Last change failed: ${esc(t.error)}</p>` : ''}
      <div class="grid cols-2"><div class="field"><label>Organisation name (in headers)</label><input id="ms-org" value="${esc(st.orgName)}"></div><div class="field"><label>Virus scan</label><label class="small"><input type="checkbox" id="ms-av" ${st.virusScanning ? 'checked' : ''}> with ClamAV when it runs</label></div></div>
      ${t.lint ? `<details><summary class="small">Last configuration check</summary>${pre(ui, t.lint)}</details>` : ''}`;
    const dis = t.busy ? 'disabled' : '';
    content.innerHTML += card(
      'MailScanner (scanning after delivery, with quarantine)',
      body,
      mscan.engine || mscan.disabling
        ? `<button class="btn sm primary" id="ms-save" ${dis}>Save settings</button> <button class="btn sm danger" id="ms-off" ${dis}>Turn off</button>`
        : `${mscan.installed ? `<button class="btn sm" id="ms-save" ${dis}>Save settings</button> ` : ''}<button class="btn sm primary" id="ms-on" ${dis}>Turn on</button>`,
    );
  }
  if (many) content.innerHTML += webServersCard(ui, fleet);
  if (stack) {
    const task = stack.task || {};
    const busy = task.busy;
    // One card: the stack in use shows its own controls (restart, WebAdmin, NGINX settings)
    // under its row; LiteSpeed Enterprise's licence sits under its row, as it is needed
    // before the switch to it.
    const lsControls = () => {
      const name = lsws.product === 'openlitespeed' ? 'OpenLiteSpeed' : 'LiteSpeed Enterprise';
      let h = `<p class="small"><strong>${esc(name)} ${esc(lsws.productVersion || '')}</strong> ${ui.badge(lsws.productRunning ? 'running' : 'stopped')}</p><div class="row" style="gap:8px;flex-wrap:wrap"><button class="btn sm" id="ls-restart" ${lsws.productRunning ? '' : 'disabled'}>Restart ${esc(name)}</button><button class="btn sm" id="ls-php-restart" ${lsws.productRunning ? '' : 'disabled'}>Restart PHP processes</button></div><p class="small muted">Restart is graceful: open connections finish first. Restarting PHP processes makes every site load changed PHP settings and extensions.</p>`;
      if (lsa && lsa.installed) {
        h += `<h4>WebAdmin console</h4><p class="small muted">${lsa.enabled ? '<strong>On</strong>' : 'Off'}<br>Settings the panel manages (sites, listeners, PHP handlers) are rewritten by the panel, so change those in the panel. The console listens on this server only; the panel opens it through a gate on port ${esc(lsa.gatePort || '')}, for administrators signed in here. It asks for its own login (user <span class="mono">admin</span>). The gate uses a self-signed certificate, so the browser warns the first time.</p>${lsa.loopback ? '' : '<p class="small" style="color:var(--danger)">The console is not limited to this server (admin listener is not 127.0.0.1:7080).</p>'}${lsa.gate ? '' : '<p class="small muted">The gate is turned off (OTONO_LSADMIN_ADDR=off).</p>'}`;
        h += `<div class="row" style="gap:8px;flex-wrap:wrap">${lsa.enabled ? '<button class="btn sm danger" id="lsa-toggle" data-on="0">Turn off</button>' : '<button class="btn sm primary" id="lsa-toggle" data-on="1">Turn on</button>'}${lsa.enabled ? `<button class="btn sm" id="lsa-pw">Set WebAdmin password</button><button class="btn sm primary" id="lsa-open" ${lsa.gate && lsa.running ? '' : 'disabled'}>Open WebAdmin</button>` : ''}</div>`;
      }
      return h;
    };
    const lsLicence = () => {
      const lt = lsws.task || {};
      const state = lsws.installed
        ? `${lsws.licensed ? (lsws.trial ? 'Trial key' : 'Serial number') : 'No licence'} · lsphp ${esc((lsws.versions || []).join(', ') || 'none')}`
        : 'Not installed. It needs a licence from LiteSpeed, which limits the number of domains it serves: install it here, then switch to it. LiteSpeed and its PHP run outside SELinux confinement.';
      return `<h4>Licence</h4><p class="small">${state}</p>${lt.busy ? '<p class="small"><strong>Installing…</strong> The log below updates by itself.</p>' : ''}${lt.error ? `<p class="small" style="color:var(--danger)">Last install failed: ${esc(lt.error)}</p>` : ''}${(lt.log || []).length ? `<details ${lt.busy || lt.error ? 'open' : ''}><summary class="small">${lt.busy ? 'Progress' : 'Log of the last install'}</summary><pre id="lsws-log" class="mono small" style="max-height:260px;overflow:auto;white-space:pre-wrap">${esc(lt.log.join('\n'))}</pre></details>` : ''}<div class="row" style="gap:8px;flex-wrap:wrap;align-items:center"><input id="lsws-serial" type="password" autocomplete="off" placeholder="Serial number" style="max-width:260px"><button class="btn sm primary" id="lsws-serial-go" ${lt.busy ? 'disabled' : ''}>${lsws.installed ? 'Change licence' : 'Install with serial'}</button><button class="btn sm" id="lsws-trial-go" ${lt.busy ? 'disabled' : ''}>${lsws.installed ? 'Use a trial key' : 'Install with a 15-day trial'}</button>${lsws.installed ? '<button class="btn sm" id="lsws-check">Check licence status</button>' : ''}</div><div id="lsws-licence" class="small muted"></div>`;
    };
    const ngxSettings = () => {
      const labels = {
        worker_connections: 'Worker connections',
        keepalive_timeout: 'Keep-alive timeout (s)',
        client_max_body_size: 'Max upload size (MB)',
        proxy_read_timeout: 'Backend read timeout (s)',
        proxy_send_timeout: 'Backend send timeout (s)',
        client_body_timeout: 'Client body timeout (s)',
      };
      return `<h4>NGINX settings</h4><p class="small muted">Server-wide settings of the NGINX front. Every change is tested with nginx -t and undone if it fails.</p><div class="grid cols-2">${Object.keys(
        labels,
      )
        .map(
          (k) =>
            `<div class="field"><label>${labels[k]}</label><input type="number" data-ngx="${k}" min="${ngx.limits[k][0]}" max="${ngx.limits[k][1]}" value="${ngx.values[k]}"></div>`,
        )
        .join(
          '',
        )}</div><label class="small"><input type="checkbox" id="ngx-tokens" ${ngx.serverTokens ? 'checked' : ''}> Show the NGINX version in headers and error pages</label><div class="row" style="gap:8px;margin-top:8px"><button class="btn sm" id="ngx-purge">Clear page cache of all sites</button><button class="btn sm primary" id="ngx-save">Save</button></div>`;
    };
    const controls = (o, cur) => {
      if (o.stack === 'lsws') {
        if (!lsws || lsws.olsInUse) return '';
        return (cur && lsws.product === 'lsws' ? lsControls() : '') + lsLicence();
      }
      if (!cur) return '';
      if (o.stack === 'openlitespeed' && lsws && lsws.product === 'openlitespeed') return lsControls();
      if (o.stack === 'nginx_apache' && ngx && !many) return ngxSettings();
      return '';
    };
    const opt = (o) => {
      const cur = o.stack === stack.stack;
      const notes = [`${o.sites} site${o.sites === 1 ? '' : 's'}`, `engines: ${o.engines.join(', ')}`];
      if (!cur && o.movedToApache)
        notes.push(
          `${o.movedToApache} moved to ${{ openlitespeed: 'OpenLiteSpeed', lsws: 'LiteSpeed Enterprise' }[o.engines[0]] || 'Apache'}`,
        );
      if (!cur && o.cacheAccounts) notes.push(`page cache off for ${o.cacheAccounts} account(s)`);
      if (!cur && o.webdiskAccounts) notes.push(`Web Disk stops for ${o.webdiskAccounts} account(s)`);
      const named = (list) => `${list.slice(0, 5).join(', ')}${list.length > 5 ? ` and ${list.length - 5} more` : ''}`;
      if (!cur && o.phpExtensionSites?.length)
        notes.push(
          `${o.phpExtensionSites.length} site(s) lose their own PHP extension choices (an extension they turned off is on again): ${named(o.phpExtensionSites)}`,
        );
      // OpenLiteSpeed and LiteSpeed Enterprise both live in /usr/local/lsws: one blocks the other.
      // The switch to OpenLiteSpeed moves LiteSpeed Enterprise aside (licence kept); the way back
      // needs Enterprise's serial, so it goes through Apache and the licence under its row.
      const blocked =
        lsws && o.stack === 'openlitespeed' && lsws.installed && stack.stack === 'lsws'
          ? 'Switch to Apache first: LiteSpeed Enterprise serves the sites now'
          : lsws && o.stack === 'lsws' && lsws.olsInUse
            ? 'Switch to Apache first, then install LiteSpeed Enterprise with its serial here'
            : '';
      if (blocked) notes.push(blocked);
      else if (lsws && o.stack === 'openlitespeed' && lsws.installed)
        notes.push('Switching removes LiteSpeed Enterprise; its files and licence key are kept on the server');
      const extra = controls(o, cur);
      return `<tr><td><strong>${esc(o.label)}</strong>${o.unavailable.length ? `<div class="small muted" data-i18n>Not available: ${esc(o.unavailable.join(', '))}</div>` : ''}<div class="small muted" data-i18n>${esc(notes.join(' · '))}</div>${extra ? `<div style="margin-top:10px">${extra}</div>` : ''}</td><td style="vertical-align:top">${cur ? ui.badge('active') : ''}</td><td style="vertical-align:top">${cur ? '' : `<button class="btn sm primary" data-stack="${esc(o.stack)}" ${busy || blocked ? 'disabled' : ''}>Switch</button>`}</td></tr>`;
    };
    if (many && ngx) content.innerHTML += card('NGINX on every server that runs it', ngxSettings());
    content.innerHTML += card(
      many ? 'Web server of the panel’s own server' : 'Web server',
      `${stack.panelOnly ? '<p class="small">This server runs the panel only: it has no sites, so its web server changes nothing for them. Switch the servers for accounts under Web servers above.</p>' : ''}<p class="small muted">One stack serves every site on this server. A switch renders all sites for the new stack, checks that each one answers as before, and goes back to the old stack if any does not. Web servers the new stack does not use are turned off but stay installed, so switching back is quick.</p>${busy ? `<p class="small"><strong>Switching to ${esc(task.target || '')}…</strong> The log below updates by itself.</p>` : ''}${task.error ? `<p class="small" style="color:var(--danger)">Last switch failed: ${esc(task.error)}</p>` : ''}${(task.log || []).length ? `<details ${busy || task.error ? 'open' : ''}><summary class="small">${busy ? 'Progress' : 'Log of the last switch'}</summary><pre id="stack-log" class="mono small" style="max-height:260px;overflow:auto;white-space:pre-wrap">${esc(task.log.join('\n'))}</pre></details>` : ''}<div class="table-wrap"><table><tbody>${(
        stack.options || []
      )
        .map(opt)
        .join('')}</tbody></table></div>`,
      '',
      'web-server',
    );
  }
  if (own)
    content.innerHTML += card(
      'New account skeleton',
      `<p class="small muted">Files in <span class="mono">${esc(skel.root)}</span> are copied into every new home.</p>${rows(ui, skel.items || [], ['Path', 'Size', ''], (f) => `<tr><td class="mono">${esc(f.path)}${f.type === 'dir' ? '/' : ''}</td><td>${f.type === 'dir' ? '' : f.size}</td><td>${f.type === 'dir' ? '' : `<button class="btn sm" data-sk-edit="${esc(f.path)}">Edit</button> `}<button class="btn sm danger" data-sk-del="${esc(f.path)}">Delete</button></td></tr>`, 'The skeleton is empty.')}`,
      '<button class="btn sm primary" id="sk-add">Add file</button>',
    );
  if (watch) {
    // One PHP-FPM master per account and version: only the ones that need a look are listed.
    const all = watch.items || [];
    const isFPM = (x) => x.service.startsWith('otono-php') || x.service.startsWith('otono-redis-');
    const fpm = all.filter(isFPM);
    const shown = all.filter((x) => !isFPM(x) || x.state !== 'active' || !x.monitored || x.attempts);
    content.innerHTML += card(
      'Service watchdog',
      `<p class="small muted">It watches the services of the server chosen above this page. Every server has a watchdog of its own, which is always on, also while the panel is away. Every minute a crashed service is restarted (back-off 1 to 32 minutes, 6 tries). A service stopped on purpose is left alone.${fpm.length ? ` ${fpm.length} account service(s) (PHP-FPM masters, Redis) are watched too; only those that are down, restarted or not watched are listed.` : ''}</p>${rows(
        ui,
        shown,
        ['Service', 'State', 'Restarts', 'Watched'],
        (x) =>
          `<tr><td class="mono">${esc(x.service)}</td><td>${ui.badge(x.state || 'unknown')}</td><td class="small" data-i18n>${x.attempts ? `${x.attempts}${x.gaveUp ? ' (gave up)' : ''}${x.lastError ? `<div class="muted">${esc(x.lastError)}</div>` : ''}` : ''}</td><td><input type="checkbox" data-wd="${esc(x.service)}" ${x.monitored ? 'checked' : ''}></td></tr>`,
        'No enabled services.',
      )}`,
    );
  }
  if (own)
    content.innerHTML += card(
      'Service configuration files',
      '<p class="small muted">Panel-managed include files; the service is checked and reloaded on save.</p>',
      '<button class="btn sm" data-cfg="apache">Apache</button> <button class="btn sm" data-cfg="dovecot">Dovecot</button> <button class="btn sm" id="fpm-global">PHP-FPM global</button>',
    );
  if (postfix)
    content.innerHTML += card(
      'Postfix settings',
      `<p class="small muted">Main settings. Only changed keys are sent.</p><div class="table-wrap" style="max-height:340px;overflow:auto"><table><tbody>${Object.entries(
        postfix.settings || {},
      )
        .map(
          ([k, v]) =>
            `<tr><td class="mono small">${esc(k)}</td><td><input class="mono small" style="width:100%" data-pf="${esc(k)}" value="${esc(v)}"></td></tr>`,
        )
        .join('')}</tbody></table></div>`,
      '<button class="btn sm primary" id="pf-save">Save changed</button>',
      'postfix-settings',
    );
  const lswsSend = async (trial, el) => {
    const serial = trial ? '' : (content.querySelector('#lsws-serial') || {}).value || '';
    if (!trial && !serial.trim()) return ui.toast('Enter the serial number');
    if (
      !lsws.installed &&
      !confirm(
        `Download LiteSpeed Web Server Enterprise and install it? Installing accepts the LiteSpeed licence agreement (EULA) for this server.${lsws.product === 'openlitespeed' ? ' The unused OpenLiteSpeed is uninstalled first, also when the serial is then refused; a later switch to it downloads it again.' : ''}`,
      )
    )
      return;
    if (
      trial &&
      !confirm("Ask LiteSpeed for a 15-day trial key for this server? It is tied to the server's IP address.")
    )
      return;
    el.disabled = true;
    try {
      await ui.api('/api/server/litespeed', {
        method: 'POST',
        ...j({ action: lsws.installed ? 'licence' : 'install', serial: serial.trim(), trial }),
      });
      ui.toast(lsws.installed ? 'Licence replaced' : 'Started: the install takes a few minutes');
      ui.renderSoon(lsws.installed ? 500 : 4000);
    } finally {
      el.disabled = false;
    }
  };
  const lsControl = async (action, question, el) => {
    if (!confirm(question)) return;
    el.disabled = true;
    try {
      await ui.api('/api/server/litespeed', { method: 'POST', ...j({ action }) });
      ui.toast('Done');
    } finally {
      el.disabled = false;
    }
  };
  on('ls-restart', (e) => lsControl('restart', 'Restart LiteSpeed gracefully?', e.target));
  on('ls-php-restart', (e) =>
    lsControl('php-restart', 'Restart the PHP processes of every site? Running requests finish first.', e.target),
  );
  on('lsws-serial-go', (e) => lswsSend(false, e.target));
  on('lsws-trial-go', (e) => lswsSend(true, e.target));
  on('lsws-check', async (e) => {
    e.target.disabled = true;
    const r = await ui.api('/api/server/litespeed?check=1').finally(() => (e.target.disabled = false));
    content.querySelector('#lsws-licence').innerHTML = (r.licence || []).map((l) => esc(l)).join('<br>') || 'No answer';
  });
  if (many) bindWebServers(content, ui, fleet);
  each(content, 'stack', async (v, el) => {
    const removesEnterprise = v === 'openlitespeed' && lsws?.installed;
    const target = (stack.options || []).find((o) => o.stack === v) || {};
    const lost = (target.phpExtensionSites || []).length;
    const warning =
      'Sites are briefly unavailable while the servers restart.' +
      (lost
        ? `\n\n${lost} site(s) lose PHP choices of their own on this web server (named in the list). The choices stay stored and return with a switch back.`
        : '') +
      (removesEnterprise
        ? '\n\nLiteSpeed Enterprise will be removed. Its files and licence key are moved to /var/lib/otono/lsws-removed-<time>/; going back needs a new install with your serial.'
        : '');
    const start = async (nodes) => {
      await ui.api('/api/server/webstack', { method: 'POST', ...j({ stack: v, nodes }) });
      ui.toast('Started: this can take several minutes');
      ui.renderSoon(4000);
    };
    // The other servers for accounts that run another web server. LiteSpeed Enterprise needs an install
    // and a licence on each server first, so it is chosen there.
    const here = ui.state.server || fleet?.servers?.find((s) => s.isLocal)?.id;
    const others = (v === 'lsws' ? [] : fleet?.servers || []).filter((s) => s.id !== here && s.stack !== v);
    if (others.length) {
      const lostThere = fleet.choices.find((c) => c.stack === v)?.unavailable || [];
      ui.openModal(
        `Use ${target.label || v} on other servers too?`,
        'Tick the servers that should follow this one. They are switched one after the other, each only when the one before it answers as before. With none ticked, only this server is switched.',
        `<p class="small" style="white-space:pre-line">${esc(warning)}</p>${others
          .map((s) => {
            const online = s.isLocal || s.status === 'online';
            return `<label style="display:flex;gap:8px;align-items:center;margin:8px 0"><input type="checkbox" name="node-${Number(s.id)}" ${online ? '' : 'disabled'}> <span><strong>${esc(s.name)}</strong> <span class="small muted">${esc(s.label)}, ${Number(s.sites)} site(s)${online ? '' : ', does not answer now'}</span></span></label>`;
          })
          .join(
            '',
          )}${lostThere.length ? `<p class="small muted">Not available on it: ${esc(lostThere.join(', '))}</p>` : ''}`,
        (values) => start(others.filter((s) => values[`node-${s.id}`]).map((s) => s.id)),
        'Switch',
      );
      return;
    }
    if (!confirm(`Switch the web server for every site on this server?\n\n${warning}`)) return;
    el.disabled = true;
    try {
      await start([]);
    } finally {
      el.disabled = false;
    }
  });
  // While the LiteSpeed install runs, its log follows the agent; the page is drawn again at the end.
  if (lsws?.task?.busy) {
    const followInstall = async () => {
      const box = content.querySelector('#lsws-log');
      if (!box || !box.isConnected) return;
      const now = await ui.api('/api/server/litespeed').catch(() => null);
      const t = now?.task || {};
      if (!t.busy) return ui.renderPage();
      const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 4;
      box.textContent = (t.log || []).join('\n');
      if (atEnd) box.scrollTop = box.scrollHeight;
      setTimeout(followInstall, 3000);
    };
    setTimeout(followInstall, 3000);
  }
  // While a switch runs, the progress log follows the agent; the page is drawn again at the end.
  if (stack?.task?.busy) {
    const follow = async () => {
      const box = content.querySelector('#stack-log');
      if (!box || !box.isConnected) return; // the page was left
      const st = await ui.api('/api/server/webstack').catch(() => null);
      const t = st?.task || {};
      if (!t.busy) return ui.renderPage();
      const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 4;
      box.textContent = (t.log || []).join('\n');
      if (atEnd) box.scrollTop = box.scrollHeight;
      setTimeout(follow, 3000);
    };
    setTimeout(follow, 3000);
  }
  each(content, 'scan', async (v, el) => {
    const [key, state] = v.split('|');
    if (state === 'off' && !confirm('Turn this scanner off? Incoming mail is no longer checked by it.')) return;
    el.disabled = true;
    try {
      await ui.api('/api/mail/scanners', { method: 'POST', ...j({ [key]: state === 'on' }) });
      ui.toast('Started: this can take several minutes');
      ui.renderSoon(4000);
    } finally {
      el.disabled = false;
    }
  });
  on('mtls-host', async () => {
    if (
      !confirm(
        `Request a certificate for ${mtls.hostname} from the CA in SSL/TLS settings? Port 80 must reach this server for that name. Renewed automatically.`,
      )
    )
      return;
    try {
      const got = await ui.api('/api/mail/tls/hostname', { method: 'POST' });
      ui.toast(
        got.queued
          ? 'Queued: the result shows under Jobs, and here a few minutes after it succeeds'
          : `${got.hostname} has a valid certificate; it is renewed by itself`,
      );
    } catch (e) {
      ui.toast(e.message);
    }
  });
  on('smtp-save', async () => {
    const rbls = [...content.querySelectorAll('[data-smtp-rbl]:checked')]
      .map((c) => c.dataset.smtpRbl)
      .concat(
        document
          .getElementById('smtp-custom')
          .value.split('\n')
          .map((x) => x.trim())
          .filter(Boolean),
      );
    try {
      await ui.api('/api/mail/smtp-checks', {
        method: 'PUT',
        ...j({
          greylisting: document.getElementById('smtp-grey').checked,
          rbls,
          archive: content.querySelector('[name="smtp-archive"]').value.trim(),
          sendLimitPerHour: Number(content.querySelector('[name="smtp-sendlimit"]').value) || 0,
          spamRcptPerHour: Number(content.querySelector('[name="smtp-spamrcpt"]').value) || 0,
          tlsAuthOnly: document.getElementById('smtp-tlsauth').checked,
          heloChecks: document.getElementById('smtp-helo').checked,
          slowFailures: document.getElementById('smtp-slow').checked,
          rejectHostname: document.getElementById('smtp-host').checked,
          srs: document.getElementById('smtp-srs').checked,
          outgoingSpamScan: document.getElementById('smtp-outspam').checked,
          autoHold: document.getElementById('smtp-autohold').checked,
          allowOtherSenders: document.getElementById('smtp-othersenders').checked,
          maxRecipients: Number(content.querySelector('[name="smtp-maxrcpt"]').value) || 0,
        }),
      });
      ui.toast('SMTP checks saved');
      ui.renderPage();
    } catch (e) {
      ui.toast(e.message);
    }
  });
  // The relay password is not the panel's: keep the browser from filling that in.
  const relayPass = content.querySelector('[name="relay-pass"]');
  if (relayPass) relayPass.autocomplete = 'new-password';
  on('relay-save', async () => {
    const val = (n) => content.querySelector(`[name="${n}"]`).value;
    try {
      await ui.api('/api/mail/relay', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: document.getElementById('relay-on').checked,
          host: val('relay-host').trim(),
          port: Number(val('relay-port')) || 587,
          username: val('relay-user').trim(),
          password: val('relay-pass'),
        }),
      });
      ui.toast('Smarthost saved');
      ui.renderPage();
    } catch (e) {
      ui.toast(e.message);
    }
  });
  const msSettings = () => ({
    orgName: document.getElementById('ms-org').value.trim(),
    virusScanning: document.getElementById('ms-av').checked,
  });
  const msPost = async (action, msg) => {
    try {
      await ui.api('/api/mail/mailscanner', {
        method: 'POST',
        ...j(action === 'disable' ? { action } : { action, settings: msSettings() }),
      });
      ui.toast(msg);
      ui.renderSoon(4000);
    } catch (e) {
      ui.toast(e.message);
    }
  };
  on('ms-on', () => {
    if (
      confirm(
        'Turn on MailScanner? It is installed when missing (packages, Perl modules from CPAN, the MailScanner RPM), then all incoming mail goes through it. The scanner milters stay off while it is on. Mail filtering goes on with it, for you and for every account.',
      )
    )
      msPost('enable', 'Started: this can take several minutes');
  });
  on('ms-off', () => {
    if (
      confirm(
        'Turn off MailScanner? Held mail is finished or released, and the scanner milters that were on before come back. Mail filtering goes off with it, for you and for every account; mail in quarantine cannot be opened until it is on again, and is still deleted after its number of days.',
      )
    )
      msPost('disable', 'Turning off');
  });
  on('ms-save', () => msPost('settings', 'Checking and saving'));
  on('lsa-toggle', async () => {
    const on = document.getElementById('lsa-toggle').dataset.on === '1';
    try {
      await ui.api('/api/server/lsadmin', { method: 'PUT', ...j({ enabled: on }) });
      ui.toast(on ? 'WebAdmin turned on' : 'WebAdmin turned off');
      ui.renderPage();
    } catch (e) {
      ui.toast(e.message);
    }
  });
  on('lsa-open', async () => {
    // Open the tab during the click, or the popup blocker stops it. It gets the one-time gate
    // address when the API answers.
    const tab = window.open('', '_blank');
    try {
      const r = await ui.api('/api/server/lsadmin/open', { method: 'POST' });
      if (tab) {
        // WebAdmin must not reach this panel through window.opener.
        tab.opener = null;
        tab.location.href = r.url;
      } else {
        window.location.href = r.url;
      }
    } catch (e) {
      if (tab) tab.close();
      ui.toast(e.message);
    }
  });
  on('lsa-pw', () =>
    ui.openModal(
      'Set WebAdmin password',
      'For the WebAdmin user admin. 12 to 72 characters.',
      ui.field('password', 'New password', '', 'password'),
      async (v) => {
        await ui.api('/api/server/lsadmin/password', { method: 'PUT', ...j({ password: v.password }) });
        ui.toast('WebAdmin password set');
      },
    ),
  );
  on('ngx-save', async () => {
    const values = {};
    content.querySelectorAll('[data-ngx]').forEach((i) => {
      values[i.dataset.ngx] = Number(i.value);
    });
    try {
      await ui.api('/api/server/nginx', {
        method: 'PUT',
        ...j({ values, serverTokens: document.getElementById('ngx-tokens').checked }),
      });
      ui.toast('NGINX settings saved and reloaded');
      ui.renderPage();
    } catch (e) {
      ui.toast(e.message);
    }
  });
  on('ngx-purge', async () => {
    if (!confirm('Clear the NGINX page cache of every site?')) return;
    const r = await ui.api('/api/server/nginx/cache/purge', { method: 'POST' });
    ui.toast(`Cache cleared for ${r.cleared} site(s)`);
  });
  content.querySelectorAll('[data-drift-kind]').forEach((b) =>
    b.addEventListener('click', async () => {
      try {
        await ui.api('/api/server/drift/repair', {
          method: 'POST',
          ...j({ kind: b.dataset.driftKind, name: b.dataset.driftName }),
        });
        ui.toast('Queued; check again when it is done');
      } catch (e) {
        ui.toast(e.message);
      }
    }),
  );
  on('logret-save', async () => {
    try {
      await ui.api('/api/server/log-retention', {
        method: 'PUT',
        ...j({
          period: document.getElementById('logret-period').value,
          rotate: Number(content.querySelector('[name="logret-rotate"]').value) || 0,
          compress: document.getElementById('logret-compress').checked,
        }),
      });
      ui.toast('Log retention saved');
      ui.renderPage();
    } catch (e) {
      ui.toast(e.message);
    }
  });
  on('drift-check', async () => {
    await ui.api('/api/server/drift', { method: 'POST', ...j({}) });
    ui.toast('Check queued');
    ui.renderPage();
  });
  on('server-ip-save', async () => {
    await ui.api('/api/server/address', {
      method: 'PUT',
      ...j({ serverIp: document.getElementById('server-ip').value.trim() }),
    });
    ui.toast('Server IP address saved');
    ui.renderPage();
  });
  // The search box narrows the long time zone list; Enter picks the first match.
  const tzQ = content.querySelector('#tz-q');
  if (tzQ) {
    const tzSel = content.querySelector('#tz');
    tzQ.oninput = () => {
      const t = tzQ.value.trim().toLowerCase().replaceAll(' ', '_');
      [...tzSel.options].forEach((o) => (o.hidden = !!t && !o.value.toLowerCase().includes(t)));
      const first = [...tzSel.options].find((o) => !o.hidden);
      if (first && tzSel.selectedOptions[0]?.hidden) tzSel.value = first.value;
    };
    tzQ.onkeydown = (e) => {
      if (e.key === 'Enter') e.preventDefault();
    };
  }
  on('time-save', async () => {
    await ui.api('/api/server/time', {
      method: 'PATCH',
      ...j({ timezone: document.getElementById('tz').value, servers: lines('ntp') }),
    });
    ui.toast('Time settings saved');
    ui.renderPage();
  });
  on('time-sync', async () => {
    await ui.api('/api/server/time', { method: 'PATCH', ...j({ timezone: time.timezone, syncNow: true }) });
    ui.toast('Synchronised');
    ui.renderPage();
  });
  if (own) osUpdatesCard(content.querySelector('#os-updates'), ui);
  on('upd-save', async () => {
    await ui.api('/api/server/updates', {
      method: 'PATCH',
      ...j({
        mode: document.getElementById('upd-mode').value,
        hour: Number(document.getElementById('upd-hour').value),
        url: document.getElementById('upd-url').value.trim(),
        channel: document.getElementById('upd-channel').value,
      }),
    });
    ui.toast('Saved');
    ui.renderPage();
  });
  on('upd-check', async () => {
    await ui.api('/api/server/updates/check', { method: 'POST' });
    ui.toast('Checked');
    ui.renderPage();
  });
  on('upd-install', async () => {
    if (!confirm('Install the update now? The panel restarts and rolls back if it does not come up healthy.')) return;
    await ui.api('/api/server/updates/install', { method: 'POST' });
    ui.toast('Update queued');
  });
  const skelEdit = async (path) => {
    const f = path ? await ui.api(`/api/server/skeleton?path=${encodeURIComponent(path)}`) : { content: '' };
    ui.openModal(
      path ? `Edit ${path}` : 'Add skeleton file',
      'Path relative to the skeleton folder.',
      ui.field('path', 'Path', path || 'public_html/') +
        ui.field('content', 'Content', f.content || '', 'textarea', false),
      async (v) => {
        await ui.api('/api/server/skeleton', {
          method: 'POST',
          ...j({ action: 'write', path: v.path, content: v.content }),
        });
        ui.toast('Saved');
        ui.renderPage();
      },
    );
  };
  on('sk-add', () => skelEdit(''));
  each(content, 'sk-edit', (p) => skelEdit(p));
  each(content, 'sk-del', async (p) => {
    if (!confirm(`Delete ${p}?`)) return;
    await ui.api('/api/server/skeleton', { method: 'POST', ...j({ action: 'delete', path: p }) });
    ui.toast('Deleted');
    ui.renderPage();
  });
  content.querySelectorAll('[data-wd]').forEach((box) =>
    box.addEventListener('change', async () => {
      await ui.api('/api/server/watchdog', {
        method: 'PATCH',
        ...j({ service: box.dataset.wd, monitor: box.checked }),
      });
      ui.toast(box.checked ? 'Watched' : 'Not watched');
    }),
  );
  each(content, 'cfg', async (target) => {
    const f = await ui.api(`/api/server/config/${target}`);
    ui.openModal(
      `Edit ${f.path}`,
      'Checked before reload; a failing file is not kept.',
      ui.field('content', 'Content', f.content || '', 'textarea', false),
      async (v) => {
        await ui.api(`/api/server/config/${target}`, { method: 'PUT', ...j({ content: v.content }) });
        ui.toast('Saved and reloaded');
      },
    );
  });
  on('fpm-global', () =>
    ui.openModal(
      'PHP-FPM global settings',
      'Pick the PHP version first.',
      ui.field('version', 'PHP version (for example 8.3)'),
      async (v) => {
        const r = await ui.api(`/api/php/fpm-global?version=${encodeURIComponent(v.version)}`);
        // As with the webhook secret: open the second dialog after openModal has closed the first.
        setTimeout(
          () =>
            ui.openModal(
              `PHP-FPM ${v.version} global`,
              'One key=value per line.',
              ui.field(
                'settings',
                'Settings',
                Object.entries(r.settings || {})
                  .map(([k, x]) => `${k}=${x}`)
                  .join('\n'),
                'textarea',
                false,
              ),
              async (w) => {
                const settings = Object.fromEntries(
                  w.settings
                    .split('\n')
                    .map((l) => l.split('='))
                    .filter((p) => p[0].trim())
                    .map(([k, ...x]) => [k.trim(), x.join('=').trim()]),
                );
                await ui.api('/api/php/fpm-global', { method: 'PUT', ...j({ version: v.version, settings }) });
                ui.toast('Saved');
              },
            ),
          50,
        );
      },
    ),
  );
  on('pf-save', async () => {
    const settings = {};
    content.querySelectorAll('[data-pf]').forEach((i) => {
      if (i.value !== postfix.settings[i.dataset.pf]) settings[i.dataset.pf] = i.value;
    });
    if (!Object.keys(settings).length) {
      ui.toast('Nothing changed');
      return;
    }
    await ui.api('/api/server/config/postfix', { method: 'PATCH', ...j({ settings }) });
    ui.toast('Postfix updated');
    ui.renderPage();
  });
}

// ---- Admin: reverse DNS -------------------------------------------------------------------
async function reverseDNS(content, ui) {
  const { esc } = ui;
  const [ptr, rz] = await Promise.all([ui.api('/api/server/ptr'), ui.api('/api/server/reverse-zones')]);
  content.innerHTML = ui.head(
    'Reverse DNS',
    'Whether each address of your servers has a PTR record that names it. The PTR record of an IP is set by whoever owns the IP block, usually your hosting provider: ask them to point it to the hostname below.',
  );
  content.innerHTML += card(
    'Addresses',
    `${(ptr.problems || []).map((p) => `<p class="small">${esc(p)}</p>`).join('')}${rows(ui, ptr.items || [], ['Server', 'Hostname', 'IP', 'PTR', 'Status'], (p) => `<tr><td>${esc(p.server)}</td><td class="mono">${esc(p.hostname)}</td><td class="mono">${esc(p.ip)}</td><td class="mono">${esc((p.ptr || []).join(', '))}</td><td>${p.confirmed ? ui.badge('active') : `<span class="small" data-i18n>${esc(p.problem)}</span><div class="small muted" data-i18n>${esc(p.advice)}</div>`}</td></tr>`, 'No public addresses.')}`,
  );
  // Hosting a reverse zone only helps when the provider delegated the block's reverse zone to
  // this server's name servers, which is rare: kept, but out of the way.
  content.innerHTML += card(
    'Delegated IP blocks',
    `<p class="small muted">Only if your provider delegated the reverse zone of a whole IP block (for example a /24) to this server's name servers. Without that delegation nobody asks this server for PTR records, and a zone here has no effect.</p>`,
    '<button class="btn sm" id="rz-add">Add reverse zone</button>',
  );
  for (const z of rz.zones) {
    content.innerHTML += card(
      `${esc(z.zone)} <span class="small muted">${esc(z.network)}</span>`,
      rows(
        ui,
        z.records || [],
        ['Address', 'PTR', ''],
        (r) =>
          `<tr><td class="mono">${esc(r.address)}</td><td class="mono">${esc(r.ptr)}</td><td><button class="btn sm danger" data-ptr-del="${z.id}|${esc(r.address)}">Remove</button></td></tr>`,
        'No PTR records.',
      ),
      `<button class="btn sm" data-ptr-add="${z.id}">Add PTR</button> <button class="btn sm danger" data-rz-del="${z.id}">Delete zone</button>`,
    );
  }
  on('rz-add', () =>
    ui.openModal(
      'Add reverse zone',
      'IPv4 /8, /16 or /24, or IPv6 on a nibble boundary.',
      ui.field('network', 'Network (CIDR)') +
        ui.field('primaryNs', 'Primary nameserver') +
        ui.field('adminEmail', 'Admin email', '', 'email', false),
      async (v) => {
        await ui.api('/api/server/reverse-zones', { method: 'POST', ...j(v) });
        ui.toast('Zone added');
        ui.renderPage();
      },
    ),
  );
  each(content, 'ptr-add', (id) =>
    ui.openModal('Add PTR record', '', ui.field('address', 'IP address') + ui.field('ptr', 'Host name'), async (v) => {
      await ui.api(`/api/server/reverse-zones/${id}/records`, { method: 'PUT', ...j(v) });
      ui.toast('PTR saved');
      ui.renderPage();
    }),
  );
  each(content, 'ptr-del', async (val) => {
    const [id, address] = val.split('|');
    await ui.api(`/api/server/reverse-zones/${id}/records?address=${encodeURIComponent(address)}`, {
      method: 'DELETE',
    });
    ui.toast('Removed');
    ui.renderPage();
  });
  each(content, 'rz-del', async (id) => {
    if (!confirm('Delete this reverse zone and its records?')) return;
    await ui.api(`/api/server/reverse-zones/${id}`, { method: 'DELETE' });
    ui.toast('Zone deleted');
    ui.renderPage();
  });
}

// ---- Network tools (admin and accounts) ---------------------------------------------------
async function netTools(content, ui) {
  content.innerHTML = ui.head('Network tools', 'Look up DNS records and trace the route to a host from this server.');
  content.innerHTML += `<div class="grid cols-2">${card('DNS lookup', `<div class="grid cols-3"><div class="field"><label>Name</label><input id="dns-name"></div><div class="field"><label>Type</label><select id="dns-type">${['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'PTR', 'CAA', 'SRV'].map((t) => `<option>${t}</option>`).join('')}</select></div><div class="field"><label>Server (optional)</label><input id="dns-server"></div></div><div id="dns-out"></div>`, '<button class="btn sm primary" id="dns-go">Look up</button>')}
    ${card('Traceroute', '<div class="field"><label>Host</label><input id="tr-host"></div><div id="tr-out"></div>', '<button class="btn sm primary" id="tr-go">Trace</button>')}</div>`;
  const show = (id, r) => {
    document.getElementById(id).innerHTML = pre(ui, (r.output || '') + (r.timedOut ? '\n[timed out]' : ''));
  };
  on('dns-go', async () =>
    show(
      'dns-out',
      await ui.api('/api/tools/dns', {
        method: 'POST',
        ...j({
          name: document.getElementById('dns-name').value.trim(),
          type: document.getElementById('dns-type').value,
          server: document.getElementById('dns-server').value.trim(),
        }),
      }),
    ),
  );
  on('tr-go', async () => {
    document.getElementById('tr-out').innerHTML = '<p class="small muted">Tracing…</p>';
    show(
      'tr-out',
      await ui.api('/api/tools/traceroute', {
        method: 'POST',
        ...j({ host: document.getElementById('tr-host').value.trim() }),
      }),
    );
  });
}

// ---- Admin: account tools (owner change, home move) -----------------------------------------
async function accountTools(content, ui) {
  const { esc } = ui;
  const [accounts, resellers] = await Promise.all([
    ui.api('/api/accounts'),
    ui.api('/api/resellers').catch(() => ({ items: [] })),
  ]);
  content.innerHTML = ui.head(
    'Account tools',
    'Move an account to another reseller or its home to another partition, or turn an addon domain into an account of its own.',
  );
  content.innerHTML += card(
    'Accounts',
    rows(
      ui,
      (accounts.items || []).filter((a) => a.status !== 'terminated'),
      ['Account', 'Domain', 'Home', ''],
      (a) =>
        `<tr><td>${esc(a.username)}</td><td>${esc(a.domain)}</td><td class="mono small">${esc(a.homeDir || '')}</td><td style="white-space:nowrap"><button class="btn sm" data-owner="${a.id}">Change owner</button> <button class="btn sm" data-move="${a.id}">Move home</button> ${a.hasAddons ? `<button class="btn sm" data-convert="${a.id}">Convert addon</button> ` : ''}<button class="btn sm" data-username="${a.id}">Change user name</button> <button class="btn sm" data-maindomain="${a.id}">Change main domain</button></td></tr>`,
      'No accounts.',
    ),
  );
  const owners = [
    { value: 0, label: 'Administrator (no reseller)' },
    ...(resellers.items || []).map((r) => ({ value: r.id, label: r.username || r.name })),
  ];
  each(content, 'owner', (id) =>
    ui.openModal(
      'Change owner',
      'The account moves to the chosen reseller.',
      ui.field('resellerId', 'New owner', 0, 'text', true, owners),
      async (v) => {
        await ui.api(`/api/accounts/${id}/owner`, { method: 'PATCH', ...j({ resellerId: Number(v.resellerId) }) });
        ui.toast('Owner changed');
        ui.renderPage();
      },
    ),
  );
  each(content, 'move', (id) =>
    ui.openModal(
      'Move home',
      'The account is frozen during the copy, then switched over.',
      ui.field('base', 'Target partition', '/home2', 'text', true, [
        { value: '/home', label: '/home' },
        { value: '/home2', label: '/home2' },
      ]),
      async (v) => {
        await ui.api(`/api/accounts/${id}/move`, { method: 'POST', ...j({ base: v.base }) });
        ui.toast('Move started');
      },
    ),
  );
  each(content, 'convert', (id) => convertAddonDialog(ui, id));
  const accountOf = (id) => accounts.items.find((a) => String(a.id) === String(id));
  each(content, 'username', (id) =>
    ui.openModal(
      `Change user name: ${accountOf(id).username}`,
      'The account is suspended for a moment: its sites, mail and FTP stop, then come back. The home folder gets the new name and the panel sign-in too. Databases, database users and FTP logins keep their names. Application files that hold the old path (/home/…) must be changed by hand. Server backups made until now stay under the old name and cannot be restored into the renamed account; a new full backup is made right after.',
      ui.field('username', 'New user name', ''),
      async (v) => {
        await ui.api(`/api/accounts/${id}/rename`, { method: 'POST', ...j({ username: v.username }) });
        ui.toast('Rename queued: see Jobs');
        ui.renderPage();
      },
      'Change',
    ),
  );
  each(content, 'maindomain', (id) =>
    ui.openModal(
      `Change main domain: ${accountOf(id).domain}`,
      'The old domain stays on the account with its mail and DNS. A new domain shows the main site; one the account already has keeps its own folder. Addresses inside applications (WordPress: Settings, General) must be changed there.',
      ui.field('domain', 'New main domain', ''),
      async (v) => {
        const r = await ui.api(`/api/accounts/${id}/main-domain`, { method: 'POST', ...j({ domain: v.domain }) });
        ui.toast(
          r.warning ||
            (r.zone
              ? 'Main domain changed'
              : 'Main domain changed. It has no DNS zone here: add one on the DNS page if this server answers for it.'),
        );
        ui.renderPage();
      },
      'Change',
    ),
  );
}

// convertAddonDialog: Convert Addon Domain to Account (POST /api/accounts/{id}/convert-addon,
// docs/ACCOUNT_TOOLS.md). The form, then a confirm step that names what moves.
async function convertAddonDialog(ui, id) {
  const { esc } = ui;
  const [info, packages] = await Promise.all([ui.api(`/api/accounts/${id}/convert-addon`), ui.api('/api/packages')]);
  const addons = (info.addons || []).filter((a) => !a.error);
  if (!addons.length) {
    const why = (info.addons || []).map((a) => `${a.domain}: ${a.error}`).join('; ');
    if (why) ui.toast(`No addon domain can be converted (${why})`);
    else ui.renderPage(); // the last one went since the page was opened
    return;
  }
  const ticks = (name, list, label) =>
    list.length
      ? `<div class="field"><label>${esc(label)}</label>${list.map((x) => `<label class="small" style="display:block"><input type="checkbox" name="${name}" value="${esc(x.value)}"> ${esc(x.label)}</label>`).join('')}</div>`
      : '';
  const blocked = (info.addons || []).filter((a) => a.error);
  ui.openModal(
    'Convert addon domain to account',
    'The domain becomes an account of its own: its files, sub-domains, DNS zone, certificate and mail move; the account keeps everything else.',
    ui.field(
      'siteId',
      'Addon domain',
      addons[0].id,
      'text',
      true,
      addons.map((a) => ({ value: a.id, label: `${a.domain} (with ${a.domains.length - 1} more)` })),
    ) +
      ui.field('username', 'New user name') +
      ui.field('email', 'Owner email', '', 'email') +
      ui.field('password', 'Password', '', 'password') +
      ui.field(
        'packageId',
        'Package',
        packages.items[0]?.id,
        'text',
        true,
        packages.items.map((p) => ({ value: p.id, label: p.name })),
      ) +
      ticks(
        'databases',
        (info.databases || []).map((d) => ({ value: d.id, label: `${d.name} (user ${d.username})` })),
        'Databases that move (with their user)',
      ) +
      ticks(
        'dbUsers',
        (info.dbUsers || []).map((u) => ({ value: u, label: u })),
        'Extra database users that move',
      ) +
      ticks(
        'apps',
        (info.apps || []).map((a) => ({ value: a.id, label: `${a.name} (${a.runtime}, ${a.root}, port ${a.port})` })),
        'Apps that move as well (apps inside the moving folders always move)',
      ) +
      (blocked.length
        ? `<p class="small muted">${blocked.map((a) => `${esc(a.domain)}: ${esc(a.error)}`).join('<br>')}</p>`
        : ''),
    async (v) => {
      const form = document.getElementById('modal-form');
      const picked = (name) => [...form.querySelectorAll(`input[name=${name}]:checked`)].map((el) => el.value);
      const addon = addons.find((a) => String(a.id) === String(v.siteId));
      const databases = picked('databases').map(Number);
      const dbUsers = picked('dbUsers');
      const apps = picked('apps').map(Number);
      const appNames = [
        ...new Set([...(addon.apps || []), ...(info.apps || []).filter((a) => apps.includes(a.id)).map((a) => a.name)]),
      ];
      if (
        !confirm(
          `Convert ${addon.domain} into account ${v.username}?\n\nMoves: ${addon.domains.join(', ')}, their mail and DNS` +
            (databases.length ? `, ${databases.length} database(s)` : '') +
            (appNames.length ? `, apps ${appNames.join(', ')} (restarted as the new user, same port)` : '') +
            '.\nThe sites are briefly unavailable while they switch. The source copies stay in ~/.otono-converted of this account until you delete them.',
        )
      )
        throw new Error('Not converted');
      const r = await ui.api(`/api/accounts/${id}/convert-addon`, {
        method: 'POST',
        ...j({
          siteId: Number(v.siteId),
          username: v.username.trim(),
          email: v.email.trim(),
          password: v.password,
          packageId: Number(v.packageId),
          databases,
          dbUsers,
          apps,
        }),
      });
      ui.toast(`Conversion queued (job ${r.jobId}); follow it on the Jobs page`);
      ui.renderPage();
    },
    'Convert',
  );
}

// ---- Leech protection (admin with account pick, accounts) ---------------------------------
async function leech(content, ui) {
  const { esc } = ui;
  const scope = await accountScope(ui, 'leechAccount');
  if (!scope) {
    content.innerHTML = ui.head('Leech protection', 'No accounts.');
    return;
  }
  const base = ui.state.user.role === 'account' ? '/api/account/files/leech' : '/api/files/leech';
  const data = await ui.api(`${base}${scope.q}`);
  content.innerHTML = ui.head(
    'Leech protection',
    'Suspend a login of a password-protected folder when too many addresses use it within two hours.',
    '<button class="btn primary" id="lp-add">Protect folder</button>',
  );
  content.innerHTML += `<div class="card">${scope.picker}${rows(ui, data.items, ['Folder', 'Max addresses', 'Notify', ''], (i) => `<tr><td class="mono">${esc(i.path)}</td><td>${i.maxLogins}</td><td>${esc(i.notifyEmail)}</td><td><button class="btn sm danger" data-lp-del="${esc(i.path)}">Remove</button></td></tr>`, 'No protected folders.')}<p class="small muted">The folder needs a password first (directory privacy in the file manager).</p></div>`;
  content.innerHTML += card(
    'Suspended logins',
    rows(
      ui,
      data.events,
      ['Folder', 'Login', 'Addresses', 'When', ''],
      (e) =>
        `<tr><td class="mono">${esc(e.path)}</td><td>${esc(e.login)}</td><td>${e.addresses}</td><td class="small">${when(e.createdAt)}</td><td><button class="btn sm" data-lp-re="${esc(JSON.stringify([e.path, e.login]))}">Re-enable</button></td></tr>`,
      'No logins suspended.',
    ),
  );
  scope.bind?.();
  on('lp-add', () =>
    ui.openModal(
      'Protect folder',
      'Path relative to the home, for example public_html/members.',
      ui.field('path', 'Folder') +
        ui.field('maxLogins', 'Max addresses per login (2 hours)', '4', 'number') +
        ui.field('notifyEmail', 'Notify email', '', 'email', false),
      async (v) => {
        await ui.api(`${base}${scope.q}`, {
          method: 'PUT',
          ...j({ path: v.path, maxLogins: Number(v.maxLogins), notifyEmail: v.notifyEmail }),
        });
        ui.toast('Folder protected');
        ui.renderPage();
      },
    ),
  );
  each(content, 'lp-del', async (p) => {
    if (!confirm(`Remove the protection of ${p}?`)) return;
    await ui.api(`${base}?path=${encodeURIComponent(p)}${scope.qa}`, { method: 'DELETE' });
    ui.toast('Removed');
    ui.renderPage();
  });
  each(content, 'lp-re', async (v) => {
    const [path, user] = JSON.parse(v);
    await ui.api(`${base}/reenable${scope.q}`, { method: 'POST', ...j({ path, user }) });
    ui.toast('Login re-enabled');
    ui.renderPage();
  });
}

// ---- Web Disk ----------------------------------------------------------------------------
async function webDisk(content, ui) {
  const { esc } = ui;
  const scope = await accountScope(ui, 'webdiskAccount');
  if (!scope) {
    content.innerHTML = ui.head('Web Disk', 'No accounts.');
    return;
  }
  const data = await ui.api(`/api/files/webdisk${scope.q}`);
  content.innerHTML = ui.head(
    'Web Disk',
    'WebDAV logins to mount a folder of the account as a network drive.',
    '<button class="btn primary" id="wd-add">Add login</button>',
  );
  content.innerHTML += `<div class="card">${scope.picker}<p class="small">Connect to: ${(data.urls || []).map((u) => `<span class="mono">${esc(u)}</span>`).join(', ') || '<span class="muted">no site yet</span>'}</p>${rows(ui, data.items, ['Login', 'Folder', 'Access', 'Created', ''], (d) => `<tr><td>${esc(d.login)}</td><td class="mono">${esc(d.directory)}</td><td data-i18n>${d.readOnly ? 'read only' : 'read and write'}</td><td class="small">${when(d.createdAt)}</td><td style="white-space:nowrap"><button class="btn sm" data-wd-ro="${d.id}">${d.readOnly ? 'Allow writes' : 'Make read only'}</button> <button class="btn sm" data-wd-pw="${d.id}">Password</button> <button class="btn sm danger" data-wd-del="${d.id}">Delete</button></td></tr>`, 'No Web Disk logins.')}</div>`;
  scope.bind?.();
  on('wd-add', () =>
    ui.openModal(
      'Add Web Disk login',
      'The login sees only this folder of the home.',
      ui.field('login', 'Login') +
        ui.field('password', 'Password', '', 'password') +
        ui.field('directory', 'Folder', 'public_html') +
        ui.field('readOnly', 'Access', 'false', 'text', true, [
          { value: 'false', label: 'read and write' },
          { value: 'true', label: 'read only' },
        ]),
      async (v) => {
        await ui.api(`/api/files/webdisk${scope.q}`, {
          method: 'POST',
          ...j({ login: v.login, password: v.password, directory: v.directory, readOnly: v.readOnly === 'true' }),
        });
        ui.toast('Login added');
        ui.renderPage();
      },
    ),
  );
  each(content, 'wd-ro', async (id) => {
    const d = data.items.find((x) => String(x.id) === id);
    await ui.api(`/api/files/webdisk/${id}${scope.q}`, { method: 'PATCH', ...j({ readOnly: !d.readOnly }) });
    ui.renderPage();
  });
  each(content, 'wd-pw', (id) =>
    ui.openModal('Change password', '', ui.field('password', 'New password', '', 'password'), async (v) => {
      await ui.api(`/api/files/webdisk/${id}${scope.q}`, { method: 'PATCH', ...j({ password: v.password }) });
      ui.toast('Password changed');
    }),
  );
  each(content, 'wd-del', async (id) => {
    if (!confirm('Delete this Web Disk login?')) return;
    await ui.api(`/api/files/webdisk/${id}${scope.q}`, { method: 'DELETE' });
    ui.toast('Deleted');
    ui.renderPage();
  });
}

// ---- Mailing lists -----------------------------------------------------------------------
async function mailingLists(content, ui) {
  const { esc } = ui;
  const [lists, domains] = await Promise.all([ui.api('/api/mail/lists'), ui.api('/api/mail/domains')]);
  content.innerHTML = ui.head(
    'Mailing lists',
    'One address that delivers to every member.',
    '<button class="btn primary" id="ml-add">Create list</button>',
  );
  content.innerHTML += card(
    'Lists',
    rows(
      ui,
      lists.items,
      ['Address', 'Who may post', 'Members', 'Status', ''],
      (l) =>
        `<tr><td class="mono">${esc(l.address)}<div class="small muted">${esc(l.description)}</div></td><td>${esc(l.policy)}</td><td>${(l.members || []).length}</td><td>${ui.badge(l.status)}</td><td style="white-space:nowrap"><button class="btn sm" data-ml-edit="${l.id}">Edit</button> <button class="btn sm danger" data-ml-del="${l.id}">Delete</button></td></tr>`,
      'No mailing lists.',
    ),
  );
  const policies = [
    { value: 'members', label: 'members only' },
    { value: 'anyone', label: 'anyone' },
    { value: 'owner', label: 'owner only (announcements)' },
  ];
  const members = (v) =>
    v.members
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  on('ml-add', () => {
    if (!domains.items.length) {
      ui.toast('Add a mail domain first');
      return;
    }
    ui.openModal(
      'Create mailing list',
      '',
      ui.field(
        'domainId',
        'Domain',
        domains.items[0].id,
        'text',
        true,
        domains.items.map((d) => ({ value: d.id, label: d.domain })),
      ) +
        ui.field('localPart', 'List name (before @)') +
        ui.field('owner', 'Owner email', '', 'email') +
        ui.field('description', 'Description', '', 'text', false) +
        ui.field('policy', 'Who may post', 'members', 'text', true, policies) +
        ui.field('members', 'Members (one per line)', '', 'textarea', false),
      async (v) => {
        await ui.api('/api/mail/lists', {
          method: 'POST',
          ...j({
            domainId: Number(v.domainId),
            localPart: v.localPart,
            owner: v.owner,
            description: v.description,
            policy: v.policy,
            members: members(v),
          }),
        });
        ui.toast('List created');
        ui.renderPage();
      },
    );
  });
  each(content, 'ml-edit', (id) => {
    const l = lists.items.find((x) => String(x.id) === id);
    ui.openModal(
      `Edit ${l.address}`,
      '',
      ui.field('owner', 'Owner email', l.owner, 'email') +
        ui.field('description', 'Description', l.description, 'text', false) +
        ui.field('policy', 'Who may post', l.policy, 'text', true, policies) +
        ui.field('members', 'Members (one per line)', (l.members || []).join('\n'), 'textarea', false),
      async (v) => {
        await ui.api(`/api/mail/lists/${id}`, {
          method: 'PATCH',
          ...j({ owner: v.owner, description: v.description, policy: v.policy, members: members(v) }),
        });
        ui.toast('List saved');
        ui.renderPage();
      },
    );
  });
  each(content, 'ml-del', async (id) => {
    if (!confirm('Delete this list?')) return;
    await ui.api(`/api/mail/lists/${id}`, { method: 'DELETE' });
    ui.toast('Deleted');
    ui.renderPage();
  });
}

// ---- Email tools: routing, mailbox cleanup, encryption keys -------------------------------
async function emailTools(content, ui) {
  const { esc } = ui;
  const scope = await accountScope(ui, 'emailToolsAccount');
  if (!scope) {
    content.innerHTML = ui.head('Email tools', 'No accounts.');
    return;
  }
  const [domains, boxes, keys] = await Promise.all([
    ui.api('/api/mail/domains'),
    ui.api('/api/mail/mailboxes'),
    ui.api(`/api/mail/gpg/keys${scope.q}`).catch((e) => ({ items: [], error: e.message })),
  ]);
  const doms = (domains.items || []).filter((d) => !scope.id || Number(d.accountId) === scope.id);
  const domIds = new Set(doms.map((d) => d.id));
  const mbs = (boxes.items || []).filter((b) => domIds.has(b.domainId));
  content.innerHTML = ui.head('Email tools', 'Mail routing per domain, deleting old mail and encryption keys.');
  content.innerHTML += `<div class="card">${scope.picker}${rows(ui, doms, ['Domain', 'Routing', ''], (d) => `<tr><td>${esc(d.domain)}</td><td id="rt-${d.id}" class="small muted">…</td><td><button class="btn sm" data-rt="${d.id}">Change</button></td></tr>`, 'No mail domains.')}<p class="small muted">Local: this server delivers the mail. Remote: another server does (MX elsewhere). Backup: accept and queue for the primary.</p></div>`;
  content.innerHTML += card(
    'Delete old mail',
    mbs.length
      ? `<div class="grid cols-3"><div class="field"><label>Mailbox</label><select id="cl-box">${mbs.map((b) => `<option value="${b.id}">${esc(b.email)}</option>`).join('')}</select></div><div class="field"><label>Folder (empty = all)</label><input id="cl-folder" value="Trash"></div><div class="field"><label>Older than (days)</label><input id="cl-days" type="number" value="90"></div></div><div id="cl-out"></div>`
      : '<p class="muted small">No mailboxes.</p>',
    mbs.length
      ? '<button class="btn sm" id="cl-preview">Preview</button> <button class="btn sm danger" id="cl-run">Delete</button>'
      : '',
  );
  content.innerHTML += card(
    'Encryption keys (GPG)',
    keys.error
      ? `<p class="small muted">${esc(keys.error)}</p>`
      : rows(
          ui,
          keys.items || [],
          ['Key', 'Created', 'Expires', ''],
          (k) =>
            `<tr><td><span class="mono small">${esc(k.fingerprint)}</span><div class="small">${esc((k.uids || []).join(', '))}${k.secret ? ' · has private key' : ''}</div></td><td class="small">${k.created ? new Date(Number(k.created) * 1000).toLocaleDateString() : ''}</td><td class="small" data-i18n>${k.expires ? new Date(Number(k.expires) * 1000).toLocaleDateString() : 'never'}</td><td style="white-space:nowrap"><button class="btn sm" data-gpg-exp="${esc(k.fingerprint)}">Export</button> <button class="btn sm danger" data-gpg-del="${esc(k.fingerprint)}">Delete</button></td></tr>`,
          'No keys.',
        ),
    '<button class="btn sm" id="gpg-imp">Import</button> <button class="btn sm primary" id="gpg-gen">Generate</button>',
  );
  content.innerHTML += card(
    'Copy mail from another server',
    mbs.length
      ? `<p class="small muted">Copies every folder of a mailbox elsewhere into one here, over IMAP with TLS (port 993). Nothing is deleted on either side; run it again to fetch newer mail. The password is used for the copy only and is not kept afterwards.</p><div class="grid cols-2"><div class="field"><label>Into mailbox</label><select id="im-box">${mbs.map((b) => `<option value="${b.id}">${esc(b.email)}</option>`).join('')}</select></div><div class="field"><label>Other server</label><input id="im-host" placeholder="imap.example.com"></div><div class="field"><label>User name there</label><input id="im-user" autocomplete="off"></div><div class="field"><label>Password there</label><input id="im-pass" type="password" autocomplete="new-password"></div></div><div id="im-jobs"></div>`
      : '<p class="muted small">No mailboxes.</p>',
    mbs.length ? '<button class="btn sm primary" id="im-go">Copy mail</button>' : '',
  );
  content.innerHTML += card(
    'DMARC reports',
    doms.length
      ? `<p class="small muted">Other mail providers report each day who sent mail with your domain in From, and whether SPF and DKIM passed. Anyone can send such a report, so treat the figures as a hint.</p><div class="field"><label>Domain</label><select id="dm-dom">${doms.map((d) => `<option value="${d.id}">${esc(d.domain)}</option>`).join('')}</select></div><div id="dm-out"></div>`
      : '<p class="muted small">No mail domains.</p>',
  );
  scope.bind?.();
  const imports = async () => {
    const box = document.getElementById('im-box');
    const out = document.getElementById('im-jobs');
    const r = await ui.api(`/api/mail/mailboxes/${box.value}/import`).catch((e) => ({ error: e.message }));
    if (!out.isConnected) return;
    out.innerHTML = r.error
      ? `<p class="small muted">${esc(r.error)}</p>`
      : rows(
          ui,
          r.items || [],
          ['Started', 'Server', 'Status', 'Result'],
          (x) =>
            `<tr><td class="small">${new Date(x.createdAt).toLocaleString()}</td><td>${esc(x.host)}</td><td>${ui.badge(x.status)}</td><td class="small">${esc(x.message)}</td></tr>`,
          'No copies yet.',
        );
  };
  if (mbs.length) {
    imports();
    document.getElementById('im-box').onchange = imports;
    on('im-go', async () => {
      const value = (id) => document.getElementById(id).value;
      await ui.api(`/api/mail/mailboxes/${value('im-box')}/import`, {
        method: 'POST',
        ...j({ host: value('im-host').trim(), username: value('im-user').trim(), password: value('im-pass') }),
      });
      document.getElementById('im-pass').value = '';
      ui.toast('Copy queued');
      imports();
    });
  }
  const dmarc = async (post) => {
    const out = document.getElementById('dm-out');
    const id = document.getElementById('dm-dom').value;
    const path = `/api/mail/domains/${id}/dmarc`;
    if (post) await ui.api(path, { method: 'POST', ...j(post) });
    const r = await ui.api(path).catch((e) => ({ error: e.message }));
    if (!out.isConnected || document.getElementById('dm-dom').value !== id) return;
    if (r.error) {
      out.innerHTML = `<p class="small muted">${esc(r.error)}</p>`;
      return;
    }
    // One line per sending address over all reports kept.
    const by = new Map();
    for (const rep of r.reports || [])
      for (const x of rep.rows || []) {
        const s = by.get(x.ip) || { ip: x.ip, count: 0, pass: 0, stopped: 0, from: new Set() };
        s.count += x.count;
        if (x.dkim === 'pass' || x.spf === 'pass') s.pass += x.count;
        if (x.disposition === 'quarantine' || x.disposition === 'reject') s.stopped += x.count;
        s.from.add(rep.org);
        by.set(x.ip, s);
      }
    const list = [...by.values()].sort((a, b) => b.count - a.count).slice(0, 200);
    out.innerHTML = `<p class="small">${r.enabled ? `Address that receives the reports: <span class="mono">${esc(r.address)}</span> · ${(r.reports || []).length} kept` : 'Reports are not received for this domain.'} <button class="btn sm" id="dm-set">${r.enabled ? 'Turn off' : 'Turn on'}</button></p>
      ${r.enabled && !r.zoneHere ? `<p class="small">The DNS of this domain is elsewhere. Publish this TXT record as <span class="mono">_dmarc.${esc(r.domain)}</span>: <code>${esc(r.record)}</code></p>` : ''}
      ${r.enabled || list.length ? rows(ui, list, ['Sending IP', 'Messages', 'Passed', 'Stopped', 'Reported by'], (x) => `<tr><td class="mono small">${esc(x.ip)}</td><td>${x.count.toLocaleString()}</td><td>${x.pass.toLocaleString()}</td><td>${x.stopped.toLocaleString()}</td><td class="small">${esc([...x.from].join(', '))}</td></tr>`, 'No reports yet. Providers send them about once a day.') : ''}`;
    on('dm-set', () => dmarc({ enabled: !r.enabled }));
  };
  if (doms.length) {
    dmarc();
    document.getElementById('dm-dom').onchange = () => dmarc();
  }
  doms.forEach(async (d) => {
    const el = () => document.getElementById(`rt-${d.id}`);
    try {
      const r = await ui.api(`/api/mail/domains/${d.id}/routing`);
      if (el()) el().textContent = `${r.mode} · MX ${(r.mx || []).map((m) => m.host).join(', ') || 'none'}`;
    } catch (e) {
      if (el()) el().textContent = e.message;
    }
  });
  each(content, 'rt', (id) =>
    ui.openModal(
      'Mail routing',
      '',
      ui.field('mode', 'Mode', 'local', 'text', true, [
        { value: 'local', label: 'local' },
        { value: 'remote', label: 'remote' },
        { value: 'backup', label: 'backup' },
      ]),
      async (v) => {
        await ui.api(`/api/mail/domains/${id}/routing`, { method: 'PUT', ...j(v) });
        ui.toast('Routing saved');
        ui.renderPage();
      },
    ),
  );
  const cl = () => ({
    id: document.getElementById('cl-box').value,
    folder: document.getElementById('cl-folder').value.trim(),
    days: Number(document.getElementById('cl-days').value),
  });
  on('cl-preview', async () => {
    const v = cl();
    const r = await ui.api(`/api/mail/mailboxes/${v.id}/cleanup?days=${v.days}&folder=${encodeURIComponent(v.folder)}`);
    document.getElementById('cl-out').innerHTML = pre(ui, JSON.stringify(r, null, 2));
  });
  on('cl-run', async () => {
    const v = cl();
    if (!confirm(`Delete mail older than ${v.days} days${v.folder ? ` in ${v.folder}` : ''}? This cannot be undone.`))
      return;
    await ui.api(`/api/mail/mailboxes/${v.id}/cleanup`, { method: 'POST', ...j({ days: v.days, folder: v.folder }) });
    ui.toast('Cleanup queued');
  });
  const g = (p) => `/api/mail/gpg/keys${p}${scope.q}`;
  on('gpg-imp', () =>
    ui.openModal(
      'Import key',
      'Paste an ASCII-armored public or private key.',
      ui.field('armored', 'Key', '', 'textarea'),
      async (v) => {
        await ui.api(g('/import'), { method: 'POST', ...j(v) });
        ui.toast('Imported');
        ui.renderPage();
      },
    ),
  );
  on('gpg-gen', () =>
    ui.openModal(
      'Generate key pair',
      'This can take a minute.',
      ui.field('name', 'Name') +
        ui.field('email', 'Email', '', 'email') +
        ui.field('passphrase', 'Passphrase', '', 'password') +
        ui.field('expire', 'Expires (for example 2y, empty = never)', '', 'text', false),
      async (v) => {
        await ui.api(g('/generate'), { method: 'POST', ...j(v) });
        ui.toast('Key generated');
        ui.renderPage();
      },
    ),
  );
  each(content, 'gpg-exp', async (f) => {
    const r = await ui.api(`/api/mail/gpg/keys/${f}/export${scope.q}`);
    ui.openModal('Public key', f, pre(ui, r.armored), async () => {});
  });
  each(content, 'gpg-del', async (f) => {
    if (!confirm('Delete this key?')) return;
    await ui.api(`/api/mail/gpg/keys/${f}${scope.q}`, { method: 'DELETE' });
    ui.toast('Deleted');
    ui.renderPage();
  });
  await (
    await import('./email-tools.js')
  ).emailTools(content, ui, { accountId: scope.id, domains: doms, mailboxes: mbs });
}

// ---- Site settings: MIME types, handlers, compression, error pages, raw logs, starter page --
const ERROR_CODES = [400, 401, 403, 404, 500, 502, 503, 504];
async function siteSettings(content, ui) {
  const { esc } = ui;
  const scope = await accountScope(ui, 'siteSettingsAccount');
  if (!scope) {
    content.innerHTML = ui.head('Site settings', 'No accounts.');
    return;
  }
  const sites = await sitesFor(ui, scope);
  if (!sites.length) {
    content.innerHTML = ui.head('Site settings', 'No sites.') + `<div class="card">${scope.picker}</div>`;
    scope.bind?.();
    return;
  }
  const siteId = Number(sites.find((s) => s.id === ui.state.siteSettingsSite)?.id || sites[0].id);
  const q = scope.q;
  const s = `/api/sites/${siteId}`;
  const opt = (p) => ui.api(p).catch((e) => ({ error: e.message }));
  const [mime, comp, errs, logs, tpl] = await Promise.all([
    opt(`${s}/mime-types${q}`),
    opt(`${s}/compression${q}`),
    opt(`${s}/error-pages${q}`),
    // Raw access logs are for administrators; the account area shows the error log only.
    ui.state.user.role === 'account' ? null : opt(`${s}/raw-logs${q}`),
    opt('/api/site-publisher/templates'),
  ]);
  content.innerHTML = ui.head(
    'Site settings',
    'MIME types and handlers, compression, error pages, raw access logs and a starter page.',
  );
  content.innerHTML += `<div class="card" style="display:flex;gap:12px;flex-wrap:wrap">${scope.picker}<label class="small">Site <select id="ss-site">${sites.map((x) => `<option value="${x.id}" ${x.id === siteId ? 'selected' : ''}>${esc(x.domain)}</option>`).join('')}</select></label></div>`;
  const err = (r) => `<p class="small muted">${esc(r.error)}</p>`;
  const listText = (l, key) => (l || []).map((m) => `${m.ext} ${m[key]}`).join('\n');
  const custom = new Set((errs.codes || []).map(Number));
  content.innerHTML += `<div class="grid cols-2">${card('MIME types and handlers', mime.error ? err(mime) : `<p class="small muted">One per line: <span class="mono">.ext value</span>.${mime.engine === 'apache' ? `<br>Handlers: ${esc((mime.allowedHandlers || []).join(', '))}` : ''}</p><div class="field"><label>MIME types</label><textarea id="mt-types" rows="4">${esc(listText(mime.mimeTypes, 'type'))}</textarea></div>${mime.engine === 'apache' ? `<div class="field"><label>Handlers</label><textarea id="mt-handlers" rows="3">${esc(listText(mime.handlers, 'handler'))}</textarea></div>` : ''}`, mime.error ? '' : '<button class="btn sm primary" id="mt-save">Save</button>')}
    ${card('Compression', comp.error ? err(comp) : `<div class="field"><label>Compress responses</label><select id="cp-mode"><option value="on" ${comp.mode === 'on' ? 'selected' : ''}>on</option><option value="off" ${comp.mode !== 'on' ? 'selected' : ''}>off</option></select></div><div class="field"><label>MIME types (one per line, empty = defaults)</label><textarea id="cp-types" rows="4">${esc((comp.types || []).join('\n'))}</textarea></div>`, comp.error ? '' : '<button class="btn sm primary" id="cp-save">Save</button>')}</div>`;
  content.innerHTML += `<div class="grid cols-2">${card('Error pages', errs.error ? err(errs) : `${errs.note ? `<p class="small muted">${esc(errs.note)}</p>` : ''}${rows(ui, ERROR_CODES, ['Code', 'Page', ''], (c) => `<tr><td>${c}</td><td data-i18n>${custom.has(c) ? 'custom' : '<span class="muted" data-i18n>server default</span>'}</td><td><button class="btn sm" data-ep="${c}">Edit</button></td></tr>`, '')}`)}
    ${!logs ? '' : card('Raw access logs', logs.error ? err(logs) : rows(ui, logs.items || [], ['File', 'Size', ''], (f) => `<tr><td class="mono small">${esc(f.name)}</td><td>${Number(f.size || 0).toLocaleString()}</td><td><a class="btn sm" href="${s}/raw-logs/download?file=${encodeURIComponent(f.name)}${scope.qa}">Download</a></td></tr>`, 'No logs yet.'))}</div>`;
  content.innerHTML += card(
    'Starter page',
    tpl.error
      ? err(tpl)
      : `<p class="small muted">Write a simple one-page site into the document root.</p><div class="grid cols-3"><div class="field"><label>Template</label><select id="sp-tpl">${(tpl.templates || []).map((t) => `<option value="${esc(t.id)}">${esc(t.description)}</option>`).join('')}</select></div><div class="field"><label>Title</label><input id="sp-title"></div><div class="field"><label>Contact email</label><input id="sp-email" type="email"></div></div><div class="field"><label>Text</label><textarea id="sp-text" rows="3"></textarea></div><label class="small"><input type="checkbox" id="sp-over"> Replace an existing index.html</label>`,
    tpl.error ? '' : '<button class="btn sm primary" id="sp-go">Publish</button>',
  );
  scope.bind?.();
  document.getElementById('ss-site').onchange = (e) => {
    ui.state.siteSettingsSite = Number(e.target.value);
    ui.renderPage();
  };
  const parse = (id, key) =>
    (document.getElementById(id)?.value || '')
      .split('\n')
      .map((l) => l.trim().split(/\s+/))
      .filter((p) => p[0])
      .map(([ext, ...v]) => ({ ext, [key]: v.join(' ') }));
  on('mt-save', async () => {
    await ui.api(`${s}/mime-types${q}`, {
      method: 'PUT',
      ...j({ mimeTypes: parse('mt-types', 'type'), handlers: parse('mt-handlers', 'handler') }),
    });
    ui.toast('Saved');
    ui.renderPage();
  });
  on('cp-save', async () => {
    await ui.api(`${s}/compression${q}`, {
      method: 'PUT',
      ...j({
        mode: document.getElementById('cp-mode').value,
        types: document
          .getElementById('cp-types')
          .value.split('\n')
          .map((t) => t.trim())
          .filter(Boolean),
      }),
    });
    ui.toast('Saved');
  });
  each(content, 'ep', async (code) => {
    const r = custom.has(Number(code)) ? await ui.api(`${s}/error-pages/${code}${q}`) : { content: '' };
    ui.openModal(
      `Error page ${code}`,
      'HTML shown for this status. Empty = server default.',
      ui.field('content', 'HTML', r.content || '', 'textarea', false),
      async (v) => {
        if (v.content.trim())
          await ui.api(`${s}/error-pages/${code}${q}`, { method: 'PUT', ...j({ content: v.content }) });
        else if (custom.has(Number(code))) await ui.api(`${s}/error-pages/${code}${q}`, { method: 'DELETE' });
        ui.toast('Saved');
        ui.renderPage();
      },
    );
  });
  on('sp-go', async () => {
    const r = await ui.api(`${s}/publish${q}`, {
      method: 'POST',
      ...j({
        template: document.getElementById('sp-tpl').value,
        overwrite: document.getElementById('sp-over').checked,
        fields: {
          title: document.getElementById('sp-title').value,
          email: document.getElementById('sp-email').value,
          text: document.getElementById('sp-text').value,
        },
      }),
    });
    ui.toast(r.note || 'Published');
  });
}

// ---- Profile: contact details and language (every role) ----------------------------------
async function profile(content, ui) {
  const { esc } = ui;
  const [contact, lang, langs] = await Promise.all([
    ui.api('/api/me/contact'),
    ui.api('/api/me/language'),
    ui.api('/api/i18n'),
  ]);
  content.innerHTML = ui.head('Contact and language', 'Where the panel sends your notices, and the language it uses.');
  content.innerHTML += `<div class="grid cols-2">${card('Contact details', `<div class="field"><label>Email</label><input id="ct-email" type="email" value="${esc(contact.email)}"></div><div class="field"><label>Second email</label><input id="ct-email2" type="email" value="${esc(contact.secondaryEmail)}"></div>${(contact.optionalEvents || []).map((e) => `<label class="small" style="display:block"><input type="checkbox" data-ct-ev="${esc(e.event)}" ${(contact.optOut || []).includes(e.event) ? '' : 'checked'}> ${esc(e.label)}</label>`).join('')}<div class="field"><label>Current password (needed to change the email)</label><input id="ct-pw" type="password" autocomplete="current-password"></div>`, '<button class="btn sm primary" id="ct-save">Save</button>')}
    ${card('Language', `<div class="field"><label>Panel language</label><select id="lg">${(langs.languages || []).map((l) => `<option value="${esc(l.code)}" ${l.code === lang.language ? 'selected' : ''}>${esc(l.name)}</option>`).join('')}</select></div>`, '<button class="btn sm primary" id="lg-save">Save</button>')}</div>`;
  on('ct-save', async () => {
    const optOut = [...content.querySelectorAll('[data-ct-ev]')].filter((c) => !c.checked).map((c) => c.dataset.ctEv);
    await ui.api('/api/me/contact', {
      method: 'PUT',
      ...j({
        email: document.getElementById('ct-email').value.trim(),
        secondaryEmail: document.getElementById('ct-email2').value.trim(),
        optOut,
        currentPassword: document.getElementById('ct-pw').value,
      }),
    });
    ui.toast('Contact details saved');
    ui.renderPage();
  });
  on('lg-save', async () => {
    await ui.api('/api/me/language', { method: 'PUT', ...j({ language: document.getElementById('lg').value }) });
    location.reload(); // pages already drawn change their language too
  });
}

// ---- Mail filtering: message log, quarantine, per-domain spam policies (agent mailscan.go) ----
const MF_ACTIONS = [
  { value: 'deliver', label: 'Deliver (tagged)' },
  { value: 'junk', label: 'Junk folder' },
  { value: 'quarantine', label: 'Quarantine' },
  { value: 'delete', label: 'Delete' },
];
const mfActionLabel = (a) => (MF_ACTIONS.find((x) => x.value === a) || { label: a }).label;
const mfBadge = (ui, s) =>
  `<span class="badge ${['delivered', 'released', 'clean', 'allowed'].includes(s) ? 'ok' : ['quarantined', 'deleted', 'high', 'blocked', 'virus', 'unauthenticated'].includes(s) ? 'danger' : 'warn'}">${ui.esc(s)}</span>`;
const mfScore = (m) => (m.scored ? Number(m.score).toFixed(1) : '–');
const mfTri = (v) => (v === undefined || v === null ? '' : v ? 'on' : 'off');
// mfPolicy turns modal form values into a stored policy: empty fields inherit.
function mfPolicy(v) {
  const p = {};
  if (v.spamScan) p.spamScan = v.spamScan === 'on';
  if (v.digest) p.digest = v.digest === 'on';
  for (const k of ['low', 'high']) if (String(v[k] ?? '').trim() !== '') p[k] = Number(v[k]);
  for (const k of ['lowAction', 'highAction']) if (v[k]) p[k] = v[k];
  for (const k of ['allow', 'block']) {
    const list = String(v[k] || '')
      .split(/[\s,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (list.length) p[k] = list;
  }
  if (v.attachAction) p.attachAction = v.attachAction;
  for (const k of ['spfAction', 'dmarcAction', 'rdnsAction']) if (v[k]) p[k] = v[k];
  for (const k of ['spfSoftfail', 'dmarcPolicy', 'rdnsAligned']) if (v[k]) p[k] = v[k] === 'on';
  const ext = String(v.blockExt || '')
    .split(/[\s,]+/)
    .map((s) =>
      s
        .trim()
        .toLowerCase()
        .replace(/^\*?\./, ''),
    )
    .filter(Boolean);
  if (ext.length) p.blockExt = ext;
  const rules = String(v.rules || '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
    .map((l) => {
      const m = l.match(/^(\S+)\s+(\S+)\s+(contains|regex)\s+(.+)$/i);
      if (!m) throw new Error(`Rule not understood: ${l}`);
      const field = /^header:/i.test(m[2]) ? 'header:' + m[2].slice(7) : m[2].toLowerCase();
      return { action: m[1].toLowerCase(), field, match: m[3].toLowerCase(), pattern: m[4] };
    });
  if (rules.length) p.rules = rules;
  return p;
}

// mfPolicyFields: the form fields for a policy p. eff is the policy in force; its values are shown
// as what an empty field inherits. inherit is the word for that source ("Default" or "Built-in").
function mfPolicyFields(ui, p, eff, inherit) {
  const tri = (label) => [
    { value: '', label: `${inherit} (${label})` },
    { value: 'on', label: 'On' },
    { value: 'off', label: 'Off' },
  ];
  const act = (cur) => [{ value: '', label: `${inherit} (${mfActionLabel(cur)})` }, ...MF_ACTIONS];
  const authAct = (cur) => [
    { value: '', label: `${inherit} (${cur === 'off' || !cur ? 'Off' : mfActionLabel(cur)})` },
    { value: 'off', label: 'Off' },
    ...MF_ACTIONS.filter((a) => a.value !== 'deliver'),
  ];
  return `<div class="grid cols-2">${ui.field('spamScan', 'Spam scoring', mfTri(p.spamScan), 'text', false, tri(eff.spamScan ? 'on' : 'off'))}${ui.field('digest', 'Daily digest of held mail', mfTri(p.digest), 'text', false, tri(eff.digest ? 'on' : 'off'))}</div>
    <div class="grid cols-2"><div class="field"><label>Low score (now ${ui.esc(eff.low)})</label><input name="low" type="number" step="0.1" value="${ui.esc(p.low ?? '')}" placeholder="${ui.esc(inherit)}"></div>${ui.field('lowAction', 'At the low score', p.lowAction || '', 'text', false, act(eff.lowAction))}</div>
    <div class="grid cols-2"><div class="field"><label>High score (now ${ui.esc(eff.high)})</label><input name="high" type="number" step="0.1" value="${ui.esc(p.high ?? '')}" placeholder="${ui.esc(inherit)}"></div>${ui.field('highAction', 'At the high score and for blocked senders', p.highAction || '', 'text', false, act(eff.highAction))}</div>
    ${ui.field('allow', 'Allow list: never treated as spam (one per line: user@x.com, @x.com, *@x.com or *.x.com)', (p.allow || []).join('\n'), 'textarea', false)}
    ${ui.field('block', 'Block list: always treated as high-score spam', (p.block || []).join('\n'), 'textarea', false)}
    <div class="grid cols-2">${ui.field('attachAction', 'Attachments with a blocked file extension', p.attachAction || '', 'text', false, [{ value: '', label: `${inherit} (${eff.attachAction === 'off' ? 'Off' : mfActionLabel(eff.attachAction)})` }, { value: 'off', label: 'Off' }, ...MF_ACTIONS.filter((a) => a.value !== 'deliver')])}${ui.field('blockExt', `Blocked file extensions${(eff.blockExt || []).length ? ` (also: ${(eff.blockExt || []).join(' ')})` : ''}, e.g. exe scr js vbs`, (p.blockExt || []).join(' '), 'text', false)}</div>
    <h3 style="margin:14px 0 4px">Sender authentication</h3>
    <p class="small muted">Checked for mail from other servers. SPF checks the client address against the sender domain's record, both its address entries (ip4, ip6) and its name entries (a, mx, include). DMARC passes when SPF or a valid DKIM signature matches the From domain. A DNS error never holds mail. Allow-listed senders and logged-in users are not checked.</p>
    <div class="grid cols-2">${ui.field('spfAction', 'SPF fails', p.spfAction || '', 'text', false, authAct(eff.spfAction))}${ui.field('spfSoftfail', 'Count SPF softfail (~all) as failing', mfTri(p.spfSoftfail), 'text', false, tri(eff.spfSoftfail ? 'on' : 'off'))}</div>
    <div class="grid cols-2">${ui.field('dmarcAction', 'DMARC fails', p.dmarcAction || '', 'text', false, authAct(eff.dmarcAction))}${ui.field('dmarcPolicy', "Only when the sender's DMARC policy is quarantine or reject", mfTri(p.dmarcPolicy), 'text', false, tri(eff.dmarcPolicy ? 'on' : 'off'))}</div>
    <div class="grid cols-2">${ui.field('rdnsAction', 'No confirmed reverse DNS', p.rdnsAction || '', 'text', false, authAct(eff.rdnsAction))}${ui.field('rdnsAligned', "Reverse DNS must be in the sender's domain (strict: big providers fail this)", mfTri(p.rdnsAligned), 'text', false, tri(eff.rdnsAligned ? 'on' : 'off'))}</div>
    ${ui.field('rules', 'Match rules, one per line: action field contains|regex pattern. Fields: subject, from, to, sender, body, header:Name. Example: quarantine subject contains invoice overdue', (p.rules || []).map((r) => `${r.action} ${r.field} ${r.match} ${r.pattern}`).join('\n'), 'textarea', false)}`;
}

// mailFilter: one page with tabs. The tabs go into content; the chosen one then fills #mf-body and
// returns. Accounts see their own domains and a tab bar. Administrators get a side menu in
// groups, a list on a narrow window; Service, the lists and MailScanner.conf are in mailscanner.js.
//
// Most strings on this page come from mail that strangers sent (senders, subjects, headers) or from
// DNS answers. Each one is escaped, or shown as plain text through pre().
async function mailFilter(content, ui) {
  const { esc, state } = ui;
  const admin = state.user.role === 'admin';
  const cfg = admin ? await ui.api('/api/mailfilter/config') : null;
  const off = admin && cfg.on === false; // MailScanner and Mail filtering are one switch
  // The administrator's menu in groups. A key that starts with / is another page.
  const groups = [
    ['', [['stats', 'Dashboard']]],
    [
      'Mail',
      [
        ['messages', 'Messages'],
        ['quarantine', 'Quarantine'],
        ['/mailqueue', 'Mail queues'],
        ['/mailtracking', 'Delivery tracking'],
      ],
    ],
    [
      'Rules',
      [
        ['settings', 'Server settings'],
        ['domains', 'Rules per domain'],
        ['lists', 'Allow and block lists'],
        ['sarules', 'SpamAssassin rules'],
        ['bans', 'Bans'],
      ],
    ],
    [
      'Checks',
      [
        ['health', 'Health and tests'],
        ['delivery', 'Delivery and DNS'],
      ],
    ],
    [
      'System',
      [
        ['service', 'Service'],
        ['config', 'MailScanner.conf'],
        ['snapshots', 'Snapshots'],
      ],
    ],
  ]
    .map(([title, list]) => [title, list.filter(([k]) => !off || ['service', 'config'].includes(k))])
    .filter(([, list]) => list.length);
  const tabs = admin
    ? groups.flatMap(([, list]) => list)
    : [
        ['stats', 'Statistics'],
        ['messages', 'Messages'],
        ['quarantine', 'Quarantine'],
        ['domains', 'Domain settings'],
        ['delivery', 'Delivery and DNS'],
      ];
  if (!tabs.some(([k]) => k === state.mfTab)) state.mfTab = off ? 'service' : 'stats';
  const tab = state.mfTab;
  // Stop the statistics auto-refresh that the render before this one started.
  clearTimeout(state.mfTimer);
  content.innerHTML = ui.head(
    'Mail filtering',
    'Every incoming message with its spam score and what happened to it, held mail, and spam settings per domain.',
  );
  if (admin && cfg.broken)
    content.innerHTML += `<div class="card" style="margin-bottom:12px"><strong>The mail filtering settings file is damaged.</strong> <span class="small muted">Filtering and clean-up are paused, and settings cannot be saved, until /etc/otono/mail/scan/config.json is fixed or removed.</span></div>`;
  else if (off)
    content.innerHTML += `<div class="card" style="margin-bottom:12px"><strong>MailScanner and Mail filtering are off.</strong> <span class="small muted">They are one switch: start them under Service. Until then this page has only Service and MailScanner.conf, and accounts do not have it.</span></div>`;
  const problem = admin && (cfg.broken ? 'settings file damaged' : off ? 'filtering is off' : '');
  const entry = ([k, l]) =>
    k.startsWith('/')
      ? `<a class="tab" href="${k}"><span>${esc(l)}</span> <span aria-hidden="true">↗</span></a>`
      : `<button class="tab" ${k === tab ? 'aria-current="page"' : ''} data-mf-tab="${k}">${esc(l)}</button>`;
  // The narrow window's list. The links stay out of it: arrow keys in a closed list choose at once,
  // so stepping past a link would leave the page.
  const link = ([k]) => k.startsWith('/');
  const options = (list) =>
    list
      .filter((e) => !link(e))
      .map(([k, l]) => `<option value="${k}" ${k === tab ? 'selected' : ''}>${esc(l)}</option>`)
      .join('');
  const badge = `<p><span class="badge ${problem ? 'warn' : 'ok'}">${problem || 'filtering is on'}</span></p>`;
  content.innerHTML += admin
    ? `<div class="side-tabs"><nav aria-label="Mail filtering">
        <select id="mf-pick" aria-label="Mail filtering">${groups.map(([title, list]) => (title ? `<optgroup label="${esc(title)}">${options(list)}</optgroup>` : options(list))).join('')}</select>
        <div class="side-links">${tabs.filter(link).map(entry).join('')}</div>
        ${groups.map(([title, list]) => `<div class="side-group" ${title ? `role="group" aria-label="${esc(title)}"` : ''}>${title ? `<div class="side-title" aria-hidden="true">${esc(title)}</div>` : ''}${list.map(entry).join('')}</div>`).join('')}
        ${badge}</nav><div id="mf-body"></div></div>`
    : `<div class="tabs" role="tablist">${tabs.map(([k, l]) => `<button class="tab" role="tab" aria-selected="${k === tab}" data-mf-tab="${k}">${esc(l)}</button>`).join('')}</div><div id="mf-body"></div>`;
  // On a narrow window the list stands in for the menu: a choice clicks the menu's own entry.
  const pick = document.getElementById('mf-pick');
  if (pick) {
    pick.onchange = () => {
      state.mfPicked = true;
      content.querySelector(`[data-mf-tab="${pick.value}"]`).click();
    };
    if (state.mfPicked) pick.focus(); // the redraw took the focus away
    state.mfPicked = false;
  }
  each(content, 'mf-tab', (k) => {
    state.mfTab = k;
    state.mfOffset = 0;
    ui.renderPage();
  });
  const body = document.getElementById('mf-body');
  const page = 50;
  const pager = (total) => {
    const off = state.mfOffset || 0;
    return `<div style="display:flex;gap:8px;align-items:center;margin-top:10px"><button class="btn sm" id="mf-prev" ${off ? '' : 'disabled'}>Newer</button><span class="small muted">${total ? `${off + 1}–${Math.min(off + page, total)} of ${total}` : 'none'}</span><button class="btn sm" id="mf-next" ${off + page < total ? '' : 'disabled'}>Older</button></div>`;
  };
  const bindPager = () => {
    on('mf-prev', () => {
      state.mfOffset = Math.max(0, (state.mfOffset || 0) - page);
      ui.renderPage();
    });
    on('mf-next', () => {
      state.mfOffset = (state.mfOffset || 0) + page;
      ui.renderPage();
    });
  };
  const f = (state.mfFilter ||= { q: '', days: 1, verdict: '', status: '' });

  const ctx = { esc, state, admin, cfg, content, body, page, pager, bindPager, f };

  if (['service', 'lists', 'config'].includes(tab)) return (await import('./mailscanner.js'))[tab](body, ui, cfg);
  return MF_TABS[tab](ui, ctx);
}

// Tab: statistics
async function mfStats(ui, ctx) {
  const { esc, state, admin, content, body, f } = ctx;
  const days = state.mfStatsDays || 7;
  const d = await ui.api(`/api/mailfilter/stats?days=${days}`);
  const t = d.totals;
  const total = t.clean + t.spam + t.high + t.blocked;
  // Categorical slots 1-4 (validated for colour-blind separation); identity also from legend, tooltips and the table.
  const segs = [
    ['clean', 'Clean'],
    ['spam', 'Low score'],
    ['high', 'High score'],
    ['blocked', 'Blocked, rule or attachment'],
  ];
  const max = Math.max(1, ...d.series.map((s) => s.clean + s.spam + s.high + s.blocked));
  const tip = (s) =>
    `${s.date}: ${segs.map(([k, l]) => `${l} ${s[k]}`).join(', ')}; quarantined ${s.quarantined}, deleted ${s.deleted}, junk ${s.junk}${admin ? `, relayed out ${s.relayed}` : ''}`;
  const bar = (s) =>
    `<div class="mf-col" title="${esc(tip(s))}">${segs
      .filter(([k]) => s[k])
      .map(
        ([k]) => `<div class="mf-seg mf-${k}" style="height:${Math.max(2, Math.round((s[k] / max) * 150))}px"></div>`,
      )
      .join('')}</div>`;
  const tile = (label, value, sub) =>
    `<div class="card"><div class="stat-label">${esc(label)}</div><div class="stat">${esc(value)}</div>${sub ? `<div class="small muted">${esc(sub)}</div>` : ''}</div>`;
  const pct = (n) => (total ? `${Math.round((n / total) * 100)}% of mail` : '');
  const top = (title, list, link) =>
    card(
      title,
      (list || []).length
        ? `<table><tbody>${list.map((x) => `<tr><td class="small">${link ? `<a href="#" data-mf-sender="${esc(x.name)}">${esc(x.name)}</a>` : `<span class="mono">${esc(x.name)}</span>`}</td><td class="mono" style="text-align:right">${esc(x.count)}</td></tr>`).join('')}</tbody></table>`
        : '<p class="small muted">None in this period.</p>',
    );
  body.innerHTML = `<style>.mf-chart{display:flex;align-items:flex-end;gap:2px;height:160px;border-bottom:1px solid var(--line);padding-top:8px}.mf-col{flex:1;display:flex;flex-direction:column-reverse;gap:2px;min-width:3px;cursor:default}.mf-col>.mf-seg:last-child{border-radius:3px 3px 0 0}.mf-clean{background:#257de0}.mf-spam{background:#f47230}.mf-high{background:#00b894}.mf-blocked{background:#f2a600}html[data-theme=dark] .mf-clean{background:#338ced}html[data-theme=dark] .mf-spam{background:#e76624}html[data-theme=dark] .mf-high{background:#00a888}html[data-theme=dark] .mf-blocked{background:#d28e05}.mf-key{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 4px 0 12px;vertical-align:-1px}</style>
      <div class="card" style="display:flex;gap:8px;align-items:end;flex-wrap:wrap"><div class="field"><label>Period</label><select id="mf-sdays">${[7, 30, 90].map((n) => `<option value="${n}" ${n === days ? 'selected' : ''}>Last ${n} days</option>`).join('')}</select></div><button class="btn" id="mf-srefresh">Refresh</button><span class="small muted">Updated ${esc(when(d.generated))}; refreshes every 30 seconds while this tab is open.${d.days < days ? ` The log keeps ${esc(d.days)} days.` : ''}</span></div>
      ${
        total || t.relayed
          ? `<div class="grid cols-4" style="margin-top:14px">${tile('Messages', total, admin ? `${t.relayed} more relayed out` : 'received')}${tile('Clean', t.clean, pct(t.clean))}${tile('Spam (low and high score)', t.spam + t.high, pct(t.spam + t.high))}${tile('Blocked', t.blocked, pct(t.blocked))}</div><div class="grid cols-4" style="margin-top:14px">${tile('Quarantined', t.quarantined)}${tile('Deleted', t.deleted)}${tile('Filed to Junk', t.junk)}${tile('Released from quarantine', t.released)}</div>
      ${card(
        'Messages per day',
        `<div class="mf-chart" role="img" aria-label="Messages per day by verdict">${d.series.map(bar).join('')}</div><div class="small muted" style="display:flex;justify-content:space-between"><span>${esc(d.series[0]?.date || '')}</span><span>${esc(d.series[d.series.length - 1]?.date || '')}</span></div><p class="small" style="margin:8px 0 0">${segs.map(([k, l]) => `<span class="mf-key mf-${k}"></span>${esc(l)}`).join('')}</p>
        <details style="margin-top:8px"><summary class="small">Table</summary>${rows(ui, d.series.slice().reverse(), ['Day', 'Clean', 'Low score', 'High score', 'Blocked', 'Quarantined', 'Deleted', 'Junk', ...(admin ? ['Relayed'] : [])], (s) => `<tr><td class="small">${esc(s.date)}</td>${['clean', 'spam', 'high', 'blocked', 'quarantined', 'deleted', 'junk', ...(admin ? ['relayed'] : [])].map((k) => `<td class="mono">${esc(s[k])}</td>`).join('')}</tr>`, '')}</details>`,
      )}
      <div class="grid cols-2">${top('Top sender domains', d.topSenderDomains, true)}${admin ? top('Top recipient domains', d.topRecipientDomains) : ''}${admin ? top('Top client IPs', d.topClients) : ''}${admin ? top('Top relayed senders (outgoing, forwarded and backup MX)', d.topOutbound) : ''}</div>`
          : card(
              'No messages yet',
              `<p class="small muted">Statistics start once mail is filtered; there is nothing in this period.</p>`,
            )
      }`;
  document.getElementById('mf-sdays').onchange = (e) => {
    state.mfStatsDays = Number(e.target.value);
    ui.renderPage();
  };
  on('mf-srefresh', () => ui.renderPage());
  each(content, 'mf-sender', (name) => {
    Object.assign(f, { q: '@' + name, days: Math.min(days, 30), verdict: '', status: '' });
    state.mfTab = 'messages';
    state.mfOffset = 0;
    ui.renderPage();
  });
  content.querySelectorAll('[data-mf-sender]').forEach((a) => a.addEventListener('click', (e) => e.preventDefault()));
  const hash = location.pathname + location.search;
  // Refresh every 30 seconds while this tab stays open. A hidden browser tab waits instead of
  // fetching; another page or tab ends it.
  const tick = () => {
    if (state.mfTab !== 'stats' || location.pathname + location.search !== hash) return;
    if (document.hidden) state.mfTimer = setTimeout(tick, 30000);
    else ui.renderPage();
  };
  state.mfTimer = setTimeout(tick, 30000);
  return;
}

// Tab: delivery and DNS
async function mfDelivery(ui, ctx) {
  const { esc, state, admin, content, body } = ctx;
  const st = {
    pass: ['ok', 'pass'],
    ok: ['ok', 'ok'],
    warn: ['warn', 'warning'],
    fail: ['danger', 'fail'],
    unknown: ['', 'unknown'],
    na: ['', 'n/a'],
  };
  const badge = (s) => `<span class="badge ${(st[s] || ['', s])[0]}">${esc((st[s] || ['', s])[1])}</span>`;
  const groups = [
    ['dns', 'DNS'],
    ['spf', 'SPF'],
    ['dkim', 'DKIM'],
    ['dmarc', 'DMARC and BIMI'],
    ['reputation', 'Blocklists'],
    ['mx', 'MX and reverse DNS'],
    ['smtp', 'Mail servers (SMTP)'],
    ['tls', 'TLS'],
    ['mta-sts', 'MTA-STS and TLS-RPT'],
    ['dane', 'DANE'],
    ['server', 'This server'],
    ['auth', 'Authentication'],
    ['align', 'Alignment'],
    ['headers', 'Headers'],
    ['route', 'Route'],
    ['content', 'Content'],
    ['links', 'Links'],
    ['attachments', 'Attachments'],
    ['bounce', 'Bounce'],
    ['domain', 'Domain'],
    ['presence', 'Public presence'],
    ['network', 'Network'],
  ];
  const checksHTML = (list) => {
    const by = {};
    for (const c of list || []) (by[c.group] ||= []).push(c);
    return groups
      .filter(([g]) => by[g])
      .map(
        ([g, l]) =>
          `<h3 class="small" style="margin:14px 0 4px">${esc(l)}</h3>` +
          rows(
            ui,
            by[g],
            ['Result', 'Check', 'Found', 'What to do'],
            (c) =>
              `<tr><td>${badge(c.status)}</td><td class="small">${esc(c.name)}</td><td class="small mono" style="word-break:break-all">${esc(c.evidence || '')}</td><td class="small" data-i18n>${esc(c.fix || '')}</td></tr>`,
            '',
          ),
      )
      .join('');
  };
  const reportHTML = (rep) => {
    const fx = rep.facts || {};
    return (
      `<p class="small" style="margin-top:12px">${rep.kind === 'bounce' ? '<strong>Bounce</strong>' : '<strong>Message</strong>'} · From ${esc(fx.from || '–')} · Subject ${esc(fx.subject || '–')}${fx.ip ? ` · sent from ${esc(fx.ip)}` : ''}${fx.spamScore !== undefined ? ` · SpamAssassin ${esc(Number(fx.spamScore).toFixed(1))}` : ''} &nbsp; ${Object.entries(
        rep.summary || {},
      )
        .map(([k, n]) => `${badge(k)} ${esc(n)}`)
        .join(' &nbsp; ')}</p>` + checksHTML(rep.checks)
    );
  };
  const dt = state.mfDelivery || {};
  body.innerHTML =
    card(
      'Delivery test',
      `<p class="small muted">Checks what other mail servers check: DNS, SPF, DKIM, DMARC, blocklists, the MX servers with their TLS certificates, MTA-STS and DANE${admin ? '' : ' for your own domains'}. It reads DNS and connects to the MX servers; nothing is sent. Results are kept for 10 minutes.</p>
      <form id="mf-dt" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field" style="flex:1;min-width:220px"><label>Address or domain</label><input id="mf-dt-target" value="${esc(dt.target || '')}" placeholder="user@example.com" required></div>
      ${admin ? `<div class="field"><label>Sending IP (optional)</label><input id="mf-dt-ip" value="${esc(dt.ip || '')}" placeholder="this server"></div>` : ''}<div class="field"><label>DKIM selector (optional)</label><input id="mf-dt-sel" value="${esc(dt.selector || '')}"></div>
      <label class="small"><input type="checkbox" id="mf-dt-fresh"> Run again</label><button class="btn primary">Test</button></form><div id="mf-dt-out"></div>`,
    ) +
    card(
      'DNS audit of your mail domains',
      '<p class="small muted">SPF, DKIM (this server\'s key) and DMARC of every mail domain. Add missing records adds DKIM, and SPF or DMARC only where the domain has none, to zones this panel serves; an existing SPF or DMARC record is never changed.</p><label class="small"><input type="checkbox" id="mf-da-sub"> Show subdomains</label><div id="mf-da-out"><p class="small muted">Loading (the first check takes a while; results are kept for an hour)…</p></div>',
      '<button class="btn sm" id="mf-da-fresh">Check again</button>',
    );
  const showReport = (r) => {
    const by = {};
    for (const c of r.checks || []) (by[c.group] ||= []).push(c);
    const sum = Object.entries(r.summary || {})
      .map(([k, n]) => `${badge(k)} ${n}`)
      .join(' &nbsp; ');
    document.getElementById('mf-dt-out').innerHTML =
      `<p class="small" style="margin-top:12px"><strong>${esc(r.domain)}</strong>${r.ip ? ` · sending IP ${esc(r.ip)}` : ''} · ${esc(when(r.time))}${r.cached ? ' (from cache)' : ''} &nbsp; ${sum}</p>` +
      groups
        .filter(([g]) => by[g])
        .map(
          ([g, l]) =>
            `<h3 class="small" style="margin:14px 0 4px">${esc(l)}</h3>` +
            rows(
              ui,
              by[g],
              ['Result', 'Check', 'Found', 'What to do'],
              (c) =>
                `<tr><td>${badge(c.status)}</td><td class="small">${esc(c.name)}</td><td class="small mono" style="word-break:break-all">${esc(c.evidence || '')}</td><td class="small" data-i18n>${esc(c.fix || '')}</td></tr>`,
              '',
            ),
        )
        .join('');
  };
  document.getElementById('mf-dt').onsubmit = async (e) => {
    e.preventDefault();
    Object.assign(dt, {
      target: document.getElementById('mf-dt-target').value.trim(),
      ip: admin ? document.getElementById('mf-dt-ip').value.trim() : '',
      selector: document.getElementById('mf-dt-sel').value.trim(),
    });
    state.mfDelivery = dt;
    const out = document.getElementById('mf-dt-out');
    out.innerHTML = '<p class="small muted">Testing; this takes up to two minutes…</p>';
    try {
      showReport(
        await ui.api(
          `/api/mailfilter/delivery?${new URLSearchParams({ target: dt.target, ip: dt.ip || '', selector: dt.selector || '', fresh: document.getElementById('mf-dt-fresh').checked ? '1' : '' })}`,
        ),
      );
    } catch (err) {
      out.innerHTML = `<p class="small">${esc(err.message)}</p>`;
    }
  };
  const loadAudit = async (fresh) => {
    const out = document.getElementById('mf-da-out');
    if (fresh) out.innerHTML = '<p class="small muted">Checking every domain…</p>';
    let r;
    try {
      r = await ui.api(`/api/mailfilter/dnsaudit${fresh ? '?fresh=1' : ''}`);
    } catch (err) {
      out.innerHTML = `<p class="small">${esc(err.message)}</p>`;
      return;
    }
    // The user left this tab while the audit ran.
    if (!document.body.contains(out)) return;
    const showSub = document.getElementById('mf-da-sub').checked;
    const items = (r.items || []).filter((d) => showSub || !d.subdomain);
    const cell = (x) => (x ? `${badge(x.status)}<div class="small muted">${esc(x.detail || '')}</div>` : '');
    const where = (d) =>
      d.zoneHere && d.nsHere ? 'here' : d.zoneHere ? 'zone here, name servers elsewhere' : 'elsewhere';
    const bad = (d) => ['spf', 'dkim', 'dmarc'].some((k) => d[k] && d[k].status === 'fail');
    out.innerHTML = rows(
      ui,
      items,
      ['Domain', 'SPF', 'DKIM', 'DMARC', 'DNS', ''],
      (d) =>
        d.pending
          ? `<tr><td>${esc(d.domain)}</td><td colspan="5" class="small muted">not checked yet: Check again continues</td></tr>`
          : `<tr><td>${esc(d.domain)}${d.subdomain ? ' <span class="badge">sub</span>' : ''}</td><td>${cell(d.spf)}</td><td>${cell(d.dkim)}</td><td>${cell(d.dmarc)}</td><td class="small">${esc(where(d))}</td><td>${d.zoneHere && bad(d) ? `<button class="btn sm" data-mf-repair="${esc(d.domain)}">Add missing records</button>` : ''}${d.domain ? ` <button class="btn sm" data-mf-dtest="${esc(d.domain)}">Test</button>` : ''}</td></tr>`,
      'No mail domains.',
    );
    each(content, 'mf-repair', async (dom) => {
      if (!confirm(`Add the missing mail records to the DNS zone of ${dom}?`)) return;
      await ui.api('/api/mailfilter/dnsaudit/repair', { method: 'POST', ...j({ domain: dom }) });
      ui.toast('Queued: the records are added in a moment; check again after that');
    });
    each(content, 'mf-dtest', (dom) => {
      document.getElementById('mf-dt-target').value = dom;
      document.getElementById('mf-dt').requestSubmit();
      document.getElementById('mf-dt').scrollIntoView({ behavior: 'smooth' });
    });
  };
  document.getElementById('mf-da-sub').onchange = () => loadAudit(false);
  on('mf-da-fresh', () => loadAudit(true));
  loadAudit(false);
  if (!admin) return;
  const dom = await ui.api('/api/mailfilter/domains').catch(() => ({ items: [] }));
  const domOpts = (dom.items || []).map((d) => `<option>${esc(d.domain)}</option>`).join('');
  const mons = await ui.api('/api/mailfilter/monitors').catch(() => ({ items: [] }));
  body.insertAdjacentHTML(
    'beforeend',
    card(
      'Delivery monitors',
      `<p class="small muted">Re-run the delivery test for up to 20 addresses or domains every 1 to 24 hours. A check that gets worse than the accepted state twice in a row raises a monitoring alert; results that could not be tested never do. Accept a run to make it the new normal.</p>` +
        rows(
          ui,
          mons.items,
          ['Monitor', 'Targets', 'Every', 'Last run', 'State', ''],
          (m) =>
            `<tr><td class="small"><strong>${esc(m.name)}</strong>${m.paused ? ' <span class="badge">paused</span>' : ''}</td><td class="small">${esc(m.targets.join(', '))}</td><td class="small">${m.hours} h</td><td class="small" data-i18n>${m.lastRun && !m.lastRun.startsWith('0001') ? esc(when(m.lastRun)) : 'never'}${m.running ? ' <span class="muted">(running)</span>' : ''}</td><td class="small">${(m.alerting || []).length ? `<span class="badge danger">worse</span> ${esc(m.alerting.map((k) => k.split('|').join(' ')).join('; '))}` : (m.worse || []).length ? `<span class="badge warn">worse once</span>` : '<span class="badge ok">as accepted</span>'}</td><td style="white-space:nowrap"><button class="btn sm" data-mf-monrun="${esc(m.id)}">Run now</button> <button class="btn sm" data-mf-monhist="${esc(m.id)}">History</button> <button class="btn sm" data-mf-monacc="${esc(m.id)}">Accept</button> <button class="btn sm" data-mf-monedit="${esc(m.id)}">Edit</button> <button class="btn sm danger" data-mf-mondel="${esc(m.id)}">Delete</button></td></tr>`,
          'No monitors.',
        ) +
        `<form id="mf-mon" style="margin-top:12px"><input type="hidden" id="mf-mon-id"><div class="grid cols-2"><div class="field"><label>Name</label><input id="mf-mon-name" required></div><div class="field"><label>Every (hours)</label><input id="mf-mon-hours" type="number" min="1" max="24" value="6"></div></div><div class="field"><label>Addresses or domains (one per line)</label><textarea id="mf-mon-targets" rows="3" class="mono" style="width:100%"></textarea></div><label class="small"><input type="checkbox" id="mf-mon-paused"> Paused</label> <button class="btn primary">Save monitor</button></form><div id="mf-mon-out"></div>`,
    ),
  );
  document.getElementById('mf-mon').onsubmit = async (e) => {
    e.preventDefault();
    const val = (id) => document.getElementById(id).value;
    await ui.api('/api/mailfilter/monitors', {
      method: 'POST',
      ...j({
        id: val('mf-mon-id'),
        name: val('mf-mon-name').trim(),
        hours: Number(val('mf-mon-hours')),
        paused: document.getElementById('mf-mon-paused').checked,
        targets: val('mf-mon-targets')
          .split(/[\s,]+/)
          .filter(Boolean),
      }),
    });
    ui.toast('Monitor saved');
    ui.renderPage();
  };
  each(content, 'mf-monedit', (id) => {
    const m = mons.items.find((x) => x.id === id);
    if (!m) return;
    document.getElementById('mf-mon-id').value = m.id;
    document.getElementById('mf-mon-name').value = m.name;
    document.getElementById('mf-mon-hours').value = m.hours;
    document.getElementById('mf-mon-targets').value = m.targets.join('\n');
    document.getElementById('mf-mon-paused').checked = m.paused;
    document.getElementById('mf-mon').scrollIntoView({ behavior: 'smooth' });
  });
  each(content, 'mf-monrun', async (id) => {
    await ui.api(`/api/mailfilter/monitors/${id}/run`, { method: 'POST', ...j({}) });
    ui.toast('Started; it takes a few minutes');
  });
  each(content, 'mf-monacc', async (id) => {
    if (!confirm('Accept the last run as the normal state? The alert ends.')) return;
    await ui.api(`/api/mailfilter/monitors/${id}/accept`, { method: 'POST', ...j({}) });
    ui.renderPage();
  });
  each(content, 'mf-mondel', async (id) => {
    if (!confirm('Delete this monitor and its history?')) return;
    await ui.api(`/api/mailfilter/monitors/${id}`, { method: 'DELETE' });
    ui.renderPage();
  });
  each(content, 'mf-monhist', async (id) => {
    const h = await ui.api(`/api/mailfilter/monitors/${id}/history`);
    const runs = (h.runs || []).slice().reverse();
    const sum = (r) =>
      Object.entries(r.summary || {})
        .map(([t, c]) => `${t}: ${c.pass || 0} pass, ${c.warn || 0} warn, ${c.fail || 0} fail`)
        .join('; ');
    const csv = ['time,target,pass,warn,fail,unknown,worse,better,errors']
      .concat(
        ...runs.map((r) =>
          Object.entries(r.summary || { '': {} }).map(([t, c]) =>
            [
              r.time,
              t,
              c.pass || 0,
              c.warn || 0,
              c.fail || 0,
              c.unknown || 0,
              (r.worse || []).join(' ; '),
              (r.better || []).join(' ; '),
              Object.entries(r.errors || {})
                .map(([k, v]) => k + ': ' + v)
                .join(' ; '),
            ]
              .map((x) => `"${String(x).replace(/"/g, '""')}"`)
              .join(','),
          ),
        ),
      )
      .join('\n');
    document.getElementById('mf-mon-out').innerHTML =
      `<h3 class="small" style="margin-top:14px">History <button class="btn sm" id="mf-mon-csv">Download CSV</button></h3>` +
      rows(
        ui,
        runs,
        ['Run', 'Results', 'Changes'],
        (r) =>
          `<tr><td class="small">${esc(when(r.time))}</td><td class="small">${esc(sum(r))}${
            Object.keys(r.errors || {}).length
              ? `<div class="muted">${esc(
                  Object.entries(r.errors)
                    .map(([k, v]) => k + ': ' + v)
                    .join('; '),
                )}</div>`
              : ''
          }</td><td class="small">${(r.worse || []).map((x) => `<div>▼ ${esc(x.split('|').join(' '))}</div>`).join('')}${(r.better || []).map((x) => `<div>▲ ${esc(x.split('|').join(' '))}</div>`).join('')}</td></tr>`,
        'No runs yet.',
      );
    on('mf-mon-csv', () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
      a.download = `monitor-${id}.csv`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
  });
  body.insertAdjacentHTML(
    'beforeend',
    card(
      'Look up an address or an IP',
      `<p class="small muted">Public sources only: for an address, the domain's registration (RDAP), its MX, Gravatar, keys.openpgp.org and GitHub; for an IP, reverse DNS, the network's owner and abuse contact (RDAP), blocklists and, if set, a location service. Turn lookups on in Server settings first; the value is sent to those services.</p>
      <form id="mf-lk" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field" style="flex:1;min-width:240px"><label>Email address or IP</label><input id="mf-lk-q" required></div><button class="btn primary">Look up</button></form><div id="mf-lk-out"></div>`,
    ),
  );
  document.getElementById('mf-lk').onsubmit = async (e) => {
    e.preventDefault();
    const q = document.getElementById('mf-lk-q').value.trim();
    const out = document.getElementById('mf-lk-out');
    out.innerHTML = '<p class="small muted">Looking up…</p>';
    try {
      const r = await ui.api('/api/mailfilter/lookup', {
        method: 'POST',
        ...j(q.includes('@') ? { email: q } : { ip: q }),
      });
      const loc =
        r.facts && r.facts.location
          ? `<p class="small">Location: ${esc(
              Object.entries(r.facts.location)
                .map(([k, v]) => `${k} ${v}`)
                .join(', '),
            )}</p>`
          : '';
      out.innerHTML =
        loc + checksHTML(r.checks) + (r.cached ? '<p class="small muted">From the last hour\'s lookup.</p>' : '');
    } catch (err) {
      out.innerHTML = `<p class="small">${esc(err.message)}</p>`;
    }
  };
  body.insertAdjacentHTML(
    'beforeend',
    card(
      'Analyse a message or a bounce',
      `<p class="small muted">Upload a saved message (.eml, up to 700 KB): the receiver's results, SPF, DKIM, alignment, headers, the route with delays, links and attachments; for a bounce, what each refusal means and what to do. Nothing in the message is opened or fetched.</p>
      <form id="mf-an" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field"><label>Message file</label><input type="file" id="mf-an-file" accept=".eml,message/rfc822,text/plain" required></div><div class="field"><label>Envelope sender (optional)</label><input id="mf-an-sender"></div><div class="field"><label>Sending IP (optional)</label><input id="mf-an-ip"></div><button class="btn primary">Analyse</button></form><div id="mf-an-out"></div>`,
    ) +
      card(
        'Diagnostic inbox',
        `<p class="small muted">A one-time address on a domain of this server. Send a message to it from the mailbox or service you want to check; it is analysed as it arrived here (TLS, login, SPF, DKIM, spam score) and deleted after an hour. The address takes one message and stops after 30 minutes.</p>
      <form id="mf-di" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field"><label>Domain</label><select id="mf-di-dom">${domOpts}</select></div><button class="btn primary" ${domOpts ? '' : 'disabled'}>Make an address</button></form><div id="mf-di-out"></div>`,
      ) +
      card(
        'Send a test message',
        `<p class="small muted">Sends one short test message from an address of this server through Postfix, then follows it in the mail log for up to 150 seconds: delivered (with the remote server's answer and TLS), refused (with what it means) or deferred. Use the diagnostic inbox address above to check it here, or your own mailbox elsewhere. At most 10 an hour.</p>
      <form id="mf-ts" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field"><label>From (an address of this server)</label><input id="mf-ts-from" required></div><div class="field" style="flex:1;min-width:220px"><label>To</label><input id="mf-ts-to" required></div><button class="btn primary">Send</button></form><div id="mf-ts-out"></div>`,
      ),
  );
  document.getElementById('mf-an').onsubmit = async (e) => {
    e.preventDefault();
    const file = document.getElementById('mf-an-file').files[0];
    const out = document.getElementById('mf-an-out');
    if (!file) return;
    if (file.size > 716800) {
      ui.toast('The message file is over 700 KB');
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = '';
    for (let i = 0; i < buf.length; i += 32768) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 32768));
    out.innerHTML = '<p class="small muted">Analysing…</p>';
    try {
      out.innerHTML = reportHTML(
        await ui.api('/api/mailfilter/analyse', {
          method: 'POST',
          ...j({
            messageB64: btoa(bin),
            sender: document.getElementById('mf-an-sender').value.trim(),
            ip: document.getElementById('mf-an-ip').value.trim(),
          }),
        }),
      );
    } catch (err) {
      out.innerHTML = `<p class="small">${esc(err.message)}</p>`;
    }
  };
  const pollDiag = async (token) => {
    const out = document.getElementById('mf-di-out');
    if (!out || !document.body.contains(out)) return;
    let r;
    try {
      r = await ui.api(`/api/mailfilter/diag/${encodeURIComponent(token)}`);
    } catch (err) {
      out.innerHTML = `<p class="small">${esc(err.message)}</p>`;
      return;
    }
    const head = `<p class="small" style="margin-top:12px">Send a message to <strong class="mono">${esc(r.address)}</strong> · until ${esc(when(r.expires))}</p>`;
    if (r.state === 'received') {
      out.innerHTML = head + `<p class="small">Arrived ${esc(when(r.at))}.</p>` + reportHTML(r.report);
      return;
    }
    out.innerHTML =
      head +
      `<p class="small muted">${r.state === 'expired' ? 'Expired: nothing arrived.' : 'Waiting for the message (checked every 10 seconds)…'}</p>`;
    if (r.state === 'waiting') state.mfDiagTimer = setTimeout(() => pollDiag(token), 10000);
  };
  document.getElementById('mf-di').onsubmit = async (e) => {
    e.preventDefault();
    clearTimeout(state.mfDiagTimer);
    const r = await ui.api('/api/mailfilter/diag', {
      method: 'POST',
      ...j({ domain: document.getElementById('mf-di-dom').value }),
    });
    document.getElementById('mf-ts-to').value = r.address;
    pollDiag(r.token);
  };
  const pollSend = async (tag, until) => {
    const out = document.getElementById('mf-ts-out');
    if (!out || !document.body.contains(out)) return;
    const r = await ui.api(`/api/mailfilter/testsend/${encodeURIComponent(tag)}`);
    const st = { delivered: 'ok', refused: 'danger', deferred: 'warn' }[r.state] || '';
    out.innerHTML = `<p class="small" style="margin-top:12px"><span class="badge ${st}">${esc(r.state)}</span> after ${esc(r.elapsed)} s${r.relay ? ` · to ${esc(r.relay)}` : ''}${r.dsn ? ` · ${esc(r.dsn)}` : ''}</p>${r.meaning ? `<p class="small">${esc(r.meaning)}${r.fix ? ` — ${esc(r.fix)}` : ''}</p>` : ''}${r.tls ? `<p class="small muted">${esc(r.tls)}</p>` : ''}${(r.steps || []).length ? pre(ui, r.steps.join('\n')) : ''}`;
    if (!['delivered', 'refused'].includes(r.state) && Date.now() < until)
      state.mfSendTimer = setTimeout(() => pollSend(tag, until), 5000);
  };
  document.getElementById('mf-ts').onsubmit = async (e) => {
    e.preventDefault();
    const to = document.getElementById('mf-ts-to').value.trim();
    if (!confirm(`Send a real test message to ${to}?`)) return;
    clearTimeout(state.mfSendTimer);
    const r = await ui.api('/api/mailfilter/testsend', {
      method: 'POST',
      ...j({ from: document.getElementById('mf-ts-from').value.trim(), to }),
    });
    document.getElementById('mf-ts-out').innerHTML = '<p class="small muted">Sent; following it in the mail log…</p>';
    pollSend(r.tag, Date.now() + 150000);
  };
  return;
}

// Tab: configuration snapshots (administrators)
async function mfSnapshots(ui, ctx) {
  const { esc, content, body } = ctx;
  const r = await ui.api('/api/mailfilter/snapshots');
  body.innerHTML =
    card(
      'Configuration snapshots',
      `<p class="small muted">Copies of the hand-edited mail configuration: the filter settings, the panel's SpamAssassin rules, Postfix's main.cf and master.cf. One is taken before every change made here or in the Postfix settings; the last 30 are kept. Compare one with the server, download it, or put chosen files back (Postfix files are checked with <span class="mono">postfix check</span> first, rules with <span class="mono">spamassassin --lint</span>).</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><button class="btn primary" id="mf-sn-take">Take a snapshot now</button><div class="field"><label>Or open a downloaded snapshot (.tar.gz)</label><input type="file" id="mf-sn-file" accept=".gz,.tgz,application/gzip"></div></div>`,
      '',
    ) +
    card(
      'Snapshots',
      rows(
        ui,
        r.items,
        ['Taken', 'Reason', 'Size', ''],
        (x) =>
          `<tr><td class="small">${esc(when(x.time))}</td><td class="small" data-i18n>${esc(x.reason)}</td><td class="small" data-i18n>${Number(x.size)} bytes</td><td style="white-space:nowrap"><button class="btn sm" data-mf-sncmp="${esc(x.id)}">Compare</button> <a class="btn sm" href="${esc(ui.serverPath(`/api/mailfilter/snapshots/${encodeURIComponent(x.id)}/export`))}" download>Download</a> <button class="btn sm danger" data-mf-sndel="${esc(x.id)}">Delete</button></td></tr>`,
        'No snapshots yet.',
      ) + '<div id="mf-sn-out"></div>',
    );
  const show = async (src) => {
    const out = document.getElementById('mf-sn-out');
    out.innerHTML = '<p class="small muted">Comparing…</p>';
    let c;
    try {
      c = await ui.api('/api/mailfilter/snapshots/compare', { method: 'POST', ...j(src) });
    } catch (err) {
      out.innerHTML = `<p class="small">${esc(err.message)}</p>`;
      return;
    }
    const can = (x) => x.status === 'changed' || x.status === 'new';
    out.innerHTML =
      `<h3 class="small" style="margin-top:14px">${esc(c.snapshot)} compared with the server</h3>` +
      c.items
        .map(
          (x) =>
            `<div style="margin:8px 0"><label class="small"><input type="checkbox" data-sn-file="${esc(x.path)}" ${can(x) ? '' : 'disabled'}> <span class="mono">${esc(x.path)}</span> · ${esc(x.status)}</label>${x.diff ? pre(ui, x.diff) : ''}</div>`,
        )
        .join('') +
      `<button class="btn primary" id="mf-sn-restore">Restore the ticked files</button> <span class="small muted" id="mf-sn-state"></span>`;
    document.getElementById('mf-sn-restore').onclick = async (e) => {
      const files = [...out.querySelectorAll('[data-sn-file]:checked')].map((i) => i.dataset.snFile);
      if (!files.length) {
        ui.toast('Tick the files to restore');
        return;
      }
      if (!confirm(`Put back ${files.join(', ')}? A snapshot of the current files is taken first.`)) return;
      e.target.disabled = true;
      document.getElementById('mf-sn-state').textContent = 'Checking and restoring; this can take a few minutes…';
      try {
        const res = await ui.api('/api/mailfilter/snapshots/restore', { method: 'POST', ...j({ ...src, files }) });
        ui.toast(res.error ? res.error : `Restored ${(res.restored || []).length} file(s)`);
        ui.renderPage();
      } catch (err) {
        e.target.disabled = false;
        document.getElementById('mf-sn-state').textContent = '';
        out.insertAdjacentHTML(
          'beforeend',
          `<p class="small"><strong>Not restored.</strong></p>${pre(ui, err.message)}`,
        );
      }
    };
  };
  on('mf-sn-take', async () => {
    const res = await ui.api('/api/mailfilter/snapshots', { method: 'POST', ...j({}) });
    ui.toast(`Snapshot ${res.id} taken`);
    ui.renderPage();
  });
  document.getElementById('mf-sn-file').onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 716800) {
      ui.toast('The snapshot is over 700 KB');
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = '';
    for (let i = 0; i < buf.length; i += 32768) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 32768));
    show({ dataB64: btoa(bin) });
  };
  each(content, 'mf-sncmp', (id) => show({ id }));
  each(content, 'mf-sndel', async (id) => {
    if (!confirm(`Delete snapshot ${id}?`)) return;
    await ui.api(`/api/mailfilter/snapshots/${encodeURIComponent(id)}`, { method: 'DELETE' });
    ui.renderPage();
  });
  return;
}

// Tab: SpamAssassin rules (administrators)
async function mfSARules(ui, ctx) {
  const { esc, content, body } = ctx;
  const r = await ui.api('/api/mailfilter/sarules');
  body.innerHTML =
    card(
      'SpamAssassin rules',
      `<p class="small muted">The panel's own rules file, <span class="mono">${esc(r.path)}</span>, read after the other site files: add rules, scores (<span class="mono">score RULE_NAME 3.0</span>), trusted networks and the like. Saving checks the whole configuration with <span class="mono">spamassassin --lint</span> first, then restarts spamd; if spamd does not start, the previous rules are put back. Plugins cannot be loaded here.</p>
      ${r.available ? '' : '<p class="small"><strong>SpamAssassin is not installed.</strong></p>'}
      <form id="mf-sa"><textarea id="mf-sa-text" class="mono" rows="18" style="width:100%" spellcheck="false">${esc(r.content)}</textarea>
      <div style="display:flex;gap:8px;margin-top:8px;align-items:center"><button class="btn primary" ${r.available ? '' : 'disabled'}>Check and save</button><span class="small muted" id="mf-sa-state"></span></div></form><div id="mf-sa-out"></div>`,
    ) +
    card(
      'Earlier versions',
      rows(
        ui,
        r.history,
        ['Saved over', 'Size', ''],
        (h) =>
          `<tr><td class="small">${esc(when(h.time))}</td><td class="small" data-i18n>${Number(h.size)} bytes</td><td style="white-space:nowrap"><button class="btn sm" data-mf-saview="${esc(h.id)}">View</button> <button class="btn sm" data-mf-sarestore="${esc(h.id)}">Restore</button></td></tr>`,
        'No earlier versions.',
      ) + '<div id="mf-sa-ver"></div>',
    );
  const busy = (on_) => {
    content.querySelectorAll('#mf-sa button, [data-mf-sarestore]').forEach((b) => {
      b.disabled = on_;
    });
    document.getElementById('mf-sa-state').textContent = on_
      ? 'Checking and restarting spamd; this takes up to a few minutes…'
      : '';
  };
  const run = async (req) => {
    busy(true);
    const out = document.getElementById('mf-sa-out');
    out.innerHTML = '';
    try {
      const res = await ui.api('/api/mailfilter/sarules', req);
      ui.toast(
        res.changed === false
          ? 'No change'
          : res.restarted === false
            ? 'Saved (spamd is not running)'
            : 'Saved; spamd restarted',
      );
      busy(false);
      ui.renderPage();
    } catch (err) {
      busy(false);
      out.innerHTML = `<p class="small"><strong>Not saved.</strong></p>${pre(ui, err.message)}`;
    }
  };
  document.getElementById('mf-sa').onsubmit = (e) => {
    e.preventDefault();
    run({ method: 'PUT', ...j({ content: document.getElementById('mf-sa-text').value }) });
  };
  each(content, 'mf-saview', async (id) => {
    const v = await ui.api(`/api/mailfilter/sarules?version=${encodeURIComponent(id)}`);
    document.getElementById('mf-sa-ver').innerHTML =
      `<h3 class="small">Version saved over ${esc(when(new Date(Number(BigInt(id) / 1000000n)).toISOString()))}</h3>${pre(ui, v.content || '(empty)')}`;
  });
  each(content, 'mf-sarestore', (id) => {
    if (confirm('Put this version back? It is checked first, and the current rules go to the list.'))
      run({ method: 'POST', ...j({ version: id }) });
  });
  return;
}

// Tab: health and tests (administrators)
async function mfHealth(ui, ctx) {
  const { esc, content, body } = ctx;
  const doc = await ui.api('/api/mailfilter/doctor');
  const icon = { ok: 'ok', info: '', warn: 'warn', fail: 'danger' };
  const label = { ok: 'OK', info: 'info', warn: 'warning', fail: 'problem' };
  const doctor = (checks) =>
    rows(
      ui,
      checks,
      ['State', 'Check', 'What to do'],
      (c) =>
        `<tr><td><span class="badge ${icon[c.status]}">${esc(label[c.status] || c.status)}</span></td><td><strong class="small" data-i18n>${esc(c.title)}</strong>${c.detail ? `<div class="small muted" data-i18n>${esc(c.detail)}</div>` : ''}</td><td class="small" data-i18n>${esc(c.fix || '')}${c.fixable ? ` <button class="btn sm" data-mf-fix="${esc(c.id)}">Repair</button>` : ''}</td></tr>`,
      '',
    );
  const problems = doc.checks.filter((c) => c.status === 'fail' || c.status === 'warn').length;
  body.innerHTML =
    card(
      'Health check',
      `<p class="small muted">Every link of the filter chain: Postfix, the filter program, the agent, SpamAssassin, header checks, the Junk folder, disk, DNS blocklists and logging. Repair fixes only the panel's own wiring; services are named with the command to run.</p><p class="small">${problems ? `<span class="badge warn">${problems} to look at</span>` : '<span class="badge ok">all good</span>'}</p>${doctor(doc.checks)}`,
      '<button class="btn sm" id="mf-recheck">Check again</button>',
    ) +
    card(
      'Configuration test',
      '<p class="small muted">Runs postfix check, postconf, doveconf and spamassassin --lint. Nothing is changed.</p><div id="mf-ctout"></div>',
      '<button class="btn sm" id="mf-ctrun">Run test</button>',
    ) +
    card(
      'Test a message',
      `<p class="small muted">What the filter would do with a message for this recipient: SpamAssassin score, antivirus and the domain's policy, rules and attachments. Nothing is delivered, logged or held.</p>
        <form id="mf-sim"><div class="grid cols-3">${ui.field('recipient', 'Recipient (an address on this server)', '', 'email')}${ui.field('sender', 'Envelope sender (optional)', '', 'text', false)}${ui.field(
          'sample',
          'Message',
          'clean',
          'text',
          false,
          [
            { value: 'clean', label: 'Clean test message' },
            { value: 'gtube', label: 'Spam test (GTUBE)' },
            { value: 'eicar', label: 'Virus test (EICAR attachment)' },
            { value: '', label: 'Upload a message (.eml)' },
          ],
        )}</div>
        <div class="field"><label>Message file (.eml, up to 700 KB; used with "Upload a message")</label><input type="file" id="mf-eml" accept=".eml,message/rfc822,text/plain"></div><button class="btn primary">Test</button></form><div id="mf-simout"></div>`,
    );
  on('mf-recheck', () => ui.renderPage());
  each(content, 'mf-fix', async (id) => {
    if (!confirm('Repair this now? Postfix or Dovecot settings of the panel are rewritten and reloaded.')) return;
    const btns = content.querySelectorAll('[data-mf-fix]');
    btns.forEach((b) => {
      b.disabled = true;
    });
    try {
      await ui.api('/api/mailfilter/doctor/fix', { method: 'POST', ...j({ id }) });
      ui.toast('Repaired');
    } finally {
      btns.forEach((b) => {
        b.disabled = false;
      });
    }
    ui.renderPage();
  });
  on('mf-ctrun', async () => {
    const out = document.getElementById('mf-ctout');
    out.innerHTML = '<p class="small muted">Running (spamassassin --lint takes up to a minute)…</p>';
    const r = await ui.api('/api/mailfilter/conftest');
    out.innerHTML = r.results
      .map(
        (x) =>
          `<p class="small" style="margin:10px 0 4px"><span class="badge ${x.ok ? 'ok' : 'danger'}">${x.ok ? 'OK' : 'problem'}</span> <strong>${esc(x.name)}</strong></p>${x.output ? pre(ui, x.output) : ''}`,
      )
      .join('');
  });
  document.getElementById('mf-sim').onsubmit = async (e) => {
    e.preventDefault();
    const v = Object.fromEntries(new FormData(e.target).entries());
    const req = { recipient: v.recipient.trim(), sender: (v.sender || '').trim(), sample: v.sample };
    if (!v.sample) {
      const file = document.getElementById('mf-eml').files[0];
      if (!file) {
        ui.toast('Choose a message file');
        return;
      }
      if (file.size > 716800) {
        ui.toast('The message file is over 700 KB');
        return;
      }
      const bytes = new Uint8Array(await file.arrayBuffer());
      let bin = '';
      // Bytes to a binary string for btoa, in chunks: one call with every byte as an argument can
      // pass the argument limit of the engine.
      for (let i = 0; i < bytes.length; i += 32768) bin += String.fromCharCode(...bytes.subarray(i, i + 32768));
      req.messageB64 = btoa(bin);
    }
    const out = document.getElementById('mf-simout');
    out.innerHTML = '<p class="small muted">Testing…</p>';
    const r = await ui.api('/api/mailfilter/simulate', { method: 'POST', ...j(req) });
    out.innerHTML = `<div class="table-wrap" style="margin-top:12px"><table><tbody><tr><th>Verdict</th><td>${mfBadge(ui, r.verdict)}</td></tr><tr><th>Would</th><td>${esc(mfActionLabel(r.action))}</td></tr><tr><th>Why</th><td class="small" data-i18n>${esc(r.reason || '–')}</td></tr><tr><th>SpamAssassin</th><td class="small">${esc(r.spam || '–')}</td></tr><tr><th>Antivirus</th><td class="small">${esc(r.antivirus || '–')}</td></tr></tbody></table></div>`;
  };
  return;
}

// Tab: message log and archive
async function mfMessages(ui, ctx) {
  const { esc, state, content, body, page, pager, bindPager, f } = ctx;
  const qs = new URLSearchParams({
    q: f.q,
    days: f.days,
    verdict: f.verdict,
    status: f.status,
    limit: page,
    offset: state.mfOffset || 0,
  });
  const data = await ui.api(`/api/mailfilter/log?${qs}`);
  const opt = (list, cur) =>
    list
      .map(([v, l]) => `<option value="${v}" ${String(cur) === String(v) ? 'selected' : ''}>${esc(l)}</option>`)
      .join('');
  const counts = Object.entries(data.counts || {})
    .map(([k, n]) => `${mfBadge(ui, k)} ${n}`)
    .join(' &nbsp; ');
  body.innerHTML =
    `<div class="card"><form id="mf-find" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field" style="flex:1;min-width:200px"><label>Search sender, recipient, subject or IP</label><input id="mf-q" value="${esc(f.q)}"></div>
      <div class="field"><label>Period</label><select id="mf-days">${opt(
        [
          [1, 'Today'],
          [2, '2 days'],
          [7, '7 days'],
          [30, '30 days'],
        ],
        f.days,
      )}</select></div>
      <div class="field"><label>Verdict</label><select id="mf-verdict">${opt(
        [
          ['', 'Any'],
          ['clean', 'clean'],
          ['low', 'low score'],
          ['high', 'high score'],
          ['blocked', 'blocked'],
          ['virus', 'virus'],
          ['unauthenticated', 'failed SPF, DMARC or reverse DNS'],
          ['allowed', 'allowed'],
          ['rule', 'match rule'],
          ['attachment', 'attachment'],
          ['unscanned', 'unscanned'],
        ],
        f.verdict,
      )}</select></div>
      <div class="field"><label>Result</label><select id="mf-status">${opt(
        [
          ['', 'Any'],
          ['delivered', 'delivered'],
          ['junk', 'junk folder'],
          ['quarantined', 'quarantined'],
          ['deleted', 'deleted'],
          ['released', 'released'],
          ['relayed', 'relayed (not for this server)'],
        ],
        f.status,
      )}</select></div>
      <button class="btn">Show</button></form><p class="small muted" style="margin:8px 0 0">${counts || 'No messages in this period.'}</p></div>` +
    card(
      'Messages',
      rows(
        ui,
        data.items,
        ['Time', 'From', 'To', 'Subject', 'Score', 'Verdict', 'Result', 'Client'],
        (m) =>
          `<tr><td class="small">${esc(when(m.time))}</td><td class="small">${esc(m.from || m.sender || '<>')}${m.from && m.sender && m.from !== m.sender ? `<div class="muted">${esc(m.sender)}</div>` : ''}</td><td class="small">${esc(m.recipient)}</td><td class="small">${esc(m.subject)}${m.reason ? `<div class="muted">${esc(m.reason)}</div>` : ''}</td><td class="mono">${mfScore(m)}</td><td>${mfBadge(ui, m.verdict)}</td><td>${mfBadge(ui, m.action)}</td><td class="mono small">${esc(m.clientIp || '')}${m.archive ? `<div><button class="btn sm" data-mf-arch="${esc(m.archive)}">Archived copy</button></div>` : ''}</td></tr>`,
        'No messages.',
      ) +
        pager(data.total) +
        '<div id="mf-view"></div>',
    );
  document.getElementById('mf-find').onsubmit = (e) => {
    e.preventDefault();
    Object.assign(f, {
      q: document.getElementById('mf-q').value.trim(),
      days: Number(document.getElementById('mf-days').value),
      verdict: document.getElementById('mf-verdict').value,
      status: document.getElementById('mf-status').value,
    });
    state.mfOffset = 0;
    ui.renderPage();
  };
  bindPager();
  const showArch = async (id) => {
    const v = await ui.api(`/api/mailfilter/archive/${id}`);
    const att = v.view.attachments || [];
    document.getElementById('mf-view').innerHTML = card(
      `Archived copy: ${esc(v.meta.subject || '(no subject)')}`,
      `<p class="small muted">To ${esc(v.meta.recipient)}, ${esc(when(v.meta.time))}. Shown as plain text; links are written out in [brackets] and nothing is loaded.</p>${att.length ? `<p class="small"><strong>Attachments:</strong> ${att.map((a) => `${esc(a.name || '(no name)')} <span class="muted">${esc(a.type)}, ${Number(a.size)} bytes</span>`).join(' · ')}</p>` : ''}<h3 class="small">Text</h3>${pre(ui, v.view.text || '(no text part)')}<h3 class="small">Headers</h3>${pre(ui, v.view.headers)}`,
      `<button class="btn sm" id="mf-arch-deliver">Deliver again</button>`,
    );
    on('mf-arch-deliver', async () => {
      if (!confirm(`Deliver this message to ${v.meta.recipient} again?`)) return;
      await ui.api(`/api/mailfilter/archive/${id}/deliver`, { method: 'POST', ...j({}) });
      ui.toast('Delivered');
    });
    document.getElementById('mf-view').scrollIntoView({ behavior: 'smooth' });
  };
  each(content, 'mf-arch', showArch);
  body.insertAdjacentHTML(
    'beforeend',
    card(
      'Search the archive',
      `<p class="small muted">Searches the archived copies (when archiving is on), newest first, in the message text and headers as well. Up to 200 results; a long period may stop early.</p>
      <form id="mf-as" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field" style="flex:1;min-width:180px"><label>Text in the message</label><input id="mf-as-q"></div><div class="field"><label>From</label><input id="mf-as-from"></div><div class="field"><label>To</label><input id="mf-as-to"></div><div class="field"><label>Subject</label><input id="mf-as-subject"></div><div class="field"><label>Days back</label><input id="mf-as-days" type="number" min="1" max="31" value="7" style="width:80px"></div><button class="btn primary">Search</button></form><div id="mf-as-out"></div>`,
    ),
  );
  document.getElementById('mf-as').onsubmit = async (e) => {
    e.preventDefault();
    const val = (id) => document.getElementById(id).value.trim();
    const out = document.getElementById('mf-as-out');
    out.innerHTML = '<p class="small muted">Searching…</p>';
    let r;
    try {
      r = await ui.api(
        `/api/mailfilter/archive/search?${new URLSearchParams({ q: val('mf-as-q'), from: val('mf-as-from'), to: val('mf-as-to'), subject: val('mf-as-subject'), days: val('mf-as-days') })}`,
      );
    } catch (err) {
      out.innerHTML = `<p class="small">${esc(err.message)}</p>`;
      return;
    }
    const why = {
      files: 'stopped after 20,000 messages',
      time: 'stopped after 45 seconds',
      size: 'stopped after reading 300 MB',
      hits: 'showing the first 200',
    }[r.stopped];
    out.innerHTML =
      `<p class="small muted" style="margin-top:10px">${r.items.length} found · ${r.scanned} messages looked at${why ? ` · ${esc(why)}: narrow the search` : ''}</p>` +
      rows(
        ui,
        r.items,
        ['Time', 'From', 'To', 'Subject', 'Result', ''],
        (m) =>
          `<tr><td class="small">${esc(when(m.time))}</td><td class="small">${esc(m.from || m.sender || '<>')}</td><td class="small">${esc(m.recipient)}</td><td class="small">${esc(m.subject)}</td><td>${mfBadge(ui, m.action)}</td><td><button class="btn sm" data-mf-arch="${esc(m.archive)}">Open</button></td></tr>`,
        'Nothing found.',
      );
    each(out, 'mf-arch', showArch);
  };
  return;
}

// Tab: quarantine
async function mfQuarantine(ui, ctx) {
  const { esc, state, content, body, page, pager, bindPager, f } = ctx;
  const qs = new URLSearchParams({ q: f.q, limit: page, offset: state.mfOffset || 0 });
  const data = await ui.api(`/api/mailfilter/quarantine?${qs}`);
  body.innerHTML =
    `<div class="card"><form id="mf-qfind" style="display:flex;gap:8px;align-items:end"><div class="field" style="flex:1"><label>Search sender, recipient or subject</label><input id="mf-qq" value="${esc(f.q)}"></div><button class="btn">Search</button></form><p class="small muted" style="margin:8px 0 0">Held messages are kept for the number of days the server keeps them, then deleted. Releasing delivers to the original recipient's inbox.</p></div>` +
    card(
      'Held messages',
      (data.items.length
        ? `<div style="display:flex;gap:6px;align-items:center;margin-bottom:8px"><label class="small"><input type="checkbox" id="mf-qall"> All on this page</label><span class="small muted" id="mf-qn">0 selected</span><button class="btn sm" data-mf-bulk="release">Release</button><button class="btn sm" data-mf-bulk="ham" title="Learn as not spam and deliver">Not spam</button><button class="btn sm" data-mf-bulk="spam" title="Learn as spam, keep held">Spam</button><button class="btn sm danger" data-mf-bulk="delete">Delete</button></div>`
        : '') +
        rows(
          ui,
          data.items,
          ['', 'Time', 'From', 'To', 'Subject', 'Score', 'Why', ''],
          (m) =>
            `<tr><td><input type="checkbox" data-mf-sel="${esc(m.id)}" aria-label="Select"></td><td class="small">${esc(when(m.time))}</td><td class="small">${esc(m.from || m.sender || '<>')}</td><td class="small">${esc(m.recipient)}</td><td class="small">${esc(m.subject)}</td><td class="mono">${mfScore(m)}</td><td class="small muted" data-i18n>${esc(m.reason || m.verdict)}</td><td style="white-space:nowrap"><button class="btn sm" data-mf-view="${esc(m.id)}">View</button> <button class="btn sm" data-mf-ham="${esc(m.id)}" title="Learn as not spam and deliver">Not spam</button> <button class="btn sm" data-mf-release="${esc(m.id)}" title="Deliver without learning">Release</button> <button class="btn sm" data-mf-spam="${esc(m.id)}" title="Learn as spam, keep held">Spam</button> <button class="btn sm danger" data-mf-delete="${esc(m.id)}">Delete</button></td></tr>`,
          'Nothing is held.',
        ) +
        pager(data.total) +
        '<div id="mf-view"></div>',
    );
  document.getElementById('mf-qfind').onsubmit = (e) => {
    e.preventDefault();
    f.q = document.getElementById('mf-qq').value.trim();
    state.mfOffset = 0;
    ui.renderPage();
  };
  bindPager();
  const act = async (id, action, msg) => {
    await ui.api(`/api/mailfilter/quarantine/${id}/${action}`, { method: 'POST', ...j({}) });
    ui.toast(msg);
    ui.renderPage();
  };
  each(content, 'mf-release', (id) => act(id, 'release', 'Released'));
  each(content, 'mf-ham', (id) => act(id, 'ham', 'Learned as not spam and released'));
  each(content, 'mf-spam', (id) => act(id, 'spam', 'Learned as spam'));
  each(content, 'mf-delete', (id) => {
    if (confirm('Delete this held message? It cannot be recovered.')) act(id, 'delete', 'Deleted');
  });
  const sel = () => [...content.querySelectorAll('[data-mf-sel]:checked')].map((c) => c.dataset.mfSel);
  const count = () => {
    document.getElementById('mf-qn').textContent = `${sel().length} selected`;
  };
  content.querySelectorAll('[data-mf-sel]').forEach((c) => (c.onchange = count));
  const all = document.getElementById('mf-qall');
  if (all)
    all.onchange = () => {
      content.querySelectorAll('[data-mf-sel]').forEach((c) => {
        c.checked = all.checked;
      });
      count();
    };
  // One message at a time (the agent handles them in turn), one render at the end.
  content.querySelectorAll('[data-mf-bulk]').forEach(
    (b) =>
      (b.onclick = async () => {
        const ids = sel(),
          action = b.dataset.mfBulk;
        if (!ids.length) return ui.toast('Select messages first');
        if (action === 'delete' && !confirm(`Delete ${ids.length} held messages? They cannot be recovered.`)) return;
        content.querySelectorAll('[data-mf-bulk]').forEach((x) => {
          x.disabled = true;
        });
        let done = 0,
          failed = '';
        for (const id of ids) {
          try {
            await ui.api(`/api/mailfilter/quarantine/${id}/${action}`, { method: 'POST', ...j({}) });
            done++;
          } catch (e) {
            failed = e.message;
          }
        }
        ui.toast(`${done} of ${ids.length} done`, failed && `Last error: ${failed}`);
        ui.renderPage();
      }),
  );
  each(content, 'mf-view', async (id) => {
    const v = await ui.api(`/api/mailfilter/quarantine/${id}`);
    const att = v.view.attachments || [];
    document.getElementById('mf-view').innerHTML = card(
      `Message ${esc(v.meta.subject || '(no subject)')}`,
      `<p class="small muted">Shown as plain text; links are written out in [brackets] and nothing is loaded.</p>${att.length ? `<p class="small"><strong>Attachments:</strong> ${att.map((a) => `${esc(a.name || '(no name)')} <span class="muted">${esc(a.type)}, ${Number(a.size)} bytes</span>`).join(' · ')}</p>` : ''}<h3 class="small">Text</h3>${pre(ui, v.view.text || '(no text part)')}<h3 class="small">Headers</h3>${pre(ui, v.view.headers)}`,
    );
    document.getElementById('mf-view').scrollIntoView({ behavior: 'smooth' });
  });
  return;
}

// Tab: spam settings per domain
async function mfDomains(ui, ctx) {
  const { esc, admin, content, body } = ctx;
  const data = await ui.api('/api/mailfilter/domains');
  const yn = (b) => (b ? 'on' : 'off');
  body.innerHTML = card(
    'Spam settings per domain',
    `<p class="small muted">Scores come from SpamAssassin. A message at or above the low score gets the low action; at or above the high score, the high action. Empty fields use the server default${admin ? '' : ' set by your provider'}.</p>` +
      rows(
        ui,
        data.items,
        ['Domain', 'Scoring', 'Low', 'High', 'Digest', 'Lists', ''],
        (d) => {
          const e = d.effective;
          const own = Object.keys(d.policy || {}).length;
          return `<tr><td>${esc(d.domain)}${own ? '' : ' <span class="small muted" data-i18n>default</span>'}</td><td>${yn(e.spamScan)}</td><td class="small">${esc(e.low)} → ${esc(mfActionLabel(e.lowAction))}</td><td class="small">${esc(e.high)} → ${esc(mfActionLabel(e.highAction))}</td><td>${yn(e.digest)}</td><td class="small" data-i18n>${(d.policy?.allow || []).length} allowed, ${(d.policy?.block || []).length} blocked, ${(d.policy?.rules || []).length} rules</td><td style="white-space:nowrap"><button class="btn sm" data-mf-edit="${esc(d.domain)}">Edit</button>${own ? ` <button class="btn sm" data-mf-reset="${esc(d.domain)}">Use default</button>` : ''}</td></tr>`;
        },
        'No mail domains.',
      ),
  );
  each(content, 'mf-edit', (dom) => {
    const d = data.items.find((x) => x.domain === dom);
    ui.openModal(
      `Spam settings for ${dom}`,
      'Empty fields use the server default.',
      mfPolicyFields(ui, d.policy || {}, data.default, 'Default'),
      async (v) => {
        await ui.api(`/api/mailfilter/domains/${encodeURIComponent(dom)}`, { method: 'PUT', ...j(mfPolicy(v)) });
        ui.toast('Saved');
        ui.renderPage();
      },
    );
  });
  each(content, 'mf-reset', async (dom) => {
    if (!confirm(`Use the server default for ${dom}? Its own settings and lists are removed.`)) return;
    await ui.api(`/api/mailfilter/domains/${encodeURIComponent(dom)}`, { method: 'PUT', ...j({}) });
    ui.toast('Saved');
    ui.renderPage();
  });
  return;
}

// Tab: firewall bans (administrators)
async function mfBans(ui, ctx) {
  const { esc, content, body } = ctx;
  const data = await ui.api('/api/mailfilter/bans');
  const state_ = (b) =>
    b.error
      ? `<span class="badge danger">failed</span> <span class="small muted">${esc(b.error)}</span>`
      : b.active
        ? '<span class="badge warn">active</span>'
        : '<span class="badge">ended</span>';
  body.innerHTML = card(
    'Firewall bans',
    `<p class="small muted">Clients banned for sending spam (Server settings › Protection). Firewall: ${esc(data.backend)}. Bans lift by themselves.</p>` +
      rows(
        ui,
        data.items,
        ['Time', 'Client', 'Messages', 'Until', 'State', ''],
        (b) =>
          `<tr><td class="small">${esc(when(b.time))}</td><td class="mono">${esc(b.ip)}</td><td>${esc(b.hits)}</td><td class="small">${esc(when(b.until))}</td><td>${state_(b)}</td><td>${b.active ? `<button class="btn sm" data-mf-unban="${esc(b.ip)}">Unban</button>` : ''}</td></tr>`,
        'No bans.',
      ),
  );
  each(content, 'mf-unban', async (ip) => {
    if (!confirm(`Lift the ban on ${ip}?`)) return;
    await ui.api('/api/mailfilter/bans/unban', { method: 'POST', ...j({ ip }) });
    ui.toast('Ban lifted');
    ui.renderPage();
  });
  return;
}

// Server settings (admin)
async function mfSettings(ui, ctx) {
  const { cfg, body } = ctx;
  const c = cfg.config;
  const fixed = {
    spamScan: true,
    low: 5,
    high: 10,
    lowAction: 'deliver',
    highAction: 'deliver',
    digest: false,
    attachAction: 'off',
    blockExt: [],
    spfAction: 'off',
    spfSoftfail: false,
    dmarcAction: 'off',
    dmarcPolicy: true,
    rdnsAction: 'off',
    rdnsAligned: false,
  };
  body.innerHTML = card(
    'Server settings',
    `<p class="small muted">Mail filtering is on while MailScanner is on (Service).</p>
    <form id="mf-settings">${mfPolicyFields(ui, c.default || {}, fixed, 'Built-in')}
    <div class="grid cols-2">${ui.field('quarantineDays', 'Keep held mail (days)', c.quarantineDays, 'number')}${ui.field('logDays', 'Keep the message log (days)', c.logDays, 'number')}${ui.field('quarantineMb', 'Quarantine size limit (MB; one domain may use a quarter; past it spam goes to Junk)', c.quarantineMb, 'number')}${ui.field('digestHour', 'Send digests at (hour, 0–23)', c.digestHour, 'number')}</div>
    <h3 class="small" style="margin-top:14px">Archive</h3>
    <label class="small" style="display:block;margin-bottom:8px"><input type="checkbox" id="mf-userlearn" ${c.noUserLearn ? '' : 'checked'}> Account users may train the spam filter (Spam / Not spam in the quarantine, moving mail into or out of Junk in webmail), up to 200 messages per domain a day. Every domain shares what it learns.</label>
    <label class="small" style="display:block;margin-bottom:8px"><input type="checkbox" id="mf-archive" ${c.archive ? 'checked' : ''}> Keep a copy of every message for the domains of this server (also deleted and quarantined ones); shown under Messages</label>
    <div class="grid cols-2">${ui.field('archiveDays', 'Keep archived mail (days)', c.archiveDays, 'number')}${ui.field('archiveMb', 'Archive size limit (MB; past it new mail is not archived)', c.archiveMb, 'number')}</div>
    <label class="small" style="display:block;margin:8px 0"><input type="checkbox" id="mf-lookup" ${c.lookupEnabled ? 'checked' : ''}> Allow lookups of addresses and IPs in public sources (RDAP, Gravatar, keys.openpgp.org, GitHub; under Delivery and DNS). The address or IP looked up is sent to those services.</label>
    ${ui.field('geoIpUrl', 'Location service for IP lookups (optional; https URL with {ip}, e.g. https://example.net/json/{ip})', c.geoIpUrl || '')}
    <h3 class="small" style="margin-top:14px">Protection</h3>
    <div class="grid cols-2">${ui.field('alertQueue', 'Alert when the mail queue holds this many messages (0 = off)', c.alertQueue || 0, 'number')}${ui.field('alertOutbound', 'Alert when one sender relays this many messages in an hour (0 = off)', c.alertOutbound || 0, 'number')}</div>
    <div class="grid cols-2">${ui.field('cleanBounceHours', 'Delete queued bounces older than (hours, 0 = off)', c.cleanBounceHours || 0, 'number')}${ui.field('cleanDeferredHours', 'Delete deferred mail older than (hours, 0 = off)', c.cleanDeferredHours || 0, 'number')}</div>
    <div class="grid cols-2">${ui.field('banHits', 'Firewall-ban a client after this many high-score or blocked messages in an hour (0 = off)', c.banHits || 0, 'number')}${ui.field('banHours', 'Ban for (hours)', c.banHours || 24, 'number')}</div>
    ${ui.field('banExempt', 'Never ban (IPs or CIDR ranges, one per line). This server, private addresses and logged-in senders are never banned.', (c.banExempt || []).join('\n'), 'textarea', false)}
    <p class="small muted">Alerts go to the monitoring contacts while monitoring is on, checked every 5 minutes.</p>
    <div style="display:flex;gap:8px"><button class="btn primary">Save</button><button type="button" class="btn" id="mf-digest">Send digests now</button></div></form>
    <p class="small muted" style="margin-top:12px">Spam filter (SpamAssassin): ${cfg.spamFilter ? 'on' : 'off'} · Junk folder filing: ${cfg.junkFolder ? 'installed' : 'not installed'} · Junk folder training: ${cfg.junkLearn ? 'installed' : 'not installed'} · Quarantine: ${(Number(cfg.quarantineBytes) / 1048576).toFixed(1)} MB used. The allow and block lists here apply to every domain.</p>`,
  );
  document.getElementById('mf-settings').onsubmit = async (e) => {
    e.preventDefault();
    const v = Object.fromEntries(new FormData(e.target).entries());
    let policy;
    try {
      policy = mfPolicy(v);
    } catch (err) {
      ui.toast(err.message);
      return;
    }
    const next = {
      noUserLearn: !document.getElementById('mf-userlearn').checked,
      default: policy,
      quarantineDays: Number(v.quarantineDays),
      logDays: Number(v.logDays),
      quarantineMb: Number(v.quarantineMb),
      digestHour: Number(v.digestHour),
      archive: document.getElementById('mf-archive').checked,
      archiveDays: Number(v.archiveDays),
      archiveMb: Number(v.archiveMb),
      lookupEnabled: document.getElementById('mf-lookup').checked,
      geoIpUrl: String(v.geoIpUrl || '').trim(),
      alertQueue: Number(v.alertQueue),
      alertOutbound: Number(v.alertOutbound),
      cleanBounceHours: Number(v.cleanBounceHours),
      cleanDeferredHours: Number(v.cleanDeferredHours),
      banHits: Number(v.banHits),
      banHours: Number(v.banHours),
      banExempt: String(v.banExempt || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    };
    await ui.api('/api/mailfilter/config', { method: 'PUT', ...j(next) });
    ui.toast('Saved');
    ui.renderPage();
  };
  on('mf-digest', async () => {
    const r = await ui.api('/api/mailfilter/digest', { method: 'POST', ...j({}) });
    ui.toast(`Digests sent: ${r.sent}`);
  });
}

// One function per tab of the mail filtering page. mailFilter draws the frame around them.
const MF_TABS = {
  stats: mfStats,
  delivery: mfDelivery,
  snapshots: mfSnapshots,
  sarules: mfSARules,
  health: mfHealth,
  messages: mfMessages,
  quarantine: mfQuarantine,
  domains: mfDomains,
  bans: mfBans,
  settings: mfSettings,
};

// ---- Admin: isolation (live usage per account, limits and server-wide isolation) ----------
let isolationTimer = 0;

// lim: a limit for display; 0 means none, null (mail only) the server-wide number of the SMTP checks.
const lim = (n) => (n === null ? 'Server' : Number(n) ? String(n) : '∞');
// inherited: the limit of an account without its own: the Default row's, else its package's.
const inherited = (a, k) => a.defaults[k] ?? a.packageLimits[k];
const effective = (a, k) => a.limits[k] ?? inherited(a, k);

async function isolation(content, ui) {
  const { esc } = ui;
  clearInterval(isolationTimer);
  const tab = new URLSearchParams(location.search).get('tab') === 'settings' ? 'settings' : 'usage';
  const answer = await ui.api('/api/isolation/accounts');
  const accounts = (answer.items || []).map((a) => ({ ...a, defaults: answer.defaults }));
  content.innerHTML = ui.head(
    'Isolation',
    'Live resource use of every account against its limits, and the limits and isolation settings themselves.',
  );
  content.innerHTML += `<div class="tabs" role="tablist">${[
    ['usage', 'Current usage'],
    ['settings', 'Settings'],
  ]
    .map(
      ([k, l]) => `<button class="tab" role="tab" aria-selected="${k === tab}" data-iso-tab="${k}">${esc(l)}</button>`,
    )
    .join('')}</div><div id="iso-body"></div>`;
  each(content, 'iso-tab', (k) => {
    history.pushState(null, '', k === 'settings' ? '/isolation?tab=settings' : '/isolation');
    ui.renderPage();
  });
  const body = document.getElementById('iso-body');
  if (tab === 'usage') return isolationUsage(body, ui, accounts);
  return isolationSettings(body, ui, accounts, answer.defaults);
}

// isolationUsage: one row per account, refreshed every 5 seconds while the page is open
// and the browser tab is visible.
async function isolationUsage(body, ui, accounts) {
  const { esc } = ui;
  const byName = Object.fromEntries(accounts.map((a) => [a.username, a]));
  body.innerHTML = card(
    'Current usage',
    `<div class="table-wrap"><table><thead><tr><th>Account</th><th>CPU %</th><th>Memory MB</th><th>EP</th><th>NPROC</th><th>I/O read KB/s</th><th>I/O write KB/s</th><th>IOPS</th></tr></thead><tbody id="iso-rows"><tr><td colspan="8" class="muted">Measuring…</td></tr></tbody></table></div>
    <p class="small muted">Each cell is use / limit (∞: no limit). CPU is a percent of one core; I/O limits are MB/s. EP: PHP workers running for the account's sites. NPROC: processes and threads in the account's slice. <span id="iso-when"></span></p>`,
  );
  // scale: the limit's unit in the use's unit (I/O: use in KB/s, limit in MB/s).
  const cell = (use, limit, unitLimit = '', scale = 1) => {
    const over = Number(limit) > 0 && Number(use) >= Number(limit) * scale * 0.9;
    return `<td${over ? ' style="color:var(--danger,#c0392b);font-weight:600"' : ''}>${esc(use)} <span class="muted">/ ${esc(lim(limit))}${Number(limit) ? unitLimit : ''}</span></td>`;
  };
  let timer = 0;
  const stop = () => clearInterval(timer);
  const draw = async () => {
    if (ui.state.route !== 'isolation' || !document.getElementById('iso-rows')) return stop();
    if (document.hidden) return;
    const answer = await ui.api('/api/server/resource-usage').catch((e) => ({ items: [], problem: e.message }));
    const usage = answer.items || [];
    const tbody = document.getElementById('iso-rows');
    if (!tbody) return stop();
    tbody.innerHTML =
      usage
        .map((u) => {
          const a = byName[u.username];
          const L = (k) => (a ? effective(a, k) : 0);
          const f1 = (n) => Number(n || 0).toFixed(1);
          return `<tr><td>${esc(u.username)}</td>${cell(f1(u.cpuPct), L('cpuPct'))}${cell(Number(u.memoryMb) || 0, L('memoryMb'))}${cell(Number(u.ep) || 0, L('entryProcesses'), ' per site')}${cell(Number(u.nproc ?? u.processes) || 0, L('maxProcesses'))}${cell(f1(u.ioReadKBs), L('ioMbps'), ' MB/s', 1024)}${cell(f1(u.ioWriteKBs), L('ioMbps'), ' MB/s', 1024)}${cell(f1(u.iops), L('iops'))}</tr>`;
        })
        .join('') || '<tr><td colspan="8" class="muted">No accounts.</td></tr>';
    const when = document.getElementById('iso-when');
    if (when)
      when.textContent = `Updated ${new Date().toLocaleTimeString()}, every 5 seconds.${answer.problem ? ` Not every server answered: ${answer.problem}` : ''}`;
  };
  // Each run owns its timer: a second render cannot orphan the first one's.
  timer = isolationTimer = setInterval(draw, 5000);
  await draw();
}

// isolationSettings: the server-wide isolation, then a table of every account's limits.
async function isolationSettings(body, ui, accounts, defaults) {
  const { esc } = ui;
  const iso = await ui.api('/api/security/isolation');
  body.innerHTML = card(
    'Server-wide isolation',
    `<div class="grid cols-3">
      <div><strong>Homes</strong><p class="small">${iso.homes.closed} closed · ${iso.homes.open} open to other accounts · ${iso.homes.other} other</p><button class="btn sm" id="iso-homes" ${iso.homes.open ? '' : 'disabled'}>Close open homes</button></div>
      <div><strong>Hidden processes</strong><p class="small">/proc mode: <span class="mono">${esc(iso.hidepid.mode)}</span></p><button class="btn sm" id="iso-hidepid">${iso.hidepid.mode === 'invisible' ? 'Turn off' : 'Turn on'}</button></div>
      <div><strong>Private /tmp per login</strong><p class="small">${iso.tmp.enabled ? 'On' : 'Off'}${iso.tmp.selinuxAllowed ? '' : ' · needs the SELinux boolean polyinstantiation_enabled'}</p><button class="btn sm" id="iso-tmp" ${!iso.tmp.enabled && !iso.tmp.selinuxAllowed ? 'disabled' : ''}>${iso.tmp.enabled ? 'Turn off' : 'Turn on'}</button></div>
    </div><p class="small muted">Closed homes are mode 0710 and reachable by the web servers only. With hidden processes each user sees only their own in ps and top.</p>`,
  );
  const fields = [
    ['cpuPct', 'CPU %', '100 = one core'],
    ['memoryMb', 'Memory MB', ''],
    ['entryProcesses', 'EP', 'PHP workers per site, 1 to 200'],
    ['maxProcesses', 'NPROC', 'processes and threads'],
    ['ioMbps', 'I/O MB/s', 'read and write each'],
    ['iops', 'IOPS', 'read and write each'],
    ['mailPerHour', 'Mail/h', 'messages an hour from its own programs'],
  ];
  const inputs = (name, values, empty) =>
    fields
      .map(
        ([k, l]) =>
          `<td><input type="number" min="0" data-k="${k}" aria-label="${esc(`${name} ${l}`)}" value="${esc(values[k] ?? '')}" placeholder="${esc(empty(k))}" style="width:90px"></td>`,
      )
      .join('');
  body.innerHTML += card(
    'Account limits',
    `<input id="iso-q" placeholder="Search accounts" style="max-width:240px">
      <div class="table-wrap" style="margin-top:8px"><table><thead><tr><th>Account</th><th>Package</th>${fields.map(([, l, t]) => `<th title="${esc(t)}">${esc(l)}</th>`).join('')}<th></th></tr></thead><tbody><tr data-iso-row="default"><td><strong data-i18n>Default</strong><div class="small muted" data-i18n>All accounts without a value of their own</div></td><td class="small muted" data-i18n>Any</td>${inputs('Default', defaults, () => 'Package')}<td><button class="btn sm primary" data-iso-save="default" disabled>Save</button></td></tr>${accounts
        .map(
          (a) =>
            `<tr data-iso-row="${a.id}" data-search="${esc(`${a.username} ${a.domain} ${a.package}`.toLowerCase())}"><td>${esc(a.username)}<div class="small muted">${esc(a.domain)}</div></td><td class="small">${esc(a.package)}</td>${inputs(a.username, a.limits, (k) => lim(inherited(a, k)))}<td><button class="btn sm primary" data-iso-save="${a.id}" disabled>Save</button></td></tr>`,
        )
        .join('')}</tbody></table></div>
      <p class="small muted">The Default row sets the limits of every account whose own field is empty. Empty there: the value of each account's package. The value in use is shown greyed. 0: no limit (EP: 1 to 200). Mail/h counts what the account’s scripts and programs send without signing in; “Server” is the server-wide number in Mail server settings. Save applies the row at once. The SSH jail is on the Shell access page.</p>`,
  );
  const q = document.getElementById('iso-q');
  if (q) {
    q.oninput = () => {
      const t = q.value.trim().toLowerCase();
      document
        .querySelectorAll('[data-iso-row]')
        .forEach((r) => (r.hidden = !!t && !!r.dataset.search && !r.dataset.search.includes(t)));
    };
  }
  // A row's Save turns on once one of its values changes.
  document.querySelectorAll('[data-iso-row]').forEach((row) => {
    row.oninput = () => (row.querySelector('[data-iso-save]').disabled = false);
  });
  each(body, 'iso-save', async (id, btn) => {
    const row = btn.closest('tr');
    // Text that is no number reads as empty, which would take the limit away.
    if ([...row.querySelectorAll('input')].some((i) => i.validity.badInput))
      return ui.toast('Enter whole numbers only');
    const limits = {};
    for (const [k] of fields) {
      const v = row.querySelector(`[data-k="${k}"]`).value.trim();
      limits[k] = v === '' ? null : Number(v);
    }
    btn.disabled = true;
    try {
      if (id === 'default') {
        await ui.api('/api/isolation/defaults', { method: 'PUT', ...j({ limits }) });
        ui.toast('Saved; limits are being applied');
        // The greyed values follow; what was typed in other rows stays.
        for (const a of accounts) {
          a.defaults = limits;
          for (const [k] of fields)
            document.querySelector(`[data-iso-row="${a.id}"] [data-k="${k}"]`).placeholder = lim(inherited(a, k));
        }
        return;
      }
      const r = await ui.api(`/api/accounts/${Number(id)}/limits`, {
        method: 'PUT',
        ...j({ limits }),
      });
      ui.toast(r.sitesReapplied ? 'Saved; limits and sites are being applied' : 'Saved; limits are being applied');
    } catch (e) {
      btn.disabled = false;
      ui.toast(e.message);
    }
  });
  const isoPost = async (b, msg) => {
    await ui.api('/api/security/isolation', { method: 'POST', ...j(b) });
    ui.toast(msg);
    ui.renderPage();
  };
  on('iso-homes', () => {
    if (confirm('Close every active home still open to other accounts?')) isoPost({ homes: true }, 'Homes closed');
  });
  on('iso-hidepid', () => isoPost({ hidepid: iso.hidepid.mode !== 'invisible' }, 'Saved'));
  on('iso-tmp', () => isoPost({ tmp: !iso.tmp.enabled }, 'Saved'));
}

// Route name, as in the NAV table of app.js, to the function that draws the page.
export const pages = {
  securitycenter: securityCenter,
  detections, // detections.js
  isolation,
  webhooks,
  serverconfig: serverConfig,
  mailserver: mailServerSettings,
  reversedns: reverseDNS,
  nettools: netTools,
  accounttools: accountTools,
  leech,
  webdisk: webDisk,
  mailinglists: mailingLists,
  mailfilter: mailFilter,
  mailqueue: async (content, ui) => (await import('./mail-queue.js')).mailQueue(content, ui),
  emailtools: emailTools,
  sitesettings: siteSettings,
  monitor: async (content, ui) => (await import('./monitor.js')).monitor(content, ui),
  wordpress: async (content, ui) => (await import('./wordpress.js')).wordpress(content, ui),
  lscache: async (content, ui) => (await import('./lscache.js')).lscache(content, ui),
  redis: async (content, ui) => (await import('./redis.js')).redis(content, ui),
  ipaddresses: async (content, ui) => (await import('./ip-addresses.js')).ipAddresses(content, ui),
  containers: async (content, ui) => (await import('./containers.js')).containers(content, ui),
  restoreremote: async (content, ui) => (await import('./backup-remote.js')).backupRemote(content, ui),
  csf: async (content, ui) => (await import('./csf.js')).csf(content, ui),
  webpages: async (content, ui) => (await import('./web-pages.js')).webPages(content, ui),
  malware: async (content, ui) => (await import('./malware-scan.js')).malwareScan(content, ui),
  dnstemplate: async (content, ui) => (await import('./dns-certs.js')).dnsTemplate(content, ui),
  dnsttl: async (content, ui) => (await import('./dns-certs.js')).dnsTTL(content, ui),
  dbservers: async (content, ui) => (await import('./databases.js')).databaseServers(content, ui),
  serverlogs: async (content, ui) => (await import('./server-logs.js')).serverLogs(content, ui),
  queries: async (content, ui) => (await import('./queries.js')).queries(content, ui),
  profile,
  users: async (content, ui) => (await import('./account-access.js')).users(content, ui),
  apitokens: async (content, ui) => (await import('./account-access.js')).apiTokens(content, ui),
  identities: async (content, ui) => (await import('./account-access.js')).identities(content, ui),
  oidc: async (content, ui) => (await import('./account-access.js')).signInProvider(content, ui),
};
