// Database servers and the MariaDB version (docs/DATABASES.md). Loaded by
// pages-extra.js on first use. Every value is escaped.

const body = (method, data) => ({ method, body: JSON.stringify(data) });
const card = (title, text, actions = '') =>
  `<div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><h2>${title}</h2><div>${actions}</div></div>${text}</div>`;
const size = (n) => {
  const b = Number(n || 0);
  if (b >= 1 << 30) return `${(b / (1 << 30)).toFixed(1)} GB`;
  if (b >= 1 << 20) return `${(b / (1 << 20)).toFixed(1)} MB`;
  return `${Math.ceil(b / 1024)} KB`;
};

// ---- Administrator: database servers and the MariaDB version of each server (/dbservers) ----
export async function databaseServers(content, ui) {
  const { esc } = ui;
  const { items } = await ui.api('/api/server/database-servers');
  const own = !items.some((s) => s.default);
  const rows = items
    .map(
      (s) =>
        `<tr><td><strong>${esc(s.name)}</strong></td><td class="mono small">${esc(s.host)}:${esc(s.port)}</td><td class="mono small">${esc(s.user)}</td><td>${s.tls ? '<span class="badge ok">TLS, certificate checked</span>' : '<span class="badge danger">not encrypted</span>'}</td><td>${esc(s.databases)}</td><td>${s.default ? '<span class="badge">new databases</span>' : ''}</td><td><button class="btn sm" data-dbs-test="${esc(s.id)}">Test</button> <button class="btn sm" data-dbs-edit="${esc(s.id)}">Change</button> ${s.default ? '' : `<button class="btn sm" data-dbs-default="${esc(s.id)}">Use for new databases</button>`} <button class="btn sm danger" data-dbs-delete="${esc(s.id)}" ${s.databases ? 'disabled title="Databases are on it"' : ''}>Remove</button></td></tr>`,
    )
    .join('');
  content.innerHTML =
    ui.head(
      'Database servers',
      "Customer databases can be on other MariaDB servers. The panel's own database always stays on this one.",
      '<button class="btn primary" id="dbs-add">Add server</button>',
    ) +
    `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Address</th><th>Administrator</th><th>Connection</th><th>Databases</th><th></th><th></th></tr></thead><tbody><tr><td><strong data-i18n>This server</strong></td><td class="mono small">localhost</td><td></td><td></td><td></td><td>${own ? '<span class="badge">new databases</span>' : ''}</td><td>${own ? '' : '<button class="btn sm" data-dbs-default="0">Use for new databases</button>'}</td></tr>${rows}</tbody></table></div>
    <p class="small muted">Databases that exist stay where they are until you move them below. These work on this server only: the Remote MySQL switch and the database part of the Monitor. The version below is the one of the server chosen above.</p>` +
    card('Move a database', '<div id="dbm-form"></div><div id="dbm-lists"></div>') +
    card('MariaDB version', '<div id="mdb-version"><p class="small muted">Reading the package list…</p></div>');

  const each = (key, fn) =>
    content.querySelectorAll(`[data-dbs-${key}]`).forEach((b) => {
      b.onclick = async () => {
        b.disabled = true;
        try {
          await fn(b.getAttribute(`data-dbs-${key}`));
        } catch (e) {
          ui.toast(e.message);
        }
        b.disabled = false;
      };
    });
  // One line for the panel's own server; with more servers, what each of them found.
  const report = (r) => {
    if (r.servers.length < 2) return ui.toast(said(r));
    ui.openModal(
      'Connection test',
      'Each server signs in from its own address.',
      `<div class="table-wrap"><table><thead><tr><th>Server</th><th>Connection</th><th>Seen there as</th></tr></thead><tbody>${r.servers
        .map((s) =>
          s.error
            ? `<tr><td>${esc(s.name)}</td><td colspan="2"><span class="badge danger">no connection</span> <span class="small" data-i18n>${esc(s.error)}</span></td></tr>`
            : `<tr><td>${esc(s.name)}</td><td>${s.encrypted ? '<span class="badge ok">encrypted</span>' : '<span class="badge danger">not encrypted</span>'}${s.warning ? `<div class="small" data-i18n>${esc(s.warning)}</div>` : ''}</td><td class="mono small">${esc(s.clientHost)}</td></tr>`,
        )
        .join('')}</tbody></table></div>`,
      async () => {},
      'Close',
    );
  };
  const said = (r) =>
    `MariaDB ${String(r.version).split('-')[0]} answers; this server is ${r.clientHost} there. ${r.encrypted ? 'The connection is encrypted.' : 'The connection is NOT encrypted.'}`;
  each('test', async (id) =>
    report(await ui.api(`/api/server/database-servers/${Number(id)}/test`, { method: 'POST' })),
  );
  each('default', async (id) => {
    await ui.api('/api/server/database-servers/default', body('PUT', { id: Number(id) }));
    ui.toast('New databases go there from now on');
    ui.renderPage();
  });
  each('delete', async (id) => {
    if (!window.confirm('Remove this database server from the panel? Nothing changes on the server itself.')) return;
    await ui.api(`/api/server/database-servers/${Number(id)}`, { method: 'DELETE' });
    ui.renderPage();
  });
  const form = (s = {}) => {
    ui.openModal(
      s.id ? `Change ${s.name}` : 'Add a database server',
      'The panel signs in there before it saves anything. The administrator needs all rights, with the right to grant them, from the address of every server of this panel.',
      ui.field('name', 'Name', s.name || '') +
        `<div class="grid cols-2">${ui.field('host', 'Host name or IPv4 address', s.host || '')}${ui.field('port', 'Port', s.port || 3306, 'number')}</div>` +
        ui.field('user', 'Administrator', s.user || '') +
        `<div class="field"><label>Password${s.id ? ' (empty: keep it)' : ''}</label><input name="password" type="password" autocomplete="new-password" ${s.id ? '' : 'required'}></div>` +
        `<label class="small" style="display:block"><input type="checkbox" name="tls" id="dbs-tls" ${s.tls === false ? '' : 'checked'}> Encrypt the connection and check the certificate (TLS)</label>
        <p class="small" id="dbs-warn" role="alert" hidden><strong>Without TLS, passwords and customer data cross the network readable, and nothing proves that the server is the right one. Only for a private network that nobody else uses.</strong></p>
        <div class="field" id="dbs-ca"><label>CA certificate (PEM), only when the server's certificate is from your own authority</label><textarea name="ca" rows="4" class="mono small">${esc(s.ca || '')}</textarea></div>`,
      async (v) => {
        const tls = v.tls === 'on';
        const r = await ui.api(
          `/api/server/database-servers${s.id ? `/${Number(s.id)}` : ''}`,
          body(s.id ? 'PATCH' : 'POST', { ...v, port: Number(v.port), tls, ca: tls ? v.ca : '' }),
        );
        ui.renderPage();
        report(r);
      },
      'Test and save',
    );
    const tls = document.getElementById('dbs-tls');
    const show = () => {
      document.getElementById('dbs-warn').hidden = tls.checked;
      document.getElementById('dbs-ca').hidden = !tls.checked;
    };
    tls.onchange = show;
    show();
  };
  document.getElementById('dbs-add').onclick = () => form();
  each('edit', async (id) => form(items.find((s) => String(s.id) === id)));
  versionCard(content.querySelector('#mdb-version'), ui);
  moveCard(content.querySelector('#dbm-form'), content.querySelector('#dbm-lists'), ui, items);
}

// moveCard moves a database to another server and lists the copies that moves left behind. The form
// is drawn once; only the lists are read again while a move runs, so nothing typed is lost.
async function moveCard(form, lists, ui, servers) {
  const { esc } = ui;
  let d;
  try {
    d = await ui.api('/api/server/database-moves');
  } catch (e) {
    if (form.isConnected) form.innerHTML = `<p class="small">${esc(e.message)}</p>`;
    return;
  }
  if (!form.isConnected) return;
  const serverName = (id, node) =>
    id
      ? (servers.find((s) => s.id === id) || { name: `server ${id}` }).name
      : node
        ? `the account's own server (${node})`
        : "the account's own server";
  moveLists(lists, ui, d, serverName);
  if (!servers.length) {
    form.innerHTML = '<p class="small muted">Add a database server first.</p>';
    return;
  }
  if (!d.databases.length) {
    form.innerHTML = '<p class="small muted">There are no customer databases to move.</p>';
    return;
  }
  form.innerHTML = `<p class="small muted">While it is copied, sites can read the database but not save anything. The old copy stays where it was, closed, until you delete it here. The panel changes the address in the settings of WordPress sites; for other apps it tells you what to change.</p>
    <div class="grid cols-2"><div class="field"><label for="dbm-q">Search</label><input id="dbm-q" type="search" placeholder="Database or account"></div>
    <div class="field"><label for="dbm-name">Database</label><select id="dbm-name">${d.databases.map((x) => `<option value="${esc(x.name)}">${esc(x.name)} (${esc(x.account)}, on ${esc(serverName(x.serverId, x.node))})</option>`).join('')}</select></div>
    <div class="field"><label for="dbm-to">Move to</label><select id="dbm-to"></select></div></div>
    <p><button class="btn" id="dbm-check">Check this move</button></p><div id="dbm-plan" aria-live="polite"></div>`;
  const get = (id) => form.querySelector(`#${id}`);
  const name = get('dbm-name');
  const to = get('dbm-to');
  const plan = get('dbm-plan');
  const targets = () => {
    const x = d.databases.find((v) => v.name === name.value);
    // Between two other servers the way is over the account's own.
    to.innerHTML = x.serverId
      ? `<option value="0">${esc(serverName(0, x.node))}</option>`
      : servers.map((s) => `<option value="${Number(s.id)}">${esc(s.name)} (${esc(s.host)})</option>`).join('');
    plan.innerHTML = '';
  };
  const pick = (v) => {
    name.value = v;
    targets();
  };
  ui.selectSearch('dbm-q', 'dbm-name', pick);
  // Never a database that the search hides.
  get('dbm-q').addEventListener('input', () => {
    const first = [...name.options].find((o) => !o.hidden);
    if (first && name.selectedOptions[0]?.hidden) pick(first.value);
  });
  name.onchange = targets;
  to.onchange = () => (plan.innerHTML = '');
  targets();
  get('dbm-check').onclick = async (event) => {
    const button = event.target;
    const move = { name: name.value, serverId: Number(to.value) };
    const target = to.selectedOptions[0].textContent;
    const current = () => name.value === move.name && Number(to.value) === move.serverId;
    const list = (items) => `<ul class="small">${items.map((t) => `<li>${esc(t)}</li>`).join('')}</ul>`;
    button.disabled = true;
    plan.innerHTML = '<p class="small muted">Checking both servers…</p>';
    try {
      const r = await ui.api('/api/server/database-moves/check', body('POST', move));
      if (!current()) return;
      const version = (v) => esc(String(v).split('-')[0]);
      plan.innerHTML =
        `<p>${esc(r.tables)} tables, ${size(r.size)}, MariaDB ${version(r.from)} to ${version(r.to)}.</p>` +
        (r.problems.length
          ? `<p><span class="badge danger">cannot be moved</span></p>${list(r.problems)}`
          : `${r.sites.length ? `<p class="small">The panel changes these WordPress sites:</p>${list(r.sites)}` : ''}
            ${r.files.length ? `<p class="small"><strong>These files name the database, and the panel does not change them.</strong> Change the host from ${esc(r.oldHost)} to ${esc(r.host)} there right after the move:</p>${list(r.files)}` : ''}
            <p class="small">Any other program that uses this database needs the host <span class="mono">${esc(r.host)}</span> after the move. Name, user and password stay.</p>`) +
        (r.notes.length ? list(r.notes) : '') +
        (r.problems.length ? '' : '<p><button class="btn primary" id="dbm-go">Move the database</button></p>');
      const go = get('dbm-go');
      if (go)
        go.onclick = () =>
          ui.openModal(
            `Move ${move.name}`,
            `To ${target}. Sites cannot save anything in this database until the move is over. If a step fails, the database stays in use where it is.`,
            ui.field('confirm', `Type ${move.name} to confirm`, ''),
            async (v) => {
              await ui.api('/api/server/database-moves', body('POST', { ...move, confirm: v.confirm.trim() }));
              ui.toast('The move is queued');
              plan.innerHTML = '';
              refreshMoves(lists, ui, serverName);
            },
            'Move',
          );
    } catch (e) {
      if (current()) plan.innerHTML = `<p class="small">${esc(e.message)}</p>`;
    } finally {
      button.disabled = false;
    }
  };
}

async function refreshMoves(lists, ui, serverName) {
  try {
    const d = await ui.api('/api/server/database-moves');
    if (!lists.isConnected) return;
    // A move that ended changes the servers' counts and the choices above.
    if (!moveLists(lists, ui, d, serverName)) ui.renderSoon(0);
  } catch (e) {
    ui.toast(e.message);
    clearTimeout(lists.refreshTimer);
    lists.refreshTimer = setTimeout(() => lists.isConnected && refreshMoves(lists, ui, serverName), 15000);
  }
}

// moveLists draws the moves and the old copies; true while one is waiting or running.
function moveLists(lists, ui, d, serverName) {
  const { esc } = ui;
  const open = (j) => ['queued', 'running'].includes(j.status);
  const state = { completed: 'ok', failed: 'danger' };
  const text = (t) => esc(t).replaceAll('\n', '<br>');
  lists.innerHTML =
    (d.jobs.length
      ? `<h3>Moves of the last 7 days</h3><div class="table-wrap"><table><thead><tr><th>Database</th><th></th><th>Status</th><th>Started</th></tr></thead><tbody>${d.jobs
          .map(
            (j) =>
              `<tr><td class="mono small">${esc(j.name)}</td><td class="small" data-i18n>${j.clean ? `delete the old copy on ${esc(serverName(j.serverId))}` : `move to ${esc(serverName(j.serverId))}`}</td><td><span class="badge ${state[j.status] || 'warn'}">${esc(j.status)}</span>${j.message ? `<details ${j.status === 'failed' ? 'open' : ''}><summary class="small">Details</summary><p class="small" data-i18n>${text(j.message)}</p></details>` : ''}</td><td class="small">${esc(new Date(j.createdAt).toLocaleString())}</td></tr>`,
          )
          .join('')}</tbody></table></div>`
      : '') +
    (d.copies.length
      ? `<h3>Old copies</h3><p class="small muted">Nobody can use them, and what is saved now is not in them. Delete one when everything works with the new place. A database cannot go back while its old copy is there.</p><div class="table-wrap"><table><thead><tr><th>Database</th><th>Account</th><th>Copy on</th><th>Moved</th><th></th></tr></thead><tbody>${d.copies
          .map(
            (c) =>
              `<tr><td class="mono small">${esc(c.name)}${c.note ? `<details><summary class="small">What to change</summary><p class="small">${text(c.note)}</p></details>` : ''}</td><td>${esc(c.account)}</td><td class="small">${esc(serverName(c.serverId, c.node))}</td><td class="small">${esc(new Date(c.movedAt).toLocaleString())}</td><td><button class="btn sm danger" data-dbm-delete="${Number(c.id)}">Delete the old copy</button></td></tr>`,
          )
          .join('')}</tbody></table></div>`
      : '');
  lists.querySelectorAll('[data-dbm-delete]').forEach((b) => {
    const c = d.copies.find((x) => String(x.id) === b.dataset.dbmDelete);
    b.onclick = () =>
      ui.openModal(
        `Delete the old copy of ${c.name}`,
        `The copy on ${serverName(c.serverId, c.node)} from before the move is deleted for good. The database in use stays.`,
        ui.field('confirm', `Type ${c.name} to confirm`, ''),
        async (v) => {
          await ui.api(`/api/server/database-copies/${Number(c.id)}`, body('DELETE', { confirm: v.confirm.trim() }));
          ui.toast('The old copy is being deleted');
          refreshMoves(lists, ui, serverName);
        },
        'Delete the copy',
      );
  });
  const busy = d.jobs.some(open);
  clearTimeout(lists.refreshTimer); // one refresh chain
  if (busy) lists.refreshTimer = setTimeout(() => lists.isConnected && refreshMoves(lists, ui, serverName), 5000);
  return busy;
}

const outcome = {
  running: ['warn', 'running'],
  ok: ['ok', 'done'],
  not_applied: ['warn', 'not done, nothing changed'],
  rolled_back: ['warn', 'taken back'],
  failed: ['danger', 'needs you'],
  interrupted: ['danger', 'cut off, needs you'],
};

async function versionCard(box, ui, refresh = false) {
  const { esc } = ui;
  let d;
  try {
    d = await ui.api(`/api/server/mariadb-upgrade${refresh ? '?refresh=1' : ''}`);
  } catch (e) {
    if (box.isConnected) box.innerHTML = `<p class="small">${esc(e.message)}</p>`;
    return;
  }
  if (!box.isConnected) return;
  const ends = (date) =>
    !date
      ? 'the panel does not know its end of support'
      : date < d.today
        ? `<strong>no more updates since ${esc(date)}</strong>`
        : `gets updates until ${esc(date)}`;
  const waiting = d.job && ['queued', 'running'].includes(d.job.status);
  const last = d.last;
  const [cls, word] = (last && outcome[last.state]) || ['', ''];
  box.innerHTML =
    (d.version ? `<p>Installed: <strong>MariaDB ${esc(d.version)}</strong>, ${ends(d.supportEnds)}.</p>` : '') +
    (d.error ? `<p class="small">${esc(d.error)}</p>` : '') +
    (waiting || d.running
      ? '<p class="small"><strong>An upgrade is being checked or runs.</strong> On the panel’s own server the panel goes away for some minutes and comes back by itself. <a href="/jobs">Jobs</a> shows the checks.</p>'
      : '') +
    (d.job && d.job.status === 'failed'
      ? `<p class="small"><strong>The last upgrade did not start:</strong> ${esc(d.job.error)}</p>`
      : '') +
    (d.version && !waiting && !d.running
      ? (d.offers || []).length
        ? `<div class="table-wrap"><table><thead><tr><th>Offered by the repositories</th><th>Support</th><th></th></tr></thead><tbody>${d.offers.map((o) => `<tr><td>MariaDB ${esc(o.version)}</td><td class="small">${ends(o.supportEnds)}</td><td><button class="btn sm" data-mdb-up="${esc(o.series)}">Upgrade to ${esc(o.series)}</button></td></tr>`).join('')}</tbody></table></div>`
        : d.error
          ? ''
          : '<p class="small">The enabled repositories offer no newer version.</p>'
      : '') +
    ((d.missing || []).length
      ? `<p class="small muted">MariaDB ${d.missing.map(esc).join(', ')} gets updates too, but no enabled repository has it. The panel adds no repository: you would have to enable one that brings it as a package beside the installed version.</p>`
      : '') +
    (last
      ? `<details ${['failed', 'interrupted'].includes(last.state) ? 'open' : ''}><summary class="small">Last upgrade, ${esc(last.from)} to ${esc(last.to)}: <span class="badge ${cls}">${esc(word || last.state)}</span> ${new Date(last.finished || last.started).toLocaleString()}</summary><p class="small">${esc(last.message || last.step)}</p>${(last.manual || []).length ? `<p class="small"><strong>Do this as root, in this order:</strong></p><pre class="mono small">${esc(last.manual.join('\n'))}</pre>` : ''}${last.kept ? `<p class="small">The dump and the old data are in <span class="mono">${esc(last.folder)}</span>.</p>${['ok', 'rolled_back'].includes(last.state) && !d.running ? '<button class="btn sm danger" id="mdb-clean">Delete these copies</button>' : ''}` : ''}${d.log ? `<pre class="mono small" style="max-height:240px;overflow:auto">${esc(d.log)}</pre>` : ''}</details>`
      : '') +
    (waiting || d.running ? '' : '<p><button class="btn sm" id="mdb-refresh">Read the repositories again</button></p>');
  box.querySelectorAll('[data-mdb-up]').forEach((b) => {
    b.onclick = () =>
      ui.openModal(
        `Upgrade MariaDB to ${b.dataset.mdbUp}`,
        `First the panel checks every table, the disk space, the settings and the packages. Then every site that uses a database on this server${d.panel ? ', and the panel itself,' : ''} is offline for some minutes${d.panel ? '' : ', and the jobs of the panel wait'}. Every database is dumped and the data folder copied before anything changes; if a step fails, the old version comes back. There is no way to an older version after a success.`,
        ui.field('confirm', `Type ${d.server} to confirm`, ''),
        async (v) => {
          await ui.api(
            '/api/server/mariadb-upgrade',
            body('POST', { target: b.dataset.mdbUp, confirm: v.confirm.trim() }),
          );
          ui.toast('The checks start now');
          versionCard(box, ui);
        },
        'Start the upgrade',
      );
  });
  const on = (id, fn) => {
    const b = box.querySelector(`#${id}`);
    if (b)
      b.onclick = async () => {
        b.disabled = true;
        try {
          await fn();
        } catch (e) {
          ui.toast(e.message);
          b.disabled = false;
        }
      };
  };
  on('mdb-refresh', () => versionCard(box, ui, true));
  on('mdb-clean', async () => {
    if (
      !window.confirm(
        'Delete the dump and the copy of the old data? After that there is no way back to the state before the upgrade.',
      )
    )
      throw new Error('Not deleted');
    await ui.api('/api/server/mariadb-upgrade/copies', { method: 'DELETE' });
    versionCard(box, ui);
  });
  // One refresh chain per card: a button that redraws the card must not start a second one.
  clearTimeout(box.refreshTimer);
  if (waiting || d.running) box.refreshTimer = setTimeout(() => box.isConnected && versionCard(box, ui), 10000);
}
