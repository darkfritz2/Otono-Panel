// Backup & transfers › Restore from destination (docs/BACKUPS.md): the backups a destination holds,
// and putting the panel and its accounts back from them on a rebuilt server. File names come from
// another server, so every value goes through esc().

const mb = (n) => (n < 1048576 ? `${Math.ceil(n / 1024)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const when = (stamp) =>
  new Date(
    stamp.replace(
      /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/,
      (_, y, mo, d, h, mi, s) => `${y}-${mo}-${d}T${h}:${mi}:${s}Z`,
    ),
  ).toLocaleString();
const card = (title, body) => `<div class="card" style="margin-top:14px"><h2>${title}</h2>${body}</div>`;
let chosen = ''; // the destination, kept while the page is redrawn

export async function backupRemote(content, ui) {
  const { esc } = ui;
  const [destinations, run] = await Promise.all([
    ui.api('/api/backup-destinations'),
    ui.api('/api/server/panel-restore'),
  ]);
  const items = destinations.items;
  if (!items.some((d) => String(d.id) === chosen)) chosen = items.length === 1 ? String(items[0].id) : '';
  content.innerHTML =
    ui.head(
      'Restore from destination',
      'For a server that was installed again: the panel reads which backups a destination holds and puts them back.',
      '<a class="btn" href="/restore">Backups on this server</a> <button class="btn" id="br-add">Add destination</button>',
    ) +
    runCard(esc, run) +
    card(
      '1. Where the backups are',
      items.length
        ? `<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><div class="field" style="min-width:260px"><label for="br-dest">Destination</label><select id="br-dest"><option value="">Choose</option>${items.map((d) => `<option value="${d.id}" ${String(d.id) === chosen ? 'selected' : ''}>${esc(d.name)} (${esc(d.type)})</option>`).join('')}</select></div><button class="btn primary" id="br-read" style="margin-bottom:12px">Show backups</button></div>
          <p class="small muted">Read as the destination works: over SSH, from the NFS export, from the local folder of every server, or through S3, FTP, WebDAV or Google Drive. Nothing is changed there.</p>
          <button class="btn sm" id="br-key">SSH key of this server</button><div id="br-key-box" aria-live="polite"></div>`
        : '<p>No destination yet. Add the one your old server sent its backups to.</p>',
    ) +
    '<div id="br-list" aria-live="polite"></div>' +
    finishCard(run);

  document.getElementById('br-add').onclick = () => ui.addDestination(false);
  if (run.state === 'running') ui.renderSoon(4000);
  const finish = document.getElementById('br-finish');
  if (finish)
    finish.onclick = async () => {
      if (!confirm('Are all accounts restored? Scheduled backups and their clean-up start again after this step.'))
        return;
      finish.disabled = true;
      try {
        await ui.api('/api/server/panel-restore', { method: 'POST', body: '{}' });
        ui.renderPage();
      } catch (e) {
        ui.toast(e.message);
        finish.disabled = false;
      }
    };
  if (!items.length) return;
  document.getElementById('br-key').onclick = () => showKey(ui);
  const select = document.getElementById('br-dest');
  const read = async () => {
    chosen = select.value;
    const box = document.getElementById('br-list');
    if (!chosen) return void (box.innerHTML = '');
    const id = chosen;
    box.innerHTML = card('Backups', '<p class="muted">Reading the destination…</p>');
    try {
      const [data, nodes] = await Promise.all([
        ui.api(`/api/backup-destinations/${id}/backups`),
        ui.api('/api/nodes?ready=1'),
      ]);
      if (id === chosen && box.isConnected) drawBackups(box, ui, id, data, run, nodes.items);
    } catch (e) {
      if (id === chosen && box.isConnected)
        box.innerHTML = card(
          'Backups',
          `<p role="alert"><strong>The destination could not be read:</strong> ${esc(e.message)}</p><p class="small muted">An SSH destination without a private key of its own needs this server's SSH key on the backup server (button above). A server that was installed again has a new key.</p>`,
        );
    }
  };
  document.getElementById('br-read').onclick = read;
  select.onchange = read;
  if (chosen && run.state !== 'running') read(); // the page is drawn every 4 seconds meanwhile
}

// runCard: the last run of panel-restore.sh.
function runCard(esc, run) {
  if (run.state === 'none') return '';
  const what = run.mode === 'finish' ? 'Last step' : 'Panel restore';
  const text = { running: 'is running…', completed: 'is done', failed: 'did not finish' }[run.state];
  return card(
    `${what} ${text}`,
    `<div role="${run.state === 'failed' ? 'alert' : 'status'}">${run.held ? '<p><strong>Scheduled backups are paused</strong> until step 4, so that their clean-up cannot remove the backups you restore from.</p>' : ''}<details ${run.state === 'completed' ? '' : 'open'}><summary>Log</summary><pre class="small" style="white-space:pre-wrap">${esc(run.log || '')}</pre></details></div>`,
  );
}

function finishCard(run) {
  if (run.held && !run.ready && run.state !== 'running')
    return card(
      '4. Last step',
      '<p><strong>Scheduled backups are paused</strong> until the last step. The panel backup is not in its place on this server, so run it as root with a copy of that file:</p><pre class="small">deploy/panel-restore.sh --finish otono-panel-&lt;stamp&gt;.tar</pre>',
    );
  if (!run.ready || run.state === 'running' || (run.mode === 'restore' && run.state !== 'completed')) return '';
  return card(
    '4. Last step',
    `<p>When every account is back and the add-ons are installed (webmail, calendars): writes the hostname, FTP and mail settings to the server, brings calendars, contacts and webmail address books back, and starts scheduled backups again. It can run more than once.</p><button class="btn ${run.held ? 'primary' : ''}" id="br-finish">${run.held ? 'Run the last step' : 'Run it again'}</button>`,
  );
}

async function showKey(ui) {
  const box = document.getElementById('br-key-box');
  try {
    const { publicKey, missing } = await ui.api('/api/backup-destinations/ssh-key', { method: 'POST', body: '{}' });
    box.innerHTML = `<p class="small" style="margin-top:10px">Add ${publicKey.includes('\n') ? 'these lines (one per server: each uploads its own backups)' : 'this line'} to <span class="mono">~/.ssh/authorized_keys</span> of the backup login on the backup server:</p><pre class="small" style="white-space:pre-wrap;word-break:break-all">${ui.esc(publicKey.replace(/^/gm, 'restrict '))}</pre>${missing?.length ? `<p class="small">Did not answer, its key is missing here: ${ui.esc(missing.join(', '))}</p>` : ''}`;
  } catch (e) {
    ui.toast(e.message);
  }
}

function drawBackups(box, ui, id, data, run, nodes) {
  const { esc } = ui;
  const byUser = new Map();
  for (const a of data.accounts) byUser.set(a.username, [...(byUser.get(a.username) || []), a]); // newest first
  // An account can be restored when it is new, or active.
  const state = (username) => {
    const k = data.known[username];
    if (!k) return { text: 'Not in the panel: a new account is made', ok: true, missing: true };
    if (k.status !== 'active') return { text: `${k.status}: cannot be restored`, ok: false };
    if (!k.local) return { text: `On ${k.server}: files and databases are overwritten`, ok: true };
    const there = byUser.get(username)[0].userExists;
    if (there === null) return { text: 'On this server: files and databases that are there are overwritten', ok: true };
    return there
      ? { text: 'On this server: files and databases are overwritten', ok: true }
      : { text: 'In the panel, files missing', ok: true, missing: true };
  };
  const fresh = data.panelAccounts === 0;
  const panelFirst = fresh && data.panel.length > 0;
  // Ticked: accounts of this panel without files. One the panel does not know was probably deleted on
  // purpose, unless there is no panel backup to tell.
  const several = new Set(data.accounts.map((a) => a.server)).size > 1; // local folders of several servers
  const rows = [...byUser]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([username, list]) => {
      const s = state(username);
      const domain = data.known[username]?.domain || '';
      return `<tr data-br-row="${esc(`${username} ${domain}`)}"><td><input type="checkbox" data-br-pick="${esc(username)}" aria-label="Restore ${esc(username)}" ${s.ok ? '' : 'disabled'} ${s.ok && s.missing && (data.known[username] || (fresh && !panelFirst)) ? 'checked' : ''}></td><td>${esc(username)}<div class="small muted">${esc(domain)}</div></td><td data-i18n>${s.missing ? `<span class="badge warn">${esc(s.text)}</span>` : esc(s.text)}</td><td><select data-br-file="${esc(username)}" aria-label="Backup of ${esc(username)}">${list.map((a) => `<option value="${esc(a.name)}">${esc(when(a.stamp))} (${mb(a.sizeBytes)}${a.encrypted ? ', encrypted' : ''}${a.server && (several || (data.known[username] && a.server !== data.known[username].server)) ? `, ${esc(a.server)}` : ''})</option>`).join('')}</select></td></tr>`;
    });
  const left = [
    data.cut ? `${data.cut} older account backups are not listed.` : '',
    data.encrypted
      ? `${data.encrypted} encrypted backups from before 2026-12-22 are not listed: their names do not say whose they are. Decrypt them by hand (docs/BACKUPS.md, Encryption).`
      : '',
    data.other ? `${data.other} other files are not listed.` : '',
  ].filter(Boolean);
  const panel = !data.panel.length
    ? '<p>No panel backup here. Without it, accounts are made again from their own backups with the default package. The old server sends panel backups only when <b>Back up System Files</b> is on.</p>'
    : fresh
      ? `<p>Brings back accounts, packages, settings, DNS records, users and passwords of the old server. Do this before the accounts. Do not choose a backup made after the old server was lost.</p><div class="field" style="max-width:420px"><label for="br-panel">Panel backup</label><select id="br-panel">${data.panel.map((p) => `<option value="${esc(p.name)}">${esc(when(p.stamp))} (${mb(p.sizeBytes)}${p.encrypted ? ', encrypted' : ''})</option>`).join('')}</select></div><button class="btn primary" id="br-panel-go">Restore the panel</button>`
      : `<p class="muted">Not needed: this panel has ${data.panelAccounts} account(s) already. ${data.panel.length} panel backup(s) here, the newest of ${esc(when(data.panel[0].stamp))}.</p>`;
  box.innerHTML =
    card('2. The panel', panel) +
    card(
      '3. Accounts',
      rows.length
        ? `${!panelFirst && data.accounts.some((a) => a.encrypted) ? '<p class="small muted">Encrypted backups open with the backup key of the server that made them. On a new server the panel restore brings it back.</p>' : ''}${panelFirst ? '<p role="note"><strong>Restore the panel first.</strong> Accounts restored before it are made new, with the default package.</p>' : ''}<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px"><input id="br-q" type="search" placeholder="Search accounts" aria-label="Search accounts" style="max-width:220px"><button class="btn sm" id="br-all">Select all shown</button><button class="btn sm" id="br-none">Select none</button>${
            nodes.length > 1
              ? `<select id="br-node" aria-label="Server for new accounts"><option value="">New accounts: the server with the most room</option>${nodes
                  .filter((n) => n.newAccounts)
                  .map((n) => `<option value="${esc(String(n.id))}">New accounts on ${esc(n.name)}</option>`)
                  .join('')}</select>`
              : ''
          }<button class="btn primary" id="br-go">Restore selected</button><span class="small muted" id="br-count"></span></div><div class="table-wrap" style="max-height:480px;overflow:auto"><table><thead><tr><th></th><th>Account</th><th>Here</th><th>Backup</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`
        : '<p class="muted">No account backup of this panel here.</p>',
    ) +
    (left.length ? `<p class="small muted">${left.map(esc).join(' ')}</p>` : '') +
    (data.problems?.length
      ? `<p class="small" role="note"><strong>Not read on every server:</strong> <span>${esc(data.problems.join('; '))}</span></p>`
      : '');

  const go = document.getElementById('br-panel-go');
  if (go)
    go.onclick = () =>
      panelDialog(
        ui,
        id,
        data.panel.find((p) => p.name === document.getElementById('br-panel').value),
      );
  if (!rows.length) return;
  const picks = () => [...box.querySelectorAll('[data-br-pick]')];
  const count = () => {
    const n = picks().filter((p) => p.checked).length;
    document.getElementById('br-count').textContent = `${n} selected`;
    document.getElementById('br-go').disabled = !n || run.state === 'running';
  };
  picks().forEach((p) => (p.onchange = count));
  document.getElementById('br-q').oninput = (e) => {
    const q = e.target.value.trim().toLowerCase();
    box.querySelectorAll('[data-br-row]').forEach((tr) => (tr.hidden = !tr.dataset.brRow.toLowerCase().includes(q)));
  };
  const mark = (on) => {
    picks().forEach((p) => !p.disabled && !(on && p.closest('tr').hidden) && (p.checked = on));
    count();
  };
  document.getElementById('br-all').onclick = () => mark(true);
  document.getElementById('br-none').onclick = () => mark(false);
  document.getElementById('br-go').onclick = async (e) => {
    const users = picks()
      .filter((p) => p.checked)
      .map((p) => p.dataset.brPick);
    const over = users.filter((u) => !state(u).missing);
    const names = [...box.querySelectorAll('[data-br-file]')]
      .filter((s) => users.includes(s.dataset.brFile))
      .map((s) => s.value);
    const warn = over.length
      ? `\n\nThese are in the panel now, and their files, databases, cron jobs and certificates are overwritten: ${over.slice(0, 20).join(', ')}${over.length > 20 ? ` and ${over.length - 20} more` : ''}. This cannot be undone.`
      : '';
    if (!confirm(`Restore ${users.length} account(s)? They are fetched and restored one after the other.${warn}`))
      return;
    e.target.disabled = true;
    try {
      await ui.api(`/api/backup-destinations/${id}/restore-accounts`, {
        method: 'POST',
        body: JSON.stringify({ names, nodeId: Number(document.getElementById('br-node')?.value || 0) }),
      });
      ui.toast('Restores queued: their progress is under Transfers & migration');
      ui.navigate('/migrations');
    } catch (error) {
      ui.toast(error.message);
      e.target.disabled = false;
    }
  };
  count();
}

function panelDialog(ui, id, copy) {
  ui.openModal(
    'Restore the panel',
    `Replaces everything in this panel with the backup of ${when(copy.stamp)}: accounts, settings, users and passwords. Use only a destination you trust.`,
    `<ul class="small"><li>The panel stops for a minute or two and signs you out.</li><li>Sign in again with the user name and password of the <b>old</b> server, then come back to this page for the accounts.</li><li>If it fails, the panel from now is put back.</li></ul>${ui.field('password', 'Your password here, now', '', 'password')}${copy.encrypted ? ui.field('recoveryKey', 'Recovery key of the panel backup') : ui.field('fingerprint', 'Fingerprint of the old server (recommended)', '', 'text', false) + '<p role="alert"><b>This copy is not encrypted.</b> With the fingerprint, a copy that was changed at the destination is refused. Without it, nothing shows whether it was changed. If you had encryption on, do not use it.</p>'}`,
    async (v) => {
      await ui.api(`/api/backup-destinations/${id}/restore-panel`, {
        method: 'POST',
        body: JSON.stringify({
          name: copy.name,
          password: v.password,
          recoveryKey: v.recoveryKey || '',
          fingerprint: v.fingerprint || '',
        }),
      });
      waitForPanel();
    },
    'Restore the panel',
  );
}

// waitForPanel: the panel goes away and comes back with another database, so this asks only the
// public health address and then loads the page again (sign-in, or this page when nothing changed).
function waitForPanel() {
  const content = document.getElementById('content');
  content.innerHTML = card(
    'The panel is being restored',
    '<p role="status">This takes a minute or two. This page loads again by itself. Then sign in with the user name and password of the old server.</p>',
  );
  const started = Date.now();
  let down = false;
  const poll = async () => {
    let ok = false;
    try {
      ok = (await fetch('/api/health', { cache: 'no-store' })).ok;
    } catch {}
    if (!ok) down = true;
    if (ok && (down || Date.now() - started > 90000)) return location.reload();
    if (Date.now() - started > 360000) {
      content.innerHTML = card(
        'The panel does not answer at this address',
        '<p role="alert">The restored panel may use the port, address or certificate of the old server: open it there. Otherwise look on the server: <span class="mono">/var/lib/otono/panel-restore/log</span> and <span class="mono">journalctl -u otonod</span>.</p>',
      );
      return;
    }
    setTimeout(poll, 1500);
  };
  setTimeout(poll, 1500);
}
