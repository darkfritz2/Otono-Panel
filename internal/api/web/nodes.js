// Servers (docs/REMOTE_NODES.md): the servers this panel manages. "Add server" gives one
// command to paste on the new server; the rest runs by itself and is shown here step by step.
// Values go through esc().

// A name other servers can look up; the agent decides (publicHostname), this only picks the hint.
// A server without a name joins with its address as the name.
const hasPublicName = (host) => /\.[a-z][^.]*$/i.test(host) && !/^localhost|\.local(domain)?$/i.test(host);

const post = (body) => ({ method: 'POST', body: JSON.stringify(body || {}) });

export async function nodes(content, ui) {
  const { api, esc, toast } = ui;
  const data = await api('/api/nodes');
  const items = data.items || [];
  const card = (n) => {
    const joining = n.status === 'joining';
    const where = n.isLocal ? 'This server: the panel runs here' : n.hostname || n.address || '';
    const line = joining
      ? `<div class="small" style="margin-top:6px">${esc(n.joinStep || 'Waiting for the command to run on the new server')}</div>`
      : `<div class="small" style="margin-top:6px">${esc(where)}${n.address && n.address !== where ? ' · ' + esc(n.address) : ''}</div><div class="small muted">${Number(n.accounts)} accounts${n.version ? ` · agent ${esc(n.version)}${n.version !== data.panelVersion ? ` (the panel runs ${esc(data.panelVersion)}; the server updates itself within the hour)` : ''}` : ''}</div>${n.joinStep ? `<div class="small" style="margin-top:6px">${esc(n.joinStep)}</div>` : ''}${
          n.isLocal || hasPublicName(n.hostname || '')
            ? ''
            : `<div class="small" style="margin-top:6px"><strong>No host name yet:</strong> mail programs cannot send through this server. Point a name such as server2.example.com at ${esc(n.address || 'its address')}, run <code>hostnamectl set-hostname server2.example.com</code> on the server, then press Mail certificate.</div>`
        }`;
    // The Mail Server page asks for the first other server's certificate then, not for the panel's.
    const buttons = n.isLocal
      ? n.role === 'panel'
        ? `<button class="btn sm" data-cert="${n.id}" title="The certificate for this server's own name: the panel's sign-in page uses it. Port 80 must reach this server for that name.">Panel certificate</button>`
        : ''
      : (joining
          ? `<button class="btn sm" data-join="${n.id}">New command</button> `
          : `<button class="btn sm" data-test="${n.id}">Test</button> <button class="btn sm" data-cert="${n.id}" title="The certificate for the server's own name, which mail programs need. The panel also gets it by itself.">Mail certificate</button> `) +
        `<button class="btn sm danger" data-remove="${n.id}" data-name="${esc(n.name)}">Remove</button>`;
    // Off keeps the accounts that are there: the panel's own server can then only run the panel.
    const placing =
      n.isLocal && n.role === 'panel'
        ? '<p class="small" style="margin-top:10px">For the panel only: accounts go to the other servers.</p>'
        : `<p class="small" style="margin-top:10px"><label><input type="checkbox" data-placing="${n.id}" ${n.newAccounts ? 'checked' : ''}> New accounts can be created on this server</label></p>`;
    return `<div class="card"><div style="display:flex;justify-content:space-between;gap:8px"><h2>${esc(n.name)} ${n.isLocal ? '<span class="badge">panel</span>' : ''}</h2>${ui.badge(n.status)}</div>${line}${placing}<div style="margin-top:10px">${buttons}</div></div>`;
  };
  content.innerHTML =
    ui.head(
      'Servers',
      'The servers this panel manages. Each account lives on one of them.',
      `<button class="btn primary" id="add-node">Add server</button>`,
    ) +
    `<div class="grid cols-2">${items.map(card).join('')}</div>` +
    (items.length < 2
      ? `<p class="small muted" style="margin-top:14px">To add a server: install AlmaLinux on a new, empty machine, press Add server and paste the command it shows into that machine as root. Nothing else has to be set up there.</p>`
      : '');

  // joinDialog: the command for one server, and what that server reports while it runs.
  const joinDialog = async (id) => {
    let join;
    try {
      join = await api('/api/nodes/join-command', post(id ? { id: Number(id) } : {}));
    } catch (error) {
      toast(error.message);
      return;
    }
    ui.openModal(
      `Add server: ${join.name}`,
      'Sign in to the new server as root and paste this command. It is valid for one hour and for one server.',
      `<div class="field"><label for="join-command">Command</label><textarea id="join-command" rows="5" class="mono" readonly>${esc(join.command)}</textarea></div>
       <p><button type="button" class="btn" id="join-copy">Copy the command</button></p>
       <p class="small" id="join-state" role="status">Waiting for the command to run on the new server</p>
       <p class="small muted">The new server must be an empty AlmaLinux machine. Give it its host name first, for example <code>hostnamectl set-hostname server2.example.com</code>: other mail servers often refuse mail from a server without one. It installs web, PHP, mail, DNS and MariaDB, then connects to this panel by itself. It must be able to reach this panel's address and port. You can close this window: the Servers page shows the progress too.</p>`,
      async () => ui.renderSoon(0),
      'Close',
    );
    document.getElementById('join-copy').onclick = () =>
      navigator.clipboard.writeText(join.command).then(
        () => toast('Copied'),
        () => {
          document.getElementById('join-command').select();
          toast('Your browser did not allow copying. The command is selected: press Ctrl+C');
        },
      );
    // Until the window is closed or the server is in.
    const watch = setInterval(async () => {
      const state = document.getElementById('join-state');
      if (!state) {
        clearInterval(watch);
        return;
      }
      try {
        const now = ((await api('/api/nodes')).items || []).find((n) => n.id === join.id);
        if (!now) return;
        if (now.status === 'online') {
          state.textContent = `Done: ${now.name} (${now.hostname}) is connected. New accounts can be placed on it.`;
          clearInterval(watch);
        } else if (now.status === 'joining') state.textContent = now.joinStep || state.textContent;
        else state.textContent = now.joinStep || 'Certificate issued; waiting for the server to answer';
      } catch {
        /* the next round tries again */
      }
    }, 3000);
  };

  document.getElementById('add-node').onclick = () => joinDialog(0);
  // A new command ends the old one: a server that is running it would stop half way.
  content
    .querySelectorAll('[data-join]')
    .forEach(
      (b) =>
        (b.onclick = () =>
          confirm(
            'Make a new command for this server? The command you got before stops working, also on a server that is running it right now.',
          ) && joinDialog(b.dataset.join)),
    );
  // What a joining server reports shows up by itself.
  if (items.some((n) => n.status === 'joining' || n.status === 'unknown') && !document.getElementById('join-state'))
    ui.renderSoon(5000);
  content.querySelectorAll('[data-test]').forEach(
    (b) =>
      (b.onclick = async () => {
        b.disabled = true;
        try {
          await api(`/api/nodes/${b.dataset.test}/test`, post());
          toast('The server answers');
        } catch (error) {
          toast(`The server does not answer: ${error.message}`);
        }
        ui.renderSoon(0);
      }),
  );
  content.querySelectorAll('[data-placing]').forEach(
    (box) =>
      (box.onchange = async () => {
        box.disabled = true;
        try {
          await api(`/api/nodes/${box.dataset.placing}/new-accounts`, {
            method: 'PUT',
            body: JSON.stringify({ enabled: box.checked }),
          });
          const others = items.some((n) => n.newAccounts && n.id !== Number(box.dataset.placing));
          toast(
            box.checked
              ? 'New accounts can be created on this server'
              : others
                ? 'No new accounts on this server; the ones it has stay'
                : 'No server takes new accounts now',
          );
        } catch (error) {
          toast(error.message);
        }
        ui.renderSoon(0);
      }),
  );
  content.querySelectorAll('[data-cert]').forEach(
    (b) =>
      (b.onclick = async () => {
        b.disabled = true;
        try {
          const got = await api(`/api/mail/tls/hostname?node=${b.dataset.cert}`, post());
          toast(
            got.queued
              ? 'Requested: the result shows under Jobs'
              : `${got.hostname} has a valid certificate; it is renewed by itself`,
          );
        } catch (error) {
          toast(error.message);
        }
        ui.renderSoon(0);
      }),
  );
  content.querySelectorAll('[data-remove]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm(`Remove the server ${b.dataset.name} from the panel? The server itself is not changed.`)) return;
        try {
          await api(`/api/nodes/${b.dataset.remove}`, { method: 'DELETE' });
          toast('Removed');
          ui.renderSoon(0);
        } catch (error) {
          toast(error.message);
        }
      }),
  );
}
