// Servers (docs/REMOTE_NODES.md): the servers this panel manages. "Add server" gives one
// command to paste on the new server; the rest runs by itself and is shown here step by step.
// Values go through esc().

// A name other servers can look up; the agent decides (publicHostname), this only picks the hint.
// A server without a name joins with its address as the name.
const hasPublicName = (host) => /\.[a-z][^.]*$/i.test(host) && !/^localhost|\.local(domain)?$/i.test(host);

const post = (body) => ({ method: 'POST', body: JSON.stringify(body || {}) });

// joinDialog: the command for one server, and what that server reports while it runs. ask is
// {id} for a server that is listed, else {role, address}. Returns the server's id.
export const joinDialog = async (ui, ask) => {
  const { api, esc, toast } = ui;
  let join;
  try {
    join = await api('/api/nodes/join-command', post(ask));
  } catch (error) {
    toast(error.message);
    return;
  }
  const dnsOnly = ask.role === 'dns';
  ui.openModal(
    `Add server: ${join.name}`,
    'Sign in to the new server as root and paste this command. It is valid for one hour and for one server.',
    `<div class="field"><label for="join-command">Command</label><textarea id="join-command" rows="5" class="mono" readonly>${esc(join.command)}</textarea></div>
     <p><button type="button" class="btn" id="join-copy">Copy the command</button></p>
     <p class="small" id="join-state" role="status">Waiting for the command to run on the new server</p>
     <p class="small muted">The new server must be an empty AlmaLinux machine. ${
       dnsOnly
         ? 'It installs a name server, then'
         : 'Give it its host name first, for example <code>hostnamectl set-hostname server2.example.com</code>: other mail servers often refuse mail from a server without one. It installs web, PHP, mail, DNS and MariaDB, then'
     } connects to this panel by itself. It must be able to reach this panel's address and port. You can close this window: the Servers page shows the progress too.</p>`,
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
        state.textContent = `Done: ${now.name} (${now.hostname}) is connected. ${dnsOnly ? 'It copies the DNS zones of all accounts.' : 'New accounts can be placed on it.'}`;
        clearInterval(watch);
      } else if (now.status === 'joining') state.textContent = now.joinStep || state.textContent;
      else state.textContent = now.joinStep || 'Certificate issued; waiting for the server to answer';
    } catch {
      /* the next round tries again */
    }
  }, 3000);
  return join.id;
};

export async function nodes(content, ui) {
  const { api, esc, toast } = ui;
  const [data, saved] = await Promise.all([api('/api/nodes'), api('/api/nodes/settings').catch(() => ({ items: [] }))]);
  const items = data.items || [];
  const planned = [
    ...(data.plannedAccounts || []).map((ip) => ({ ip, role: 'hosting' })),
    ...(data.plannedDns || []).map((ip) => ({ ip, role: 'dns' })),
  ];
  const card = (n) => {
    const joining = n.status === 'joining';
    const dnsOnly = n.role === 'dns';
    const where = n.isLocal ? 'This server: the panel runs here' : n.hostname || n.address || '';
    const line = joining
      ? `<div class="small" style="margin-top:6px">${esc(n.joinStep || 'Waiting for the command to run on the new server')}</div>`
      : `<div class="small" style="margin-top:6px">${esc(where)}${n.address && n.address !== where ? ' · ' + esc(n.address) : ''}</div><div class="small muted">${dnsOnly ? 'DNS only' : `${Number(n.accounts)} accounts`}${n.version ? ` · agent ${esc(n.version)}${n.version !== data.panelVersion ? ` (the panel runs ${esc(data.panelVersion)}; the server updates itself within the hour)` : ''}` : ''}</div>${n.certExpiresAt ? `<div class="small muted">Certificate between the panel and this server: until ${esc(new Date(n.certExpiresAt).toLocaleDateString())}, renewed by itself</div>` : ''}${n.joinStep ? `<div class="small" style="margin-top:6px">${esc(n.joinStep)}</div>` : ''}${
          n.isLocal || dnsOnly || hasPublicName(n.hostname || '')
            ? ''
            : `<div class="small" style="margin-top:6px"><strong>No host name yet:</strong> mail programs cannot send through this server. Point a name such as server2.example.com at ${esc(n.address || 'its address')}, run <code>hostnamectl set-hostname server2.example.com</code> on the server, then press Mail certificate.</div>`
        }`;
    // The Mail Server page asks for the first other server's certificate then, not for the panel's.
    const buttons = n.isLocal
      ? `<button class="btn sm" data-cert="${n.id}" title="The certificate for this server's own name: the panel's sign-in page uses it. Port 80 must reach this server for that name.">Panel certificate</button>${n.role === 'panel' ? ` <button class="btn sm" id="host-here" title="Installs mail, DNS, FTP and phpMyAdmin on the panel's own server">Host accounts here too</button>` : ''}`
      : (joining
          ? `<button class="btn sm" data-join="${n.id}" data-role="${esc(n.role)}">New command</button> `
          : `<button class="btn sm" data-test="${n.id}">Test</button> ${dnsOnly ? '' : `<button class="btn sm" data-cert="${n.id}" title="The certificate for the server's own name, which mail programs need. The panel also gets it by itself.">Mail certificate</button> `}${n.certExpiresAt ? `<button class="btn sm" data-renew="${n.id}" title="A new certificate for the connection between the panel and this server. Nothing stops meanwhile.">Renew certificate</button> ` : ''}`) +
        `<button class="btn sm danger" data-remove="${n.id}" data-name="${esc(n.name)}">Remove</button>`;
    // Off keeps the accounts that are there: the panel's own server can then only run the panel.
    const placing =
      n.isLocal && n.role === 'panel'
        ? '<p class="small" style="margin-top:10px">For the panel only: accounts go to the other servers.</p>'
        : dnsOnly
          ? '<p class="small" style="margin-top:10px">For DNS only: it copies the zones of all accounts and answers for them.</p>'
          : `<p class="small" style="margin-top:10px"><label><input type="checkbox" data-placing="${n.id}" ${n.newAccounts ? 'checked' : ''}> New accounts can be created on this server</label></p>`;
    return `<div class="card"><div style="display:flex;justify-content:space-between;gap:8px"><h2>${esc(n.name)} ${n.isLocal ? '<span class="badge">panel</span>' : ''}</h2>${ui.badge(n.status)}</div>${line}${placing}<div style="margin-top:10px">${buttons}</div></div>`;
  };
  // Servers named in the setup or the installer that have not joined yet.
  const plannedCard = ({ ip, role }) =>
    `<div class="card"><div style="display:flex;justify-content:space-between;gap:8px"><h2>${role === 'dns' ? 'DNS server' : 'Server for accounts'} ${esc(ip)}</h2>${ui.badge('waiting')}</div><div class="small" style="margin-top:6px">Named when this panel was set up. Get its command, then paste it into that server.</div><div style="margin-top:10px"><button class="btn sm primary" data-planned="${esc(ip)}" data-role="${role}">Get command</button> <button class="btn sm danger" data-unplan="${esc(ip)}" data-role="${role}">Remove</button></div></div>`;
  // settingsCard: only what is not plainly "the common setting, taken by the server".
  const settingsCard = () => {
    const rest = saved.items.filter((s) => s.own || s.state !== 'applied');
    const behind = items.filter((n) => !n.isLocal && rest.some((s) => s.nodeId === n.id && s.state !== 'applied'));
    const state = (s) =>
      s.state === 'failed'
        ? `<span style="color:var(--danger)">Not taken: ${esc(s.error)}</span>`
        : s.state === 'waiting'
          ? 'Not confirmed by the server yet'
          : 'In use';
    return `<div class="card" style="margin-top:14px"><h2>Settings of every server</h2><p class="small muted">What you set for all servers is sent to each of them, and again to one that was away. A server can have its own value: choose it above a settings page before you save.</p>${
      rest.length
        ? `<div class="table-wrap"><table><thead><tr><th>Server</th><th>Setting</th><th>State</th><th></th></tr></thead><tbody>${rest
            .map(
              (s) =>
                `<tr><td>${esc(s.server)}</td><td>${esc(s.label)}${s.own ? ' <span class="badge">own value</span>' : ''}</td><td class="small">${state(s)}</td><td>${s.own ? `<button class="btn sm" data-common="${Number(s.nodeId)}" data-setting="${esc(s.name)}" data-label="${esc(s.label)}">Use the common setting</button>` : ''}</td></tr>`,
            )
            .join('')}</tbody></table></div>`
        : '<p class="small">Every server follows the common settings and has taken them.</p>'
    }${behind.map((n) => `<button class="btn sm" data-resend="${Number(n.id)}" style="margin:10px 8px 0 0">Send ${esc(n.name)} its settings again</button>`).join('')}</div>`;
  };
  content.innerHTML =
    ui.head(
      'Servers',
      'The servers this panel manages. Each account lives on one of them.',
      `<button class="btn primary" id="add-node">Add server</button>`,
    ) +
    `<div class="grid cols-2">${items.map(card).join('')}${planned.map(plannedCard).join('')}</div>` +
    (items.filter((n) => n.role !== 'dns' && n.status !== 'joining').length > 1 ? settingsCard() : '') +
    (items.length < 2
      ? `<p class="small muted" style="margin-top:14px">To add a server: install AlmaLinux on a new, empty machine, press Add server and paste the command it shows into that machine as root. Nothing else has to be set up there.</p>`
      : '');

  document.getElementById('add-node').onclick = () =>
    ui.openModal(
      'Add server',
      'What is the new server for?',
      `<div class="field"><label><input type="radio" name="role" value="hosting" checked> Accounts</label><p class="small muted">Websites, mail, databases and FTP. Its name server holds the DNS zones of its accounts.</p></div>
       <div class="field"><label><input type="radio" name="role" value="dns"> DNS only</label><p class="small muted">Only a name server. It copies the zones of all accounts from the other servers and answers for them, and new domains get these servers as ns1, ns2 and so on. The panel opens port 53 on all its servers for this. Two DNS servers are usual: add them one after the other.</p></div>`,
      (values) => joinDialog(ui, { role: values.role }),
      'Get the command',
    );
  content.querySelectorAll('[data-planned]').forEach((b) => {
    b.onclick = () => joinDialog(ui, { role: b.dataset.role, address: b.dataset.planned });
  });
  content.querySelectorAll('[data-unplan]').forEach((b) => {
    b.onclick = async () => {
      if (
        !confirm(
          `Remove ${b.dataset.unplan} from the list?${b.dataset.role === 'dns' ? ' New domains then no longer name it.' : ''}`,
        )
      )
        return;
      try {
        await api(`/api/nodes/planned-dns?address=${encodeURIComponent(b.dataset.unplan)}`, { method: 'DELETE' });
      } catch (error) {
        toast(error.message);
      }
      ui.renderSoon(0);
    };
  });
  content.querySelectorAll('[data-resend]').forEach((b) => {
    b.onclick = async () => {
      b.disabled = true;
      try {
        await api(`/api/nodes/${b.dataset.resend}/settings`, post());
        toast('Being sent: the list shows what the server answers');
      } catch (error) {
        toast(error.message);
      }
      ui.renderSoon(5000);
    };
  });
  content.querySelectorAll('[data-common]').forEach((b) => {
    b.onclick = async () => {
      if (!confirm(`Remove this server’s own value of “${b.dataset.label}” and use the common one?`)) return;
      b.disabled = true;
      try {
        const got = await api(`/api/nodes/${b.dataset.common}/settings?name=${encodeURIComponent(b.dataset.setting)}`, {
          method: 'DELETE',
        });
        toast(
          got.commonKept
            ? 'The server uses the common setting'
            : 'No common value was saved yet: the server stays as it is until you save one',
        );
      } catch (error) {
        toast(error.message);
      }
      ui.renderSoon(0);
    };
  });
  const hostHere = document.getElementById('host-here');
  if (hostHere)
    hostHere.onclick = async () => {
      const id = items.find((n) => n.isLocal).id;
      if (!confirm('Install mail, DNS, FTP and phpMyAdmin on the panel’s own server? It then takes accounts as well.'))
        return;
      hostHere.disabled = true;
      try {
        await api(`/api/nodes/${id}/hosting`, post());
        toast('Installing: the progress is in the corner, the result under Jobs');
      } catch (error) {
        toast(error.message);
        hostHere.disabled = false;
      }
    };
  // A new command ends the old one: a server that is running it would stop half way.
  content
    .querySelectorAll('[data-join]')
    .forEach(
      (b) =>
        (b.onclick = () =>
          confirm(
            'Make a new command for this server? The command you got before stops working, also on a server that is running it right now.',
          ) && joinDialog(ui, { id: Number(b.dataset.join), role: b.dataset.role })),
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
  content.querySelectorAll('[data-renew]').forEach(
    (b) =>
      (b.onclick = async () => {
        b.disabled = true;
        try {
          const got = await api(`/api/nodes/${b.dataset.renew}/renew`, post());
          toast(`Renewed: the new certificate is valid until ${new Date(got.expiresAt).toLocaleDateString()}`);
        } catch (error) {
          toast(error.message);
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
