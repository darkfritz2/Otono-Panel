// Servers (docs/REMOTE_NODES.md): the servers this panel manages. "Add server" gives one
// command to paste on the new server; the rest runs by itself and is shown here step by step.
// Values go through esc().

// A name other servers can look up; the agent decides (publicHostname), this only picks the hint.
// A server without a name joins with its address as the name.
const hasPublicName = (host) => /\.[a-z][^.]*$/i.test(host) && !/^localhost|\.local(domain)?$/i.test(host);

const post = (body) => ({ method: 'POST', body: JSON.stringify(body || {}) });

// joinDialog: the command for one server, and what that server reports while it runs. ask is
// {id} for a server that is listed, else {role, address}. Returns the server's id.
// again: the password for a machine that was installed again while the panel still has its accounts.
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
  const again = !!ask.password;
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
        state.textContent = `Done: ${now.name} (${now.hostname}) is connected. ${dnsOnly ? 'It copies the DNS zones of all accounts.' : again ? 'Now restore its accounts: Backups, Destinations, Restore from destination.' : 'New accounts can be placed on it.'}`;
        clearInterval(watch);
      } else if (now.status === 'joining') state.textContent = now.joinStep || state.textContent;
      else state.textContent = now.joinStep || 'Certificate issued; waiting for the server to answer';
    } catch {
      /* the next round tries again */
    }
  }, 3000);
  return join.id;
};

// LOST_KEY is the reason the key form is offered for (node_replace.go, lostKeyProblem).
const LOST_KEY = 'Its backup is encrypted with a key that only the lost server had';

// replaceDialog: a server that is gone for good. Its accounts come back on another server from their
// last uploaded backups.
const replaceDialog = async (ui, node) => {
  const { api, esc, field, toast } = ui;
  const url = `/api/nodes/${node.id}/replace`;
  let d;
  try {
    d = await api(url);
  } catch (error) {
    toast(error.message);
    return ui.renderSoon(0);
  }
  const list = (server) => {
    const state = (a) => [...a.problems, ...(a.on[server] || [])];
    return `<div class="table-wrap"><table><thead><tr><th>Account</th><th>Comes back from</th></tr></thead><tbody>${d.accounts
      .map((a) => {
        const problems = state(a);
        return `<tr><td>${esc(a.domain)}</td><td class="small">${
          problems.length
            ? `<strong>Not restored:</strong> ${problems.map(esc).join('. ')}`
            : `Backup of ${esc(new Date(a.backupAt).toLocaleString())} at ${esc(a.destination)}`
        }</td></tr>`;
      })
      .join('')}</tbody></table></div>`;
  };
  const again = () =>
    ui.openModal(
      `Install ${d.name} again`,
      'For the same machine, or a new one at the same address, with a fresh and empty AlmaLinux.',
      `<ul class="small"><li>You get a command to run on it. It joins under its old name and address.</li>
       <li>Its accounts are still listed, but it is empty: restore them afterwards under Backups, Destinations, Restore from destination.</li>
       <li>If the old installation answers again, do not do this: it would lose its connection to the panel.</li></ul>${field('password', 'Your password', '', 'password')}`,
      (values) => joinDialog(ui, { id: node.id, role: node.role, password: values.password }),
      'Get the command',
    );
  const giveKey = () =>
    ui.openModal(
      `Backup key of ${d.name}`,
      'For backups made before the panel kept a copy of the key.',
      `<p class="small">It is the one line in /etc/otono/backup.key on the lost server, if you saved that file. The panel cannot check it here: a wrong key shows when a restore fails, and you can give another one.</p>
       ${field('key', 'Backup key', '', 'password')}${field('password', 'Your password', '', 'password')}`,
      async (values) => {
        const got = await api(`/api/nodes/${node.id}/backup-key`, post({ key: values.key, password: values.password }));
        toast(`Key kept for ${got.uploads} uploaded backups`);
        replaceDialog(ui, node);
      },
      'Keep the key',
    );
  const targets = d.servers.map((s) => ({ value: s.id, label: s.name }));
  ui.openModal(
    `Replace ${d.name}`,
    'For a server that is gone for good. If it is only off for a while, wait for it.',
    `${
      targets.length
        ? field('nodeId', 'New server for its accounts', targets[0].value, 'text', true, targets)
        : '<p>There is no other server for accounts: add one first, or install this one again.</p>'
    }<div id="lost-accounts">${targets.length ? list(targets[0].value) : ''}</div>
     <ul class="small"><li>What changed after a backup is lost: files, mail, orders in a shop.</li>
     <li>Its DNS zones move to the new server at once. A domain with name servers elsewhere needs the new address there.</li>
     ${d.signed.length ? `<li><strong>DNSSEC is turned off</strong> for ${d.signed.map(esc).join(', ')}: its keys are gone. Remove the DS record at the registrar, or the domain does not resolve.</li>` : ''}
     <li>Accounts that are not restored stay in the list. Run this again when the reason is solved, or delete them.</li>
     <li>If the old server comes back, the panel closes the restored accounts on it.</li></ul>
     <p><button type="button" class="btn sm" id="lost-again">Install the same machine again instead</button>${
       d.accounts.some((a) => a.problems.includes(LOST_KEY))
         ? ' <button type="button" class="btn sm" id="lost-key">I have the lost server\'s backup key</button>'
         : ''
     }</p>
     ${targets.length ? field('password', 'Your password', '', 'password') : ''}`,
    async (values) => {
      const got = await api(url, post({ nodeId: Number(values.nodeId), password: values.password }));
      toast(
        `Accounts being restored: ${got.queued.length}${got.skipped.length ? `. Not restored: ${got.skipped.length}, press Replace again to see why` : ''}`,
      );
      ui.renderSoon(0);
    },
    'Replace the server',
  );
  document.getElementById('lost-again').onclick = again;
  const lostKey = document.getElementById('lost-key');
  if (lostKey) lostKey.onclick = giveKey;
  const choice = document.querySelector('#modal-form select[name=nodeId]');
  if (choice) choice.onchange = () => (document.getElementById('lost-accounts').innerHTML = list(choice.value));
  else document.querySelector('#modal-form button[type=submit]').disabled = true;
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
      : `<div class="small" style="margin-top:6px">${esc(where)}${n.address && n.address !== where ? ' · ' + esc(n.address) : ''}</div><div class="small muted">${dnsOnly ? 'DNS only' : `${Number(n.accounts)} accounts`}${n.version ? ` · agent ${esc(n.version)}${n.version !== data.panelVersion ? ` (the panel runs ${esc(data.panelVersion)}; the server updates itself within the hour)` : ''}` : ''}</div>${n.replacedBy ? `<div class="small">Replaced by ${esc(n.replacedBy)}${n.accounts ? '' : ': it can be removed'}</div>${n.status === 'online' ? `<div class="small">It answers again and is held back: it gets no settings until you take it back (tick New accounts) or remove it</div>` : ''}` : ''}${n.certExpiresAt ? `<div class="small muted">Certificate between the panel and this server: until ${esc(new Date(n.certExpiresAt).toLocaleDateString())}, renewed by itself</div>` : ''}${n.joinStep ? `<div class="small" style="margin-top:6px">${esc(n.joinStep)}</div>` : ''}${
          n.isLocal || dnsOnly || hasPublicName(n.hostname || '')
            ? ''
            : `<div class="small" style="margin-top:6px"><strong>No host name yet:</strong> mail programs cannot send through this server. Point a name such as server2.example.com at its address, run this on the server, then press Mail certificate:<br><code>hostnamectl set-hostname server2.example.com</code></div>`
        }`;
    // The Mail Server page asks for the first other server's certificate then, not for the panel's.
    const buttons = n.isLocal
      ? `<button class="btn sm" data-cert="${n.id}" title="The certificate for this server's own name: the panel's sign-in page uses it. Port 80 must reach this server for that name.">Panel certificate</button>${n.role === 'panel' ? ` <button class="btn sm" id="host-here" title="Installs mail, DNS, FTP and phpMyAdmin on the panel's own server">Host accounts here too</button>` : ''}`
      : (joining
          ? `<button class="btn sm" data-join="${n.id}" data-role="${esc(n.role)}">New command</button> `
          : `<button class="btn sm" data-test="${n.id}">Test</button> ${n.status === 'offline' && !dnsOnly && n.accounts ? `<button class="btn sm" data-replace="${n.id}" title="The server is gone for good: bring its accounts back on another one">Replace</button> ` : ''}${dnsOnly ? '' : `<button class="btn sm" data-cert="${n.id}" title="The certificate for the server's own name, which mail programs need. The panel also gets it by itself.">Mail certificate</button> `}${n.certExpiresAt ? `<button class="btn sm" data-renew="${n.id}" title="A new certificate for the connection between the panel and this server. Nothing stops meanwhile.">Renew certificate</button> ` : ''}`) +
        `<button class="btn sm danger" data-remove="${n.id}">Remove</button>`;
    const internal = n.internalAddress
      ? `<div class="small" style="margin-top:6px"><strong>Internal address only</strong> <span>Visitors cannot reach this server at the address the panel knows. Press Public address and enter the one they use; new accounts then get it.</span> <code>${esc(n.address)}</code></div>`
      : '';
    // Off keeps the accounts that are there: the panel's own server can then only run the panel.
    const placing =
      n.isLocal && n.role === 'panel'
        ? '<p class="small" style="margin-top:10px">For the panel only: accounts go to the other servers.</p>'
        : dnsOnly
          ? '<p class="small" style="margin-top:10px">For DNS only: it copies the zones of all accounts and answers for them.</p>'
          : `<p class="small" style="margin-top:10px"><label><input type="checkbox" data-placing="${n.id}" ${n.newAccounts ? 'checked' : ''}> New accounts can be created on this server</label></p>`;
    const webmail =
      n.status === 'online' && !dnsOnly && n.role !== 'panel'
        ? `<button class="btn sm" data-webmail="${n.id}" title="Installs Roundcube, and Radicale for calendars and contacts, for the mailboxes on this server. Nothing changes where they run already.">Webmail and calendars</button> `
        : '';
    const address =
      n.isLocal || joining
        ? ''
        : `<button class="btn sm" data-address="${n.id}" title="The address visitors use. Another one than the panel connects to when the server is behind a router (NAT).">Public address</button> `;
    const rename = `<button class="btn sm" data-rename="${n.id}" title="What this panel calls the server. Its host name stays.">Rename</button> `;
    return `<div class="card"><div style="display:flex;justify-content:space-between;gap:8px"><h2>${esc(n.name)} ${n.isLocal ? '<span class="badge">panel</span>' : ''}</h2>${ui.badge(n.status)}</div>${line}${internal}${placing}<div style="margin-top:10px">${rename}${address}${webmail}${buttons}</div></div>`;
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
                `<tr><td>${esc(s.server)}</td><td data-i18n>${esc(s.label)}${s.own ? ' <span class="badge">own value</span>' : ''}</td><td class="small">${state(s)}</td><td>${s.own ? `<button class="btn sm" data-common="${Number(s.nodeId)}" data-setting="${esc(s.name)}" data-label="${esc(s.label)}">Use the common setting</button>` : ''}</td></tr>`,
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
       <div class="field"><label><input type="radio" name="role" value="dns"> DNS only</label><p class="small muted">Only a name server. It copies the zones of all accounts from the other servers and answers for them, and new domains get these servers as ns1, ns2 and so on. The panel opens port 53 on all its servers for this. Two DNS servers are usual: add them one after the other.</p></div>
       <details><summary>Behind a router (NAT)</summary><p class="small muted">Only when the panel cannot reach the new server directly, or when it shares its public address with another server. Forward a port of the router to TCP port 7443 of the new server, and enter the address and that port here.</p>
       <div class="field"><label for="join-reach">Address and port</label><input id="join-reach" name="reach" placeholder="203.0.113.5:7444" autocomplete="off"></div>
       <p class="small muted">Visitors reach only one server at an address: a second one needs a public address of its own, entered with Public address on its card.</p></details>`,
      (values) => joinDialog(ui, { role: values.role, reach: values.reach }),
      'Get the command',
    );
  content.querySelectorAll('[data-rename]').forEach((b) => {
    const n = items.find((item) => item.id === Number(b.dataset.rename));
    b.onclick = () =>
      ui.openModal(
        `Rename ${n.name}`,
        `The name shown in this panel for ${n.hostname || n.address || 'this server'}. Its host name, address and accounts stay as they are.`,
        `<div class="field"><label for="node-name">Name</label><input id="node-name" name="name" value="${esc(n.name)}" maxlength="40" required></div>`,
        async (values) => {
          await api(`/api/nodes/${n.id}`, { method: 'PATCH', body: JSON.stringify({ name: values.name }) });
          toast('Renamed');
          ui.renderSoon(0);
        },
        'Save',
      );
  });
  content.querySelectorAll('[data-address]').forEach((b) => {
    const n = items.find((item) => item.id === Number(b.dataset.address));
    b.onclick = () =>
      ui.openModal(
        'Public address',
        'The IP address under which visitors reach this server. New accounts and DNS zones get it. The panel goes on connecting to the server as before.',
        `<p><strong>${esc(n.name)}</strong></p><div class="field"><label for="node-address">Public IP address</label><input id="node-address" name="address" value="${esc(n.internalAddress ? '' : n.address || '')}" maxlength="45" required></div>
         ${n.accounts ? `<p class="small muted">The accounts that are on it keep the old address in their DNS records. Give them the new one with Change IP on the Accounts page.</p>` : ''}`,
        async (values) => {
          await api(`/api/nodes/${n.id}`, {
            method: 'PATCH',
            body: JSON.stringify({ address: values.address.trim() }),
          });
          toast('Saved');
          ui.renderSoon(0);
        },
        'Save',
      );
  });
  content.querySelectorAll('[data-replace]').forEach((b) => {
    b.onclick = () =>
      replaceDialog(
        ui,
        items.find((n) => n.id === Number(b.dataset.replace)),
      );
  });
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
  content.querySelectorAll('[data-webmail]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (
          !confirm('Install webmail (Roundcube) and calendars (Radicale) on this server? It opens ports 2090 and 5232.')
        )
          return;
        b.disabled = true;
        try {
          await api(`/api/nodes/${b.dataset.webmail}/webmail`, post());
          toast('Installing: the progress is in the corner, the result under Jobs');
        } catch (error) {
          toast(error.message);
          b.disabled = false;
        }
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
        const n = items.find((item) => item.id === Number(b.dataset.remove));
        const lost = n.status === 'offline' && n.role !== 'dns';
        if (lost) {
          ui.openModal(
            `Remove ${n.name}`,
            'Only for a server that is gone for good. If it is only off for a while, wait for it.',
            `<p>The panel forgets the server, the old copies of moved accounts on it and the backups on its disk. Uploaded backups stay in the list and at the destination.</p>${ui.field('password', 'Your password', '', 'password')}`,
            async (values) => {
              await ui.api(`/api/nodes/${n.id}?lost=1`, {
                method: 'DELETE',
                body: JSON.stringify({ password: values.password }),
              });
              toast('Removed');
              ui.renderSoon(0);
            },
            'Remove the server',
          );
          return;
        }
        if (!confirm(`Remove the server ${n.name} from the panel? The server itself is not changed.`)) return;
        try {
          await api(`/api/nodes/${n.id}`, { method: 'DELETE' });
          toast('Removed');
          ui.renderSoon(0);
        } catch (error) {
          toast(error.message);
        }
      }),
  );
}
