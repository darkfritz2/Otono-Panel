// Networking › IP addresses (docs/IP_ADDRESSES.md): which addresses the server has and who uses
// them, reserved addresses, and the steps that move the server to new addresses. Notes, domains
// and records come from people, so every value goes through esc().

const when = (v) => new Date(v).toLocaleString();
const card = (title, body, intro = '') =>
  `<div class="card" style="margin-top:14px"><h2>${title}</h2>${intro ? `<p class="small muted">${intro}</p>` : ''}${body}</div>`;
const table = (heads, rows, empty) =>
  `<div class="table-wrap"><table><thead><tr>${heads.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('') || `<tr><td colspan="${heads.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;
const row = 'style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"';
const stepName = {
  ttl: 'Let other servers forget sooner',
  apply: 'Change the panel',
  undo: 'Undo the move',
  finish: 'Finish',
};
const kinds = {
  setting: 'Settings',
  account: 'Accounts',
  reseller_ip: 'Addresses of resellers',
  reserved_ip: 'Reserved addresses',
};

export async function ipAddresses(content, ui) {
  const { esc } = ui;
  const [list, state] = await Promise.all([ui.api('/api/server/addresses'), ui.api('/api/server/ip-moves')]);
  const move = state.move && !['undone', 'finished'].includes(state.move.status) ? state.move : null;
  content.innerHTML =
    ui.head(
      'IP addresses',
      'The addresses of a server, who uses them, and moving to new ones.',
      '<button class="btn primary" id="ip-add">Add address</button>',
    ) +
    (list.networkError
      ? `<div class="card" role="alert"><strong>The network cards could not be read:</strong> ${esc(list.networkError)}</div>`
      : '') +
    addressCard(esc, list.items) +
    (move ? moveCards(esc, state, move) : newMoveCard(esc, state.move));
  bindAddresses(content, ui, list.items);
  bindCards(content, ui, list.items);
  if (move) bindMove(content, ui, state, move);
  else bindNewMove(content, ui);
}

// ---- addresses and reservations ----

function addressCard(esc, items) {
  const users = (a) => {
    const names = a.accounts.join(', ');
    const rest = a.accountCount - a.accounts.length;
    const accounts = a.accountCount
      ? `<details><summary>${a.accountCount} ${a.accountCount === 1 ? 'account' : 'accounts'}</summary>${esc(names)}${rest > 0 ? ` and ${rest} more` : ''}</details>`
      : 'No account';
    return accounts + (a.resellers.length ? `<div class="muted">Resellers: ${esc(a.resellers.join(', '))}</div>` : '');
  };
  return (
    card(
      'Addresses',
      table(
        ['Address', 'Network card', 'Used by', 'For new accounts', ''],
        items.map(
          (a) =>
            `<tr><td class="mono">${esc(a.address)}</td><td>${esc(a.interface) || '<span class="muted" data-i18n>Not on this server</span>'}${a.interface && !a.saved ? `<div><span class="badge warn">Gone after a reboot</span> <button class="btn sm" data-ip-keep="${esc(a.address)}">Keep it</button></div>` : ''}</td><td class="small">${users(a)}</td><td>${a.main ? '<span class="badge ok">Main address</span>' : a.reserved ? `<span class="badge warn">Reserved</span><div class="small muted">${esc(a.note)}</div>` : '<span class="badge">Available</span>'}</td><td>${a.main ? '' : `<button class="btn sm" data-ip-reserve="${esc(a.address)}">${a.reserved ? 'Change note' : 'Reserve'}</button> ${a.reserved ? `<button class="btn sm" data-ip-release="${esc(a.address)}">End reservation</button>` : ''} ${a.interface && !a.dynamic ? `<button class="btn sm danger" data-ip-remove="${esc(a.address)}">Remove</button>` : ''}`}</td></tr>`,
        ),
        'No address found.',
      ) + '<button class="btn sm" data-ip-reserve="" style="margin-top:8px">Reserve another address</button>',
      'A reserved address is never given to a new account and not offered to resellers. Accounts that have it keep it.',
    ) +
    '<p class="small muted" style="margin-top:8px">The main address is shared: every account without an address of its own has it, and new accounts get it. It cannot be reserved, because then a new account would have no address. To keep it for the server, first set another main address under <a href="/serverconfig">Server configuration</a>.</p>'
  );
}

// Adding and removing on the network card of the chosen server.
function bindCards(content, ui, items) {
  const cards = [...new Set(items.map((i) => i.interface).filter(Boolean))];
  const main = items.find((i) => i.main)?.interface || cards[0];
  // One refusal of the server can be answered with "do it anyway": it names what is wrong.
  const orAnyway = async (code, question, send) => {
    try {
      await send(false);
    } catch (e) {
      if (e.code !== code) throw e;
      if (!confirm(`${e.message}.\n\n${question}`)) return false;
      await send(true);
    }
    return true;
  };
  const add = (body) =>
    orAnyway('address_in_use', 'With one address on two machines, neither works well. Add it anyway?', (force) =>
      ui.api('/api/server/addresses', { method: 'POST', body: JSON.stringify({ ...body, force }) }),
    );
  content.querySelector('#ip-add').onclick = () =>
    ui.openModal(
      'Add an address',
      'For an address that the provider has given to this server. It is saved, so it stays after a reboot.',
      ui.field('address', 'IP address, or a range such as 192.0.2.10-20', '') +
        (cards.length > 1
          ? ui.field(
              'interface',
              'Network card',
              main,
              'text',
              true,
              cards.map((c) => ({ value: c, label: c })),
            )
          : ''),
      async (v) => {
        if (!(await add(v))) return;
        ui.toast('Address added');
        ui.renderPage();
      },
    );
  content.querySelectorAll('[data-ip-keep]').forEach((b) => {
    b.onclick = async () => {
      try {
        if (await add({ address: b.dataset.ipKeep })) ui.renderPage();
      } catch (e) {
        ui.toast(e.message);
      }
    };
  });
  content.querySelectorAll('[data-ip-remove]').forEach((b) => {
    b.onclick = async () => {
      const address = b.dataset.ipRemove;
      if (!confirm(`Remove ${address} from this server? Nothing reaches the server over it any more.`)) return;
      try {
        const done = await orAnyway('dns_records', 'Those names stop working. Remove the address anyway?', (force) =>
          ui.api(`/api/server/addresses?address=${encodeURIComponent(address)}${force ? '&force=1' : ''}`, {
            method: 'DELETE',
          }),
        );
        if (done) ui.renderPage();
      } catch (e) {
        ui.toast(e.message);
      }
    };
  });
}

function bindAddresses(content, ui, items) {
  const save = (body) => ui.api('/api/server/addresses', { method: 'PUT', body: JSON.stringify(body) });
  content.querySelectorAll('[data-ip-reserve]').forEach((b) => {
    b.onclick = () => {
      const a = items.find((i) => i.address === b.dataset.ipReserve);
      ui.openModal(
        'Reserve an address',
        a?.accountCount
          ? `${a.accountCount} accounts have this address and keep it. No new account gets it.`
          : 'No new account gets this address.',
        ui.field('address', 'IP address', a?.address || '') +
          ui.field('note', 'Note: what it is for (optional)', a?.note || '', 'text', false),
        async (v) => {
          await save({ ...v, reserved: true });
          ui.toast('Address reserved');
          ui.renderPage();
        },
      );
    };
  });
  content.querySelectorAll('[data-ip-release]').forEach((b) => {
    b.onclick = async () => {
      if (!confirm(`End the reservation of ${b.dataset.ipRelease}? New accounts can get it again.`)) return;
      try {
        await save({ address: b.dataset.ipRelease, reserved: false });
        ui.renderPage();
      } catch (e) {
        ui.toast(e.message);
      }
    };
  });
}

// ---- a new move ----

const ended = { undone: 'was undone', finished: 'is finished' };

function newMoveCard(esc, last) {
  const before = last
    ? `<p class="small">The last move (${last.pairs.map((p) => `${esc(p.from)} to ${esc(p.to)}`).join(', ')}) ${ended[last.status]}.</p>${last.message ? `<p class="small" style="white-space:pre-line">${esc(last.message)}</p>` : ''}`
    : '';
  return card(
    'Move the panel’s own server to new addresses',
    `${before}<form id="ip-new"><div class="field"><label for="ip-pairs">Old and new address, one pair per line</label><textarea id="ip-pairs" class="mono" rows="4" required spellcheck="false" placeholder="192.0.2.10 198.51.100.10&#10;2001:db8:1::10 2001:db8:2::10"></textarea></div><button class="btn primary">Look at what would change</button></form>`,
    'For when the provider gives you other addresses. You see every change before it is made, the old addresses keep working next to the new ones, and one button puts everything back. Nothing changes yet when you enter the pairs.',
  );
}

function bindNewMove(content, ui) {
  const form = content.querySelector('#ip-new');
  form.onsubmit = async (e) => {
    e.preventDefault();
    const lines = form.querySelector('textarea').value.split('\n');
    const pairs = [];
    for (const line of lines) {
      const words = line.split(/[\s,;]+|->/).filter(Boolean);
      if (!words.length) continue;
      if (words.length !== 2) return ui.toast(`Write the old and the new address on one line: ${line}`);
      pairs.push({ from: words[0], to: words[1] });
    }
    const button = form.querySelector('button');
    button.disabled = true;
    try {
      await ui.api('/api/server/ip-moves', { method: 'POST', body: JSON.stringify({ pairs }) });
      ui.renderPage();
    } catch (err) {
      ui.toast(err.message);
      button.disabled = false;
    }
  };
}

// ---- the steps ----

function moveCards(esc, state, move) {
  const { plan, network, manual } = state;
  const on = (ip) => network.cards.find((c) => c.address === ip);
  const running = move.status === 'running';
  const applied = move.status === 'applied';
  const off = running || network.pending ? ' disabled' : '';
  const step = (action, label, enabled, primary) =>
    `<button class="btn${primary ? ' primary' : ''}" data-ip-step="${action}"${enabled ? off : ' disabled'}>${label}</button>`;
  const allHere = move.pairs.every((p) => on(p.to));
  const allSaved = move.pairs.every((p) => on(p.to)?.saved);
  const oldHere = move.pairs.filter((p) => on(p.from));
  const left = plan.changes.length;

  let status = '';
  if (running)
    status = `<div class="card" role="status" style="margin-top:14px"><strong>Running: ${esc(stepName[move.step] || move.step)}</strong> · ${Number(move.progress)}%<br>The page shows the result when it ends.</div>`;
  else if (move.status === 'failed')
    status = `<div class="card" role="alert" style="margin-top:14px"><strong>The step "${esc(stepName[move.step] || move.step)}" stopped.</strong><div class="small" style="white-space:pre-line">${esc(move.message)}</div></div>`;
  else if (move.message)
    status = `<div class="card small" style="margin-top:14px;white-space:pre-line">${esc(move.message)}</div>`;
  if (network.pending)
    status += `<div class="card" role="alert" style="margin-top:14px"><strong>The old addresses are off for now: ${esc(network.pending.items.map((i) => i.address).join(', '))}.</strong><p class="small">Check from outside that the sites, mail and SSH answer. Without your confirmation they come back by themselves at ${esc(when(network.pending.until))}, and also after a reboot.</p><div ${row}><button class="btn primary" data-ip-step="confirm">Everything works, keep it</button><button class="btn" data-ip-step="restore">Put them back now</button></div></div>`;
  const wait =
    move.waitUntil && new Date(move.waitUntil) > new Date()
      ? `<p class="small"><strong>Until ${esc(when(move.waitUntil))}</strong> other servers may still use what they remember.</p>`
      : '';

  const pairRow = (p) => {
    const c = on(p.to);
    const where = !c
      ? '<span class="badge warn" data-i18n>Not on this server yet</span>'
      : `<span class="badge ok">On ${esc(c.interface)}</span>${c.saved ? '' : ' <span class="badge warn">Lost at a reboot</span>'}`;
    return `<tr><td class="mono">${esc(p.from)}<div class="small muted">${on(p.from) ? `On ${esc(on(p.from).interface)}` : 'Not on a network card'}${network.sources.includes(p.from) ? ', outgoing connections leave from it' : ''}</div></td><td class="mono">${esc(p.to)}</td><td>${where}</td></tr>`;
  };

  return (
    `<h2 class="section-title">Move to new addresses</h2>${status}` +
    card(
      '1. Put the new addresses on the server',
      table(['Old address', 'New address', 'New address now'], move.pairs.map(pairRow), '') +
        `<div ${row}>${step('add', 'Add the new addresses', !allSaved, !allHere)}</div>`,
      'The provider must route them to this server first. They are added next to the old ones and stay after a reboot; the old ones and the gateway do not change. Skip this step when they are there already, or when the router in front of the server has them.',
    ) +
    card('2. What changes', preview(esc, plan), 'Records that point to other addresses are left alone.') +
    card(
      'What only you can change',
      manualList(esc, move, plan, network, manual),
      'The panel cannot reach these places. Change them before you take the old addresses off.',
    ) +
    card(
      '3. Let other servers forget sooner (optional)',
      `${wait}<div ${row}>${step('ttl', 'Lower the TTL to 5 minutes', ['open', 'failed'].includes(move.status) && plan.maxTtl > 300)}</div>`,
      `Other servers remember DNS records for their TTL, now up to ${Math.ceil(plan.maxTtl / 60)} minutes. Lower it, wait until that time is over, then do step 4: visitors then reach the new address within 5 minutes. Finish puts the old TTLs back.`,
    ) +
    card(
      '4. Change the panel',
      `<div ${row}>${step('apply', applied ? `Change the ${left} places that are left` : 'Change everything above', left > 0, true)}${step('undo', move.changes ? `Undo the move (${move.changes} values)` : 'Give up this move', true)}</div>`,
      'Each DNS zone is checked before it is loaded. The first error stops the step, and the page says what was done. Both addresses keep answering.',
    ) +
    card(
      '5. Take the old addresses off (optional)',
      `${wait}<div ${row}>${step('remove', 'Take the old addresses off', applied && oldHere.length > 0)}</div>`,
      'Only when nothing in the panel uses them and you are signed in over another address. They come back by themselves after 5 minutes unless you confirm. The address that outgoing connections leave from, and the last one on a card, cannot be taken off here.',
    ) +
    card(
      '6. Finish',
      `<div ${row}>${step('finish', 'Finish', applied || (move.status === 'failed' && move.step === 'finish'))}</div>`,
      'Puts the TTLs back and takes old addresses that no longer send mail out of the SPF records. After that the move cannot be undone with one button.',
    )
  );
}

function preview(esc, plan) {
  if (!plan.changes.length) return '<p class="small">Nothing in the panel names an old address.</p>';
  // A setting is kept as JSON text: an address there has quotes.
  const value = (c, v) => esc(c.kind === 'setting' ? v.replace(/^"|"$/g, '') : v);
  const line = (c) =>
    `<tr><td class="small" data-i18n>${esc(c.label)}</td><td class="mono small" style="word-break:break-all">${value(c, c.old)}</td><td class="mono small" style="word-break:break-all">${value(c, c.new)}</td></tr>`;
  const group = (title, changes) =>
    `<details class="small"><summary>${title}: ${changes.length}</summary>${table(['Where', 'Now', 'After'], changes.map(line), '')}</details>`;
  const records = plan.changes.filter((c) => c.kind === 'record');
  const zones = new Map();
  records.forEach((c) => zones.set(c.zone, [...(zones.get(c.zone) || []), c]));
  return (
    Object.entries(kinds)
      .map(([kind, title]) => [title, plan.changes.filter((c) => c.kind === kind)])
      .filter(([, changes]) => changes.length)
      .map(([title, changes]) => group(title, changes))
      .join('') +
    (zones.size
      ? `<h3 style="margin-top:14px">DNS records: ${records.length}, zones: ${zones.size}</h3>${[...zones].map(([zone, changes]) => group(esc(zone), changes)).join('')}`
      : '') +
    '<p class="small muted" style="margin-top:8px">Also: the host name’s line in /etc/hosts, the panel’s own address when it is one of these, and the addresses mail leaves from when accounts send from their own. While mail still leaves from an old address, SPF records name both.</p>'
  );
}

function manualList(esc, move, plan, network, manual) {
  const items = [];
  const some = (list) => esc(list.join(', '));
  if (plan.glue.length)
    items.push(
      `<strong>Name servers at the registrar:</strong> ${plan.glue.map((g) => `<span class="mono">${esc(g.label)}</span> from ${esc(g.old)} to ${esc(g.new)}`).join('; ')}. Until this is done, domains may stop resolving.`,
    );
  items.push(
    `<strong>Reverse DNS (PTR):</strong> ask the provider to give ${some(move.pairs.map((p) => p.to))} the name that the old addresses have; many mail servers refuse mail without it.${manual.reverse.length ? ` Records kept here: ${some(manual.reverse)} (Networking, Reverse DNS).` : ''}`,
  );
  if (manual.externalDns.length)
    items.push(
      `<strong>DNS kept elsewhere:</strong> these domains have no zone here, change them where they are managed: ${some(manual.externalDns)}.`,
    );
  if (plan.ranges.length)
    items.push(
      `SPF records with a network that holds an old address. They are left alone, check that they also cover the new one: ${plan.ranges.map((r) => `${esc(r.zone)} (${esc(r.old)})`).join(', ')}.`,
    );
  if (network.mentions.length)
    items.push(
      `<strong>Settings files that name an old address:</strong> ${network.mentions.map((m) => `<span class="mono">${esc(m.file)}</span> line ${Number(m.line)}`).join(', ')}. Lines the panel wrote for sending mail (otono-ip in master.cf) change by themselves.`,
    );
  if (manual.dnsPeers.length)
    items.push(`<strong>DNS cluster:</strong> set the new address of this server on ${some(manual.dnsPeers)}.`);
  if (manual.nodes.length)
    items.push(`<strong>Other servers of this panel:</strong> let the new address in on ${some(manual.nodes)}.`);
  items.push(
    '<strong>Elsewhere:</strong> firewalls, database servers and mail relays that let the old address in, and licences tied to an address (LiteSpeed, ImunifyAV and others).',
  );
  return `<ul class="small">${items.map((i) => `<li style="margin-bottom:6px">${i}</li>`).join('')}</ul>`;
}

const questions = {
  add: 'Add the new addresses to the network card? The old ones stay.',
  ttl: 'Lower the TTL of these records to 5 minutes?',
  apply: 'Change everything that is listed under "What changes"? You can undo it.',
  finish: 'Finish the move? After that it cannot be undone with one button.',
  remove: 'Take the old addresses off now? They come back after 5 minutes unless you confirm.',
  restore: 'Put the old addresses back now?',
};

let poll = 0;

function bindMove(content, ui, state, move) {
  clearTimeout(poll);
  // Again while a step runs or an answer is awaited, unless the user left the page.
  const again = () => {
    if (ui.state.route !== 'ipaddresses' || !content.isConnected) return;
    if (document.querySelector('.modal'))
      wait(); // not under an open dialog
    else ui.renderPage();
  };
  const wait = () => (poll = setTimeout(again, move.status === 'running' ? 3000 : 20000));
  if (move.status === 'running' || state.network.pending) wait();
  const send = (body) => ui.api(`/api/server/ip-moves/${move.id}`, { method: 'POST', body: JSON.stringify(body) });
  content.querySelectorAll('[data-ip-step]').forEach((b) => {
    b.onclick = async () => {
      const action = b.dataset.ipStep;
      const question =
        action === 'undo'
          ? move.changes
            ? 'Put every changed value back? New addresses stay on the network card.'
            : 'Give up this move? New addresses that were added stay on the network card.'
          : questions[action];
      if (question && !confirm(question)) return;
      b.disabled = true;
      try {
        let r;
        try {
          r = await send({ action });
        } catch (e) {
          if (e.code !== 'not_on_server' || !confirm(`${e.message}.\n\nGo on anyway?`)) throw e;
          r = await send({ action, notOnServer: true });
        }
        ui.toast((r.notes || []).join('. ') || (r.jobId ? 'Started' : 'Done'));
        ui.renderPage();
      } catch (e) {
        ui.toast(e.message);
        b.disabled = false;
      }
    };
  });
}
