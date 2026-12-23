// Many accounts at once (docs/ACCOUNT_LIFECYCLE.md): search, filters, checkboxes and the action bar
// on the accounts page of the administrator and the reseller. app.js draws the table and loads this.
// Every value is escaped.

const MAX = 100; // bulkAccountsMax in account_bulk.go
const view = { q: '', status: '', package: '', reseller: '' }; // kept when the page is drawn again

// bulkAccounts adds its parts to the table in content. Its rows are items, in the same order.
// reseller is the signed-in reseller's profile; without it the user is an administrator.
export function bulkAccounts(content, items, ui, reseller = null) {
  if (!items.length) return;
  const { esc } = ui;
  const wrap = content.querySelector('.table-wrap');
  const owner = (a) => (a.resellerId ? a.reseller || `Reseller ${a.resellerId}` : 'Administrator');
  const filters = [
    ['status', 'All statuses', (a) => a.status],
    ['package', 'All packages', (a) => a.package],
    ...(reseller ? [] : [['reseller', 'All owners', owner]]),
  ];
  const may = (privilege) => !reseller || (reseller.privileges || []).includes(privilege);
  const actions = [
    ['change_package', 'Change package', may('create_accounts')],
    ['change_owner', 'Change owner', !reseller],
    ['change_ip', 'Change IP address', may('create_accounts')],
    ['suspend', 'Suspend', may('suspend_accounts')],
    ['unsuspend', 'Unsuspend', may('suspend_accounts')],
  ].filter(([, , allowed]) => allowed);

  const select = ([key, all, value]) => {
    const values = [...new Set(items.map(value))].sort((a, b) => a.localeCompare(b));
    if (!values.includes(view[key])) view[key] = '';
    return `<select data-bulk-filter="${key}" aria-label="${esc(all)}" style="width:auto;max-width:200px"><option value="">${esc(all)}</option>${values.map((v) => `<option value="${esc(v)}" ${v === view[key] ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select>`;
  };
  wrap.insertAdjacentHTML(
    'beforebegin',
    `<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px"><input type="search" id="bulk-q" value="${esc(view.q)}" placeholder="Search domain, user or IP" aria-label="Search accounts" style="width:auto;flex:0 1 240px">${filters.map(select).join('')}<span class="small muted" id="bulk-shown"></span></div>
    <div class="card" id="bulk-bar" hidden style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px;padding:10px 14px"><strong id="bulk-count" role="status"></strong>${actions.map(([key, label]) => `<button type="button" class="btn sm" data-bulk-action="${key}">${esc(label)}</button>`).join('')}<button type="button" class="btn sm" id="bulk-none">Clear selection</button></div>`,
  );
  wrap
    .querySelector('thead tr')
    .insertAdjacentHTML(
      'afterbegin',
      '<th style="width:1%"><input type="checkbox" id="bulk-all" aria-label="Select all shown" title="Select all shown"></th>',
    );
  const rows = [...wrap.querySelector('tbody').rows].map((tr, i) => {
    const a = items[i];
    const gone = ['terminating', 'terminated'].includes(a.status);
    tr.insertAdjacentHTML(
      'afterbegin',
      `<td><input type="checkbox" aria-label="Select ${esc(a.domain)}" ${gone ? 'disabled' : ''}></td>`,
    );
    return { a, tr, box: tr.cells[0].firstElementChild };
  });

  const all = content.querySelector('#bulk-all');
  const bar = content.querySelector('#bulk-bar');
  const picked = () => rows.filter((r) => r.box.checked).map((r) => r.a);
  const count = () => {
    const n = picked().length;
    const open = rows.filter((r) => !r.tr.hidden && !r.box.disabled).length;
    all.checked = n > 0 && n === open;
    all.indeterminate = n > 0 && n < open;
    bar.hidden = !n;
    content.querySelector('#bulk-count').textContent = `${n} selected${n > MAX ? ` (up to ${MAX} at once)` : ''}`;
    bar.querySelectorAll('[data-bulk-action]').forEach((b) => (b.disabled = n > MAX));
  };
  const filter = () => {
    const q = view.q.trim().toLowerCase();
    rows.forEach((r) => {
      const text = `${r.a.domain} ${r.a.username} ${r.a.ipAddress || ''}`.toLowerCase();
      r.tr.hidden = !text.includes(q) || filters.some(([key, , value]) => view[key] && value(r.a) !== view[key]);
      if (r.tr.hidden) r.box.checked = false; // nobody changes an account they cannot see
    });
    const shown = rows.filter((r) => !r.tr.hidden).length;
    content.querySelector('#bulk-shown').textContent = `${shown} of ${rows.length} shown`;
    count();
  };
  content.querySelector('#bulk-q').oninput = (e) => {
    view.q = e.target.value;
    filter();
  };
  content.querySelectorAll('[data-bulk-filter]').forEach((s) => {
    s.onchange = () => {
      view[s.dataset.bulkFilter] = s.value;
      filter();
    };
  });
  const tick = (on) => {
    rows.forEach((r) => (r.box.checked = on && !r.tr.hidden && !r.box.disabled));
    count();
  };
  all.onchange = () => tick(all.checked);
  content.querySelector('#bulk-none').onclick = () => tick(false);
  rows.forEach((r) => (r.box.onchange = count));
  bar.querySelectorAll('[data-bulk-action]').forEach((b) => {
    b.onclick = async () => {
      b.disabled = true;
      try {
        await ask(ui, reseller, b.dataset.bulkAction, b.textContent, picked());
      } catch (e) {
        ui.toast(e.message);
      }
      b.disabled = false;
    };
  });
  filter();
}

// plural: "1 account", "3 accounts".
const plural = (n) => `${n} account${n === 1 ? '' : 's'}`;

// choice: a dropdown with a search box, for lists that can grow long.
const choice = (esc, name, label, options) =>
  `<div class="field"><label for="bulk-choice">${esc(label)}</label><input type="search" id="bulk-choice-q" placeholder="Search" aria-label="Search" style="margin-bottom:6px"><select id="bulk-choice" name="${name}">${options.map((o) => `<option value="${esc(o.value)}">${esc(o.label)}</option>`).join('')}</select></div>`;

// ask shows the form of an action; its answer goes to preview. Unsuspend has nothing to fill in.
async function ask(ui, reseller, action, label, accounts) {
  const ids = accounts.map((a) => a.id);
  const next = (extra) => preview(ui, label, { ids, action, ...extra });
  if (action === 'unsuspend') return next({});
  let form;
  let read;
  if (action === 'change_package') {
    const { items } = await ui.api(reseller ? '/api/reseller/packages' : '/api/packages');
    form = choice(
      ui.esc,
      'packageId',
      'New package',
      items.map((p) => ({ value: p.id, label: p.name })),
    );
    read = (v) => ({ packageId: Number(v.packageId) });
  } else if (action === 'change_owner') {
    const { items } = await ui.api('/api/resellers');
    form = choice(ui.esc, 'resellerId', 'New owner', [
      { value: 0, label: 'Administrator' },
      ...items.filter((r) => r.status === 'active').map((r) => ({ value: r.id, label: r.company || r.username })),
    ]);
    read = (v) => ({ resellerId: Number(v.resellerId) });
  } else if (action === 'change_ip') {
    const ips = reseller?.ips || [];
    if (reseller && !ips.length) throw new Error('No IP address is delegated to you. Ask the administrator.');
    form = ui.field(
      'ipAddress',
      'New IPv4 address',
      ips[0] || '',
      'text',
      true,
      reseller ? ips.map((ip) => ({ value: ip, label: ip })) : null,
    );
    read = (v) => ({ ipAddress: v.ipAddress });
  } else {
    form =
      ui.field('reason', 'Reason', reseller ? 'Reseller action' : 'Administrator action') +
      '<label class="small" style="display:flex;gap:7px;align-items:center"><input type="checkbox" name="prevent"> Prevent unsuspend</label>';
    read = (v) => ({ reason: v.reason, preventUnsuspend: v.prevent === 'on' });
  }
  ui.openModal(label, `${plural(ids.length)} selected`, form, (v) => next(read(v)), 'Continue');
  if (document.getElementById('bulk-choice'))
    ui.selectSearch('bulk-choice-q', 'bulk-choice', (v) => (document.getElementById('bulk-choice').value = v));
}

const send = (ui, body) => ui.api('/api/accounts/bulk', { method: 'POST', body: JSON.stringify(body) });

// preview asks the server what would happen, shows it, and runs it after the confirmation.
async function preview(ui, label, body) {
  const plan = (await send(ui, { ...body, dryRun: true })).items;
  const ready = plan.filter((r) => r.result === 'ready');
  const skipped = plan.filter((r) => r.result !== 'ready');
  ui.openModal(
    `${label}: please check`,
    ready.length
      ? `${plural(ready.length)} will change${skipped.length ? `, ${skipped.length} will be skipped` : ''}.`
      : 'No account can be changed.',
    (body.reason ? `<p class="small">Reason: ${ui.esc(body.reason)}</p>` : '') +
      (body.preventUnsuspend ? '<p class="small">Unsuspend will be prevented.</p>' : '') +
      table(ui, plan, body.ids),
    async () => {
      const { items } = await send(ui, { ...body, ids: ready.map((r) => r.id) });
      report(ui, label, [...items, ...skipped], body.ids);
      ui.renderPage();
    },
    ready.length ? `${label} (${ready.length})` : label,
  );
  document.querySelector('#modal-form button[type=submit]').disabled = !ready.length;
}

function report(ui, label, results, ids) {
  const changed = results.filter((r) => r.result !== 'skipped').length;
  ui.openModal(
    `${label}: result`,
    `${plural(changed)} done or queued, ${results.length - changed} skipped. Queued changes run one after another.`,
    table(ui, results, ids),
    async () => {},
    'Close',
  );
  document.getElementById('cancel').hidden = true;
}

// table lists the accounts in the order they were sent; a skipped one says why.
function table(ui, results, ids) {
  const { esc } = ui;
  const sorted = [...results].sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id));
  return `<div class="table-wrap" style="max-height:340px;overflow:auto"><table><thead><tr><th>Account</th><th>Now</th><th>New</th><th>Result</th></tr></thead><tbody>${sorted
    .map((r) =>
      r.result === 'skipped'
        ? `<tr><td><strong>${esc(r.domain || `Account ${r.id}`)}</strong></td><td>${esc(r.from)}</td><td class="muted">no change</td><td class="small">${ui.badge('skipped')} ${esc(r.message)}</td></tr>`
        : `<tr><td><strong>${esc(r.domain)}</strong></td><td>${esc(r.from)}</td><td>${esc(r.to)}</td><td>${ui.badge(r.result)}${r.message ? ` <span class="small">Warning: ${esc(r.message)}</span>` : ''}</td></tr>`,
    )
    .join('')}</tbody></table></div>`;
}
