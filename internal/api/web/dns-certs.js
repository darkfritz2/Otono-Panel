// Zone template (/dnstemplate), Change TTL (/dnsttl) and, on the SSL/TLS page, certificate requests
// and the certificate authorities (docs/DNS.md, docs/SSL.md). Loaded on first use. Every value is
// escaped.

const send = (method, body) => ({ method, body: JSON.stringify(body) });
const plural = (n, one) => `${Number(n || 0).toLocaleString()} ${one}${Number(n) === 1 ? '' : 's'}`;
const byId = (id) => document.getElementById(id);

// span: seconds in the largest unit that fits ("4 hours", "90 seconds").
function span(seconds) {
  const n = Number(seconds || 0);
  for (const [size, name] of [
    [86400, 'day'],
    [3600, 'hour'],
    [60, 'minute'],
  ])
    if (n >= size && n % size === 0) return plural(n / size, name);
  return plural(n, 'second');
}

// onClick: run an action with its button off, and show its error.
const onClick = (ui, id, run) => {
  const button = byId(id);
  button.onclick = async () => {
    button.disabled = true;
    try {
      await run();
    } catch (error) {
      ui.toast(error.message);
    }
    button.disabled = false;
  };
};

// zonePicker: "all zones", or some from a list with a search box. items are {id, label}.
function zonePicker(ui, items, label) {
  return `<div class="field"><label><input type="checkbox" id="zones-all"> All ${ui.esc(plural(items.length, 'zone'))}</label></div>
    <div class="field" id="zones-some"><label for="zones-list">${ui.esc(label)}</label>
    <input id="zones-q" type="search" placeholder="Search zones" aria-label="Search zones">
    <select id="zones-list" multiple size="8" style="height:auto">${items.map((z) => `<option value="${ui.esc(z.id)}">${ui.esc(z.label)}</option>`).join('')}</select>
    <p class="small muted">Hold Ctrl (Cmd on a Mac) to choose more than one.</p></div>`;
}
function wirePicker(ui, changed) {
  ui.selectSearch('zones-q', 'zones-list', (id) => {
    [...byId('zones-list').options].find((o) => o.value === id).selected = true;
    changed();
  });
  byId('zones-all').onchange = () => {
    byId('zones-some').hidden = byId('zones-all').checked;
    changed();
  };
  byId('zones-list').onchange = changed;
}
function pickedZones() {
  if (byId('zones-all').checked) return { all: true };
  const zoneIds = [...byId('zones-list').selectedOptions].map((o) => Number(o.value));
  if (!zoneIds.length) throw new Error('Choose at least one zone, or all zones');
  return { zoneIds };
}
const zoneLabels = (items) =>
  items.map((z) => ({
    id: z.id,
    label: `${z.domain} (${z.minTtl === z.maxTtl ? span(z.minTtl) : `${span(z.minTtl)} to ${span(z.maxTtl)}`})`,
  }));
const failedNote = (ui, failed) =>
  failed?.length
    ? `<p class="small" style="color:var(--danger)">Not possible for: ${ui.esc(failed.join(', '))}. The server's log has the reason.</p>`
    : '';

// ---- Zone template (administrators) --------------------------------------------------------
const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA'];

const recordTable = (ui, records) =>
  `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Value</th><th>TTL</th></tr></thead><tbody>${records
    .map(
      (r) =>
        `<tr><td>${ui.esc(r.name)}</td><td>${ui.esc(r.type)}</td><td class="mono small">${r.type === 'MX' ? `${ui.esc(r.priority)} ` : ''}${ui.esc(r.content)}</td><td>${ui.esc(r.ttl)}</td></tr>`,
    )
    .join('')}</tbody></table></div>`;

export async function dnsTemplate(content, ui) {
  const [data, zones] = await Promise.all([ui.api('/api/dns/template'), ui.api('/api/dns/ttl')]);
  const row = (r) => `<tr data-record>
    <td><input data-k="name" aria-label="Name" value="${ui.esc(r.name)}" style="min-width:110px"></td>
    <td><select data-k="type" aria-label="Type">${TYPES.map((t) => `<option value="${t}" ${t === r.type ? 'selected' : ''}>${t}</option>`).join('')}</select></td>
    <td><input data-k="content" aria-label="Value" class="mono" value="${ui.esc(r.content)}" style="min-width:240px;width:100%"></td>
    <td><input data-k="ttl" aria-label="TTL" type="number" min="60" max="604800" value="${r.ttl ? ui.esc(r.ttl) : ''}" placeholder="${ui.esc(data.defaultTtl)}" style="width:100px"></td>
    <td><input data-k="priority" aria-label="Priority" type="number" min="0" max="65535" value="${ui.esc(r.priority || 0)}" style="width:80px"></td>
    <td><button class="btn sm danger" data-drop>Delete</button></td></tr>`;
  const off = [
    data.spf ? '' : 'the SPF record (TXT v=spf1)',
    data.autoconfig ? '' : 'the autoconfig and autodiscover records',
  ].filter(Boolean);
  content.innerHTML =
    ui.head(
      'Zone template',
      'The records every new DNS zone starts with. Zones you already have do not change.',
      `<a class="btn" href="/dns">DNS zones</a> <button class="btn" id="tpl-reset" ${data.standard ? 'disabled' : ''}>Back to standard</button> <button class="btn primary" id="tpl-save">Save template</button>`,
    ) +
    `<div class="card"><h2>Records</h2>
    <p class="small muted">${data.standard ? 'This is the standard template.' : 'You changed this template.'} Words in braces are filled in for each zone:</p>
    <ul class="small">${data.placeholders.map((p) => `<li><code>${ui.esc(p.name)}</code> ${ui.esc(p.help)}</li>`).join('')}</ul>
    ${off.length ? `<p class="small">Tweak settings leave out ${ui.esc(off.join(' and '))}.</p>` : ''}
    <div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Value</th><th>TTL (seconds)</th><th>Priority (MX)</th><th></th></tr></thead><tbody id="tpl-rows">${data.records.map(row).join('')}</tbody></table></div>
    <p style="margin-top:10px"><button class="btn" id="tpl-add">Add record</button></p></div>
    <div class="card" style="margin-top:14px"><h2>Preview</h2><p class="small muted">What a new zone would get from the records above, saved or not.</p>
    ${ui.field('tpl-domain', 'Example domain', 'example.com')}<button class="btn" id="tpl-preview">Show preview</button><div id="tpl-result" style="margin-top:10px"></div></div>
    <div class="card" style="margin-top:14px"><h2>Add missing records to zones you have</h2>
    <p class="small muted">Compares zones with the saved template and adds only what they lack. A record a zone has, in any form, is never changed or deleted: an MX for another mail service stays the only one.</p>
    ${zones.items.length ? `${zonePicker(ui, zoneLabels(zones.items), 'Zones')}<button class="btn" id="tpl-check">Show what is missing</button><div id="tpl-missing" style="margin-top:10px"></div>` : '<p class="muted">No zones.</p>'}</div>`;

  const rows = byId('tpl-rows');
  const records = () =>
    [...rows.querySelectorAll('[data-record]')].map((tr) => {
      const v = (k) => tr.querySelector(`[data-k="${k}"]`).value.trim();
      return {
        name: v('name'),
        type: v('type'),
        content: v('content'),
        ttl: Number(v('ttl')),
        priority: Number(v('priority')),
      };
    });
  rows.onclick = (e) => e.target.closest('[data-drop]')?.closest('tr').remove();
  byId('tpl-add').onclick = () => {
    rows.insertAdjacentHTML('beforeend', row({ name: '', type: 'A', content: '', ttl: 0, priority: 0 }));
    rows.lastElementChild.querySelector('input').focus();
  };
  onClick(ui, 'tpl-save', async () => {
    await ui.api('/api/dns/template', send('PUT', { records: records() }));
    ui.toast('Template saved');
    ui.renderPage();
  });
  byId('tpl-reset').onclick = async () => {
    if (!confirm('Replace your template with the standard one? Zones you already have do not change.')) return;
    await ui.api('/api/dns/template', { method: 'DELETE' });
    ui.toast('Standard template is back');
    ui.renderPage();
  };
  onClick(ui, 'tpl-preview', async () => {
    const domain = content.querySelector('[name="tpl-domain"]').value;
    const p = await ui.api('/api/dns/template/preview', send('POST', { records: records(), domain }));
    byId('tpl-result').innerHTML = recordTable(ui, p.records);
  });
  if (!zones.items.length) return;
  const missing = byId('tpl-missing');
  wirePicker(ui, () => (missing.innerHTML = '')); // a check of another choice must not be applied
  onClick(ui, 'tpl-check', async () => {
    const choice = pickedZones();
    const p = await ui.api('/api/dns/template/apply', send('POST', choice));
    missing.innerHTML =
      p.items
        .map(
          (z) =>
            `<details ${p.items.length < 4 ? 'open' : ''}><summary><strong>${ui.esc(z.domain)}</strong> <span>${ui.esc(plural(z.add.length, 'record'))} to add</span></summary>${z.add.length ? recordTable(ui, z.add) : ''}${(z.skipped || []).map((t) => `<p class="small muted">Left out: ${ui.esc(t)}</p>`).join('')}</details>`,
        )
        .join('') +
      failedNote(ui, p.failed) +
      (p.records
        ? `<p style="margin-top:10px"><button class="btn primary" id="tpl-apply">Add ${ui.esc(plural(p.records, 'record'))} to ${ui.esc(plural(p.zonesChanged, 'zone'))}</button></p>`
        : '<p>Nothing to add: these zones have every record they can take from the template.</p>');
    if (!p.records) return;
    onClick(ui, 'tpl-apply', async () => {
      if (!confirm(`Add ${plural(p.records, 'record')} to ${plural(p.zonesChanged, 'zone')}? Nothing is overwritten.`))
        return;
      const done = await ui.api('/api/dns/template/apply', send('POST', { ...choice, confirm: true }));
      missing.innerHTML = `<p>${ui.esc(plural(done.records, 'record'))} added to ${ui.esc(plural(done.zonesChanged, 'zone'))}.</p>${failedNote(ui, done.failed)}`;
    });
  });
}

// ---- Change TTL ----------------------------------------------------------------------------
export async function dnsTTL(content, ui) {
  const data = await ui.api('/api/dns/ttl');
  const presets = [
    [300, '5 minutes: before you move a site'],
    [3600, '1 hour'],
    [14400, '4 hours: normal use, after a move'],
    [86400, '1 day'],
    ['', 'Another value'],
  ];
  content.innerHTML =
    ui.head(
      'Change TTL',
      'The TTL is how long other servers on the internet may keep a DNS record before they ask again.',
      '<a class="btn" href="/dns">DNS zones</a>',
    ) +
    `<div class="card"><h2>When a site moves to another address</h2><ol class="small">
    <li>A day or more before the move, lower the TTL to 5 minutes.</li>
    <li>Wait as long as the old TTL, so that nobody keeps the old record. This page tells you how long that is.</li>
    <li>Move the site and change its address. Visitors follow within minutes.</li>
    <li>When all is well, raise the TTL to 4 hours again: that gives faster answers and fewer questions to the name server.</li></ol></div>` +
    (data.items.length
      ? `<div class="card" style="margin-top:14px"><h2>Zones and TTL</h2>${zonePicker(ui, zoneLabels(data.items), 'Zones, with the TTL their records have now')}
    ${ui.field(
      'ttl-preset',
      'New TTL',
      300,
      'text',
      true,
      presets.map(([value, label]) => ({ value, label })),
    )}
    <div id="ttl-own" hidden>${ui.field('ttl-value', `Seconds, ${data.min} (1 minute) to ${data.max} (1 week)`, 14400, 'number')}</div>
    <div class="field"><label><input type="checkbox" id="ttl-some-types"> Only some record types</label>
    <div id="ttl-types" hidden>${TYPES.map((t) => `<label class="small" style="display:inline-block;margin-right:12px"><input type="checkbox" name="ttl-type" value="${t}" ${['A', 'AAAA', 'CNAME'].includes(t) ? 'checked' : ''}> ${t}</label>`).join('')}</div></div>
    <button class="btn" id="ttl-check">Show what changes</button><div id="ttl-result" style="margin-top:10px"></div></div>`
      : '<div class="card" style="margin-top:14px"><p class="muted">No zones.</p></div>');
  if (!data.items.length) return;
  const result = byId('ttl-result');
  const stale = () => (result.innerHTML = ''); // a preview of another choice must not be applied
  wirePicker(ui, stale);
  const preset = content.querySelector('[name="ttl-preset"]');
  preset.onchange = () => {
    byId('ttl-own').hidden = preset.value !== '';
    stale();
  };
  byId('ttl-own').oninput = stale;
  byId('ttl-some-types').onchange = (e) => {
    byId('ttl-types').hidden = !e.target.checked;
    stale();
  };
  byId('ttl-types').onchange = stale;
  onClick(ui, 'ttl-check', async () => {
    const ttl = Number(preset.value || content.querySelector('[name="ttl-value"]').value);
    const body = { ...pickedZones(), ttl };
    if (byId('ttl-some-types').checked) {
      body.types = [...content.querySelectorAll('[name="ttl-type"]:checked')].map((b) => b.value);
      if (!body.types.length) throw new Error('Tick at least one record type');
    }
    const p = await ui.api('/api/dns/ttl', send('POST', body));
    const wait =
      p.oldTtl > ttl
        ? `<p>Other servers may keep the old records for up to <strong>${ui.esc(span(p.oldTtl))}</strong> after the change. Wait that long before you move a site.</p>`
        : '';
    if (!p.records) {
      result.innerHTML = `<p>Nothing to change: these records have this TTL already.</p>${failedNote(ui, p.failed)}`;
      return;
    }
    result.innerHTML = `<p>${ui.esc(plural(p.records, 'record'))} in ${ui.esc(plural(p.zonesChanged, 'zone'))} will get a TTL of ${ui.esc(span(ttl))}.</p>${wait}${failedNote(ui, p.failed)}<button class="btn primary" id="ttl-apply">Change the TTL</button>`;
    onClick(ui, 'ttl-apply', async () => {
      const done = await ui.api('/api/dns/ttl', send('POST', { ...body, confirm: true }));
      result.innerHTML = `<p>${ui.esc(plural(done.records, 'record'))} changed in ${ui.esc(plural(done.zonesChanged, 'zone'))}; the name server is loading them.</p>${wait}${failedNote(ui, done.failed)}`;
    });
  });
}

// ---- SSL/TLS page: certificate requests and certificate authorities ------------------------
const KEY_TYPES = [
  { value: 'rsa2048', label: 'RSA 2048: every seller accepts it' },
  { value: 'rsa4096', label: 'RSA 4096: stronger, slower' },
  { value: 'ecdsa', label: 'ECDSA P-256: small and fast, not every seller takes it' },
];

// certificateCards adds its cards under the page app.js drew. inventory: the domains with their
// account; authorities: undefined for everyone but administrators.
export async function certificateCards(content, ui, { inventory, accountOptions, authorities }) {
  const requests = (await ui.api('/api/certificates/requests')).items;
  content.insertAdjacentHTML(
    'beforeend',
    `<div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><h2>Certificates you buy</h2><button class="btn" id="csr-new">New request (CSR)</button></div>
    <p class="small muted">A seller needs a certificate request (CSR). Make it here, give its text to the seller, and paste the certificate you get back. The private key is made on the server and is never shown.</p>
    <div class="table-wrap"><table><thead><tr><th>Domain</th><th>Names</th><th>Key</th><th>Made</th><th>Status</th><th></th></tr></thead><tbody>${
      requests
        .map(
          (r) =>
            `<tr><td><strong>${ui.esc(r.domain)}</strong>${r.account !== r.domain ? `<div class="small muted">${ui.esc(r.account)}</div>` : ''}</td><td class="small">${ui.esc(r.names.join(', '))}</td><td class="small">${ui.esc((KEY_TYPES.find((k) => k.value === r.keyType)?.label || r.keyType).split(':')[0])}</td><td class="small">${ui.esc(new Date(r.createdAt).toLocaleDateString())}</td><td>${r.installedAt ? `<span class="badge ok">installed</span><div class="small muted">${ui.esc(new Date(r.installedAt).toLocaleDateString())}</div>` : '<span class="badge warn">waiting for the certificate</span>'}</td><td><button class="btn sm" data-csr-show="${ui.esc(r.id)}">Show CSR</button> <button class="btn sm" data-csr-install="${ui.esc(r.id)}">Install certificate</button> <button class="btn sm danger" data-csr-delete="${ui.esc(r.id)}">Delete</button></td></tr>`,
        )
        .join('') || '<tr><td colspan="6" class="muted">No requests.</td></tr>'
    }</tbody></table></div></div>`,
  );
  const each = (name, run) =>
    content.querySelectorAll(`[data-csr-${name}]`).forEach((b) => {
      b.onclick = () => run(requests.find((r) => String(r.id) === b.getAttribute(`data-csr-${name}`)));
    });
  each('show', (r) => showCSR(ui, r.domain, r.csr));
  each('install', (r) => installCertificate(ui, r));
  each('delete', async (r) => {
    const text = r.installedAt
      ? 'The installed certificate stays. A new certificate made from this request can no longer be installed.'
      : 'Its private key is deleted too: a certificate you already ordered with it can then not be installed.';
    if (!confirm(`Delete the request for ${r.domain}? ${text}`)) return;
    await ui.api(`/api/certificates/requests/${Number(r.id)}`, { method: 'DELETE' });
    ui.toast('Request deleted');
    ui.renderPage();
  });
  byId('csr-new').onclick = () => newRequest(ui, inventory, accountOptions);
  if (authorities) authorityCard(content, ui, authorities);
}

function newRequest(ui, inventory, accountOptions) {
  const domains = (accountId) =>
    inventory
      .filter((c) => String(c.accountId) === String(accountId))
      .map((c) => `<option value="${ui.esc(c.domain)}">${ui.esc(c.domain)}</option>`)
      .join('');
  const first = accountOptions[0]?.value;
  ui.openModal(
    'New certificate request',
    'The private key is made and kept on the server.',
    (accountOptions.length > 1
      ? ui.field('accountId', 'Account', first, 'text', true, accountOptions)
      : `<input type="hidden" name="accountId" value="${ui.esc(first ?? '')}">`) +
      `<div class="field"><label for="csr-domain">Domain</label><select id="csr-domain" name="domain" required>${domains(first)}</select></div>
      <div class="field"><label for="csr-names">Other names, one per line</label><textarea id="csr-names" name="names" rows="3"></textarea>
      <p class="small muted">Names the same certificate must cover, such as www.example.com, or *.example.com for a wildcard certificate.</p></div>` +
      ui.field('keyType', 'Key', 'rsa2048', 'text', true, KEY_TYPES) +
      '<p class="small muted">The fields below are needed only for a certificate that shows your organisation (OV or EV).</p>' +
      ui.field('organization', 'Organisation (legal name)', '', 'text', false) +
      ui.field('locality', 'City', '', 'text', false) +
      ui.field('state', 'State or county', '', 'text', false) +
      ui.field('country', 'Country, two letters (RO, DE, US)', '', 'text', false),
    async (v) => {
      const r = await ui.api(
        '/api/certificates/requests',
        send('POST', { ...v, accountId: Number(v.accountId), names: v.names.split(/[\s,]+/).filter(Boolean) }),
      );
      ui.renderPage();
      showCSR(ui, r.domain, r.csr);
    },
    'Make request',
  );
  const account = document.querySelector('#modal-form select[name="accountId"]');
  const domain = byId('csr-domain');
  const names = byId('csr-names');
  // www. is on nearly every certificate: offered, until the customer edits the names.
  const www = () => {
    if (!names.dataset.edited) names.value = domain.value ? `www.${domain.value}` : '';
  };
  names.oninput = () => (names.dataset.edited = '1');
  domain.onchange = www;
  if (account)
    account.onchange = () => {
      domain.innerHTML = domains(account.value);
      www();
    };
  www();
}

function showCSR(ui, domain, csr) {
  ui.openModal(
    `Certificate request for ${domain}`,
    'Give this whole text to the seller. It holds no secret.',
    `<div class="field"><label for="csr-text">CSR</label><textarea id="csr-text" class="mono" rows="14" readonly>${ui.esc(csr)}</textarea></div>`,
    async () => {
      byId('csr-text').select();
      try {
        await navigator.clipboard.writeText(csr);
      } catch {
        throw new Error('The browser did not allow copying: press Ctrl+C');
      }
      ui.toast('Copied');
    },
    'Copy',
  );
}

function installCertificate(ui, r) {
  ui.openModal(
    `Install the certificate for ${r.domain}`,
    'Paste what the seller sent you. It must be made from this request. It is installed on every site of the account that it covers.',
    ui.field('certificate', 'Certificate', '', 'textarea') +
      ui.field('chain', 'Intermediate certificates (CA bundle), if they came apart', '', 'textarea', false) +
      '<div id="csr-problem" class="alert" role="alert" hidden></div>',
    async (v) => {
      let done;
      try {
        done = await ui.api(`/api/certificates/requests/${Number(r.id)}/install`, send('POST', v));
      } catch (error) {
        // Longer than a toast can be read.
        byId('csr-problem').textContent = error.message;
        byId('csr-problem').hidden = false;
        throw error;
      }
      ui.renderPage();
      ui.toast(`Installing for ${done.domains.join(', ')}`);
      if (!done.warnings.length) return;
      ui.openModal(
        'The certificate is being installed',
        `For ${done.domains.join(', ')}`,
        done.warnings.map((w) => `<p>${ui.esc(w)}</p>`).join(''),
        async () => {},
        'OK',
      );
    },
    'Install',
  );
}

// Directory addresses these authorities publish; both want an external account binding (EAB).
const KNOWN = [
  {
    name: 'ZeroSSL',
    directory: 'https://acme.zerossl.com/v2/DV90',
    help: 'Make the EAB key under Developer in your ZeroSSL account.',
  },
  {
    name: 'Google Trust Services',
    directory: 'https://dv.acme-v02.api.pki.goog/directory',
    help: 'Make the EAB key in Google Cloud, and use it within 7 days.',
  },
];
const SEALED = 'The HMAC key is stored encrypted and never shown again.';

function authorityCard(content, ui, authorities) {
  content.insertAdjacentHTML(
    'beforeend',
    `<div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><h2>Certificate authorities</h2><button class="btn" id="ca-new">Add authority</button></div>
    <p class="small muted">Let’s Encrypt is always there. Add any authority that speaks ACME, free or paid: you need its directory address and, for most, an EAB key from your account there. Then choose it in AutoSSL, or when you issue a certificate.</p>
    <div class="table-wrap"><table><thead><tr><th>Name</th><th>Directory</th><th>Used by</th><th></th></tr></thead><tbody>${
      authorities
        .map(
          (a) =>
            `<tr><td><strong>${ui.esc(a.name)}</strong></td><td class="mono small">${ui.esc(a.directory)}</td><td class="small" data-i18n>${[a.default ? 'AutoSSL' : '', a.certificates ? ui.esc(plural(a.certificates, 'domain')) : ''].filter(Boolean).join(', ') || '—'}</td><td><button class="btn sm" data-ca-edit="${ui.esc(a.id)}">Edit</button> <button class="btn sm danger" data-ca-delete="${ui.esc(a.id)}">Delete</button></td></tr>`,
        )
        .join('') || '<tr><td colspan="4" class="muted">Only Let’s Encrypt.</td></tr>'
    }</tbody></table></div></div>`,
  );
  const edit = (a) => {
    ui.openModal(
      a ? `Edit ${a.name}` : 'Add a certificate authority',
      'The server checks that the address answers as an ACME directory.',
      (a
        ? ''
        : `<div class="field"><label for="ca-known">Authority</label><select id="ca-known"><option value="">Another one</option>${KNOWN.map((k, i) => `<option value="${i}">${ui.esc(k.name)}</option>`).join('')}</select></div>`) +
        ui.field('name', 'Name', a?.name || '') +
        ui.field('directory', 'ACME directory address (https://…)', a?.directory || '', 'url') +
        ui.field('eabKid', 'EAB key ID, if the authority gives one', a?.eabKid || '', 'text', false) +
        `<div class="field"><label for="ca-hmac">EAB HMAC key</label><input id="ca-hmac" name="eabHmac" type="password" autocomplete="off" placeholder="${a?.eabHmacSet ? 'stored, leave blank to keep' : ''}"></div><p class="small muted" id="ca-help">${SEALED}</p>`,
      async (v) => {
        await ui.api(
          a ? `/api/ssl/authorities/${Number(a.id)}` : '/api/ssl/authorities',
          send(a ? 'PATCH' : 'POST', v),
        );
        ui.toast('Certificate authority saved');
        ui.renderPage();
      },
    );
    const known = byId('ca-known');
    if (known)
      known.onchange = () => {
        const k = KNOWN[known.value];
        const form = byId('modal-form');
        form.elements.name.value = k?.name || '';
        form.elements.directory.value = k?.directory || '';
        byId('ca-help').textContent = `${k ? `${k.help} ` : ''}${SEALED}`;
      };
  };
  byId('ca-new').onclick = () => edit(null);
  const find = (id) => authorities.find((a) => String(a.id) === id);
  content.querySelectorAll('[data-ca-edit]').forEach((b) => (b.onclick = () => edit(find(b.dataset.caEdit))));
  content.querySelectorAll('[data-ca-delete]').forEach((b) => {
    b.onclick = async () => {
      const a = find(b.dataset.caDelete);
      if (!confirm(`Delete ${a.name}? Its certificates stay; their next renewal comes from the AutoSSL authority.`))
        return;
      await ui.api(`/api/ssl/authorities/${Number(a.id)}`, { method: 'DELETE' });
      ui.toast('Certificate authority deleted');
      ui.renderPage();
    };
  });
}
