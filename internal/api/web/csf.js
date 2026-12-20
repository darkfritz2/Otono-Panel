// Security › CSF (docs/FIREWALL_2FA.md): block and allow addresses, temporary rules, CSF's lists
// and settings, what was blocked and the log of lfd. Comments, log lines and settings come from
// files on the server, so every value goes through esc().

const api = '/api/firewall/csf/manage';
const TABS = [
  ['addresses', 'Addresses'],
  ['blocked', 'Blocked connections'],
  ['log', 'lfd log'],
  ['lists', 'Lists'],
  ['settings', 'Settings'],
];
const when = (v) => new Date(v).toLocaleString();
const card = (title, body, intro = '') =>
  `<div class="card" style="margin-top:14px"><h2>${title}</h2>${intro ? `<p class="small muted">${intro}</p>` : ''}${body}</div>`;
const table = (heads, rows, empty) =>
  `<div class="table-wrap"><table><thead><tr>${heads.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('') || `<tr><td colspan="${heads.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;
const row = 'style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px"';

export async function csf(content, ui) {
  const { esc } = ui;
  const info = await ui.api('/api/firewall/csf');
  if (!info.installed) {
    content.innerHTML =
      ui.head('CSF', 'ConfigServer Security & Firewall with lfd login-failure blocking.') +
      card('CSF is not installed', '<a class="btn primary" href="/firewall">Open the Firewall page to install it</a>');
    return;
  }
  const params = new URLSearchParams(location.search);
  const tab = TABS.some(([k]) => k === params.get('tab')) ? params.get('tab') : 'addresses';
  const ctx = { ui, esc, info, params, tab };
  // post: one change. Saving and loading run in the background; the page then shows how it ended.
  ctx.post = async (body, done = 'Done') => {
    const r = await ui.api(api, { method: 'POST', body: JSON.stringify(body) });
    ui.toast(r.started ? 'Saved, CSF is loading it' : r.text ? r.text.split('\n')[0] : done);
    ui.renderSoon(r.started ? 2500 : 0);
    return r;
  };
  ctx.go = (values) => {
    history.pushState(null, '', `/csf?${new URLSearchParams({ tab, ...values })}`);
    ui.renderPage();
  };
  const t = info.task || {};
  const off = info.mode === 'firewalld';
  content.innerHTML = `${ui.head('CSF', `Version ${esc(info.version || 'unknown')}${info.updateAvailable ? `, ${esc(info.latest)} is available on the Firewall page` : ''}.`, off ? '' : '<button class="btn" id="csf-restart">Load the rules again</button>')}
    ${off ? '<div class="card"><strong>firewalld is the firewall now.</strong> What you set here is saved and counts once you <a href="/firewall">switch to CSF</a>.</div>' : ''}
    ${!off && !info.lfdRunning ? '<div class="card"><strong>lfd is not running:</strong> login failures are not blocked. Load the rules again to start it.</div>' : ''}
    ${t.busy ? `<div class="card"><strong>Running: ${esc(t.action)}.</strong> The page shows the result when it ends.</div>` : ''}
    ${!t.busy && t.error ? `<div class="card" role="alert"><strong>The last change failed:</strong> ${esc(t.error)}</div>` : ''}
    ${!t.busy && !t.error && (t.notes || []).length ? `<div class="card small">${t.notes.map((n) => `<div>${esc(n)}</div>`).join('')}</div>` : ''}
    <div class="tabs" role="tablist" style="margin-top:14px">${TABS.map(([k, l]) => `<button class="tab" role="tab" aria-selected="${k === tab}" data-csf-tab="${k}">${l}</button>`).join('')}</div><div id="csf-body"></div>`;
  content.querySelectorAll('[data-csf-tab]').forEach((b) => (b.onclick = () => ctx.go({ tab: b.dataset.csfTab })));
  const restart = content.querySelector('#csf-restart');
  if (restart) {
    restart.onclick = async () => {
      if (!confirm('Load all CSF rules again and restart lfd? Open connections stay open.')) return;
      restart.disabled = true;
      await ctx.post({ action: 'restart' }).catch((e) => fail(ui, restart, e));
    };
  }
  // Redraw when the change has ended, but never over text that is being typed.
  const again = () =>
    setTimeout(() => {
      if (ui.state.route !== 'csf' || !content.isConnected) return;
      if (content.contains(document.activeElement) || ctx.dirty?.()) again();
      else ui.renderPage();
    }, 4000);
  if (t.busy) again();
  const body = content.querySelector('#csf-body');
  await { addresses, blocked, log, lists, settings }[tab](body, ctx);
}

function fail(ui, button, e) {
  ui.toast(e.message);
  button.disabled = false;
}

async function addresses(body, ctx) {
  const { ui, esc } = ctx;
  const data = await ui.api(`${api}?view=overview`);
  const q = ctx.params.get('q') || '';
  const found = q
    ? await ui.api(`${api}?view=search&q=${encodeURIComponent(q)}`).catch((e) => ({ text: e.message }))
    : null;
  const ACTIONS = [
    ['deny', 'Block for good'],
    ['temp-deny', 'Block for a time'],
    ['allow', 'Always let in'],
    ['temp-allow', 'Let in for a time'],
    ['ignore', 'Never block by lfd'],
    ['unblock', 'Remove a block'],
    ['unallow', 'Remove an allow rule'],
  ].map(([value, label]) => ({ value, label }));
  const TIMES = [
    [900, '15 minutes'],
    [3600, '1 hour'],
    [21600, '6 hours'],
    [86400, '1 day'],
    [604800, '1 week'],
    [2592000, '30 days'],
  ].map(([value, label]) => ({ value, label }));
  const temp = data.temporary || [];
  body.innerHTML =
    card(
      'Block or allow an address',
      `<form id="csf-address"><div class="grid cols-3">${ui.field('ip', 'IP address or network (203.0.113.0/24)', ctx.params.get('ip') || '')}${ui.field('action', 'What to do', 'deny', 'text', true, ACTIONS)}${ui.field('comment', 'Note (optional)', '', 'text', false)}</div>
      <div class="grid cols-3" id="csf-temp" hidden>${ui.field('seconds', 'For how long', '3600', 'text', true, TIMES)}${ui.field('ports', 'Only these ports (22,80; empty: all)', '', 'text', false)}${ui.field(
        'direction',
        'Direction',
        'in',
        'text',
        true,
        [
          ['in', 'Incoming'],
          ['out', 'Outgoing'],
          ['inout', 'Both'],
        ].map(([value, label]) => ({ value, label })),
      )}</div><button class="btn primary">Apply</button></form>`,
      `For good: ${esc(data.counts['csf.deny'])} blocked, ${esc(data.counts['csf.allow'])} let in, ${esc(data.counts['csf.ignore'])} never blocked by lfd. The full lists are on the Lists tab.`,
    ) +
    card(
      'Find an address or a port',
      `<form id="csf-search" ${row}><input name="q" aria-label="Address, network or port" value="${esc(q)}" required><button class="btn">Search the rules</button></form>${found ? `<pre class="small" style="overflow:auto;max-height:360px">${esc(found.text || 'Nothing found')}</pre>` : ''}`,
      'Shows every rule and list that names it, and why it was blocked.',
    ) +
    card(
      'Temporary rules',
      table(
        ['Address', 'Rule', 'Ports', 'Until', 'Why', ''],
        temp.map(
          (b) =>
            `<tr><td class="mono small">${esc(b.ip)}</td><td><span class="badge ${b.kind === 'block' ? 'danger' : 'ok'}">${b.kind === 'block' ? 'Blocked' : 'Let in'}</span></td><td>${esc(b.ports || 'all')}</td><td class="small">${esc(when(b.until))}</td><td class="small">${esc(b.comment)}</td><td><button class="btn sm" data-csf-lift="${b.kind === 'block' ? 'unblock' : 'unallow'}" data-ip="${esc(b.ip)}">Remove</button></td></tr>`,
        ),
        'No temporary rules.',
      ),
      'lfd adds blocks here by itself after too many failed logins.',
    );
  const form = body.querySelector('#csf-address');
  const sync = () => (body.querySelector('#csf-temp').hidden = !form.elements.action.value.startsWith('temp-'));
  form.elements.action.onchange = sync;
  if (ctx.params.get('set')) form.elements.action.value = ctx.params.get('set');
  sync();
  form.onsubmit = async (e) => {
    e.preventDefault();
    const v = Object.fromEntries(new FormData(form));
    if (v.action.endsWith('deny') && !confirm(`Block ${v.ip}?`)) return;
    const button = form.querySelector('button');
    button.disabled = true;
    await ctx.post({ ...v, seconds: Number(v.seconds) }).catch((err) => fail(ui, button, err));
  };
  body.querySelector('#csf-search').onsubmit = (e) => {
    e.preventDefault();
    ctx.go({ q: e.target.elements.q.value.trim() });
  };
  body.querySelectorAll('[data-csf-lift]').forEach((b) => {
    b.onclick = async () => {
      if (!confirm(`Remove the rules for ${b.dataset.ip}, temporary and permanent?`)) return;
      b.disabled = true;
      await ctx.post({ action: b.dataset.csfLift, ip: b.dataset.ip }).catch((e) => fail(ui, b, e));
    };
  });
}

// filterForm: the search box above a list that the server filters.
function filterForm(body, ctx) {
  const form = body.querySelector('#csf-filter');
  form.onsubmit = (e) => {
    e.preventDefault();
    ctx.go({ q: form.elements.q.value.trim() });
  };
}
const filterHTML = (esc, q, label) =>
  `<form id="csf-filter" ${row}><input name="q" aria-label="${label}" placeholder="${label}" value="${esc(q)}"><button class="btn">Show</button></form>`;

async function blocked(body, ctx) {
  const { ui, esc } = ctx;
  const q = ctx.params.get('q') || '';
  const { items } = await ui.api(`${api}?view=blocked&q=${encodeURIComponent(q)}`);
  body.innerHTML = card(
    'Blocked connections',
    filterHTML(esc, q, 'Address or port') +
      table(
        ['Time', 'From', 'To port', 'Rule', ''],
        items.map(
          (i) =>
            `<tr><td class="small">${esc(i.time)}</td><td class="mono small">${esc(i.ip)}</td><td>${esc(i.port || '')} ${esc(i.protocol || '')}</td><td class="small">${esc(i.reason)}</td><td><button class="btn sm" data-csf-ip="${esc(i.ip)}">Use address</button></td></tr>`,
        ),
        'Nothing in the system log.',
      ),
    'The newest 300 from the system log. CSF writes only some of them when there are many. Open ports with TCP_IN and UDP_IN on the Settings tab.',
  );
  filterForm(body, ctx);
  body
    .querySelectorAll('[data-csf-ip]')
    .forEach((b) => (b.onclick = () => ctx.go({ tab: 'addresses', ip: b.dataset.csfIp, set: 'allow' })));
}

async function log(body, ctx) {
  const { ui, esc } = ctx;
  const q = ctx.params.get('q') || '';
  const { lines } = await ui.api(`${api}?view=log&q=${encodeURIComponent(q)}`);
  body.innerHTML = card(
    'lfd log',
    `${filterHTML(esc, q, 'Text in the line')}<pre class="small" style="overflow:auto;max-height:600px">${esc(lines.join('\n') || 'No lines.')}</pre>`,
    'What lfd noticed and blocked, newest first (/var/log/lfd.log).',
  );
  filterForm(body, ctx);
}

async function lists(body, ctx) {
  const { ui, esc } = ctx;
  const file = ctx.params.get('file') || 'csf.deny';
  const data = await ui.api(`${api}?view=file&file=${encodeURIComponent(file)}`);
  body.innerHTML = card(
    'Lists',
    `${ui.field(
      'file',
      'List',
      file,
      'text',
      true,
      data.files.map((f) => ({ value: f.name, label: `${f.about} (${f.name})` })),
    )}<div class="field"><label for="csf-content">Content</label><textarea id="csf-content" class="mono small" rows="22" spellcheck="false" style="white-space:pre;overflow:auto">${esc(data.content)}</textarea></div><button class="btn primary" id="csf-save-file">Save and load</button>`,
    'One entry per line; a line that starts with # is a comment. The comments at the top of each list explain its format.',
  );
  const text = body.querySelector('#csf-content');
  ctx.dirty = () => text.value !== data.content;
  const select = body.querySelector('[name="file"]');
  select.onchange = () => {
    if (text.value !== data.content && !confirm('Leave without saving your changes?')) {
      select.value = file;
      return;
    }
    ctx.go({ file: select.value });
  };
  const save = body.querySelector('#csf-save-file');
  save.onclick = async () => {
    if (!confirm(`Save ${file} and load it?`)) return;
    save.disabled = true;
    await ctx
      .post({ action: 'file', file, content: text.value, hash: data.hash }, 'Saved')
      .catch((e) => fail(ui, save, e));
  };
}

async function settings(body, ctx) {
  const { ui, esc } = ctx;
  const data = await ui.api(`${api}?view=settings`);
  const changed = new Map();
  ctx.dirty = () => changed.size > 0;
  const all = data.sections.flatMap((s) => s.settings.map((x) => ({ ...x, section: s.name })));
  const input = (s) =>
    s.locked
      ? `<input id="csf-${esc(s.key)}" value="${esc(s.value)}" disabled>`
      : `<input id="csf-${esc(s.key)}" data-csf-key="${esc(s.key)}" value="${esc(changed.get(s.key) ?? s.value)}" spellcheck="false" autocomplete="off">`;
  const one = (s) =>
    `<div class="field"><label for="csf-${esc(s.key)}" class="mono">${esc(s.key)}</label>${input(s)}${s.locked ? `<div class="small muted">${esc(s.locked)}</div>` : ''}${s.help ? `<details class="small muted"><summary>What it does</summary><pre style="white-space:pre-wrap">${esc(s.help)}</pre></details>` : ''}</div>`;
  body.innerHTML = card(
    'Settings',
    `<div class="grid cols-2">${ui.field(
      'section',
      'Section',
      ctx.params.get('section') || 'IPv4 Port Settings',
      'text',
      true,
      data.sections.map((s) => ({ value: s.name, label: s.name })),
    )}<div class="field"><label for="csf-q">Search all settings</label><input id="csf-q" type="search"></div></div><div id="csf-settings"></div><button class="btn primary" id="csf-save" disabled>Save and load</button>`,
    'The settings of csf.conf. Each one explains itself. After saving, the rules load again; if that fails, the old settings come back.',
  );
  const listBox = body.querySelector('#csf-settings');
  const select = body.querySelector('[name="section"]');
  const search = body.querySelector('#csf-q');
  const save = body.querySelector('#csf-save');
  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const shown = q
      ? all.filter((s) => `${s.key} ${s.help}`.toLowerCase().includes(q)).slice(0, 60)
      : all.filter((s) => s.section === select.value);
    listBox.innerHTML = shown.map(one).join('') || '<p class="muted small">No setting matches.</p>';
    listBox.querySelectorAll('[data-csf-key]').forEach((el) => {
      el.oninput = () => {
        const old = all.find((s) => s.key === el.dataset.csfKey).value;
        if (el.value === old) changed.delete(el.dataset.csfKey);
        else changed.set(el.dataset.csfKey, el.value);
        save.disabled = !changed.size;
        save.textContent = changed.size ? `Save and load (${changed.size} changed)` : 'Save and load';
      };
    });
  };
  select.onchange = () => {
    search.value = '';
    draw();
  };
  search.oninput = draw;
  draw();
  save.onclick = async () => {
    const names = [...changed.keys()];
    if (!confirm(`Save ${names.join(', ')} and load the rules?`)) return;
    save.disabled = true;
    await ctx
      .post({ action: 'settings', values: Object.fromEntries(changed), hash: data.hash }, 'Saved')
      .catch((e) => fail(ui, save, e));
  };
}
