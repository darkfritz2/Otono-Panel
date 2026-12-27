// Containers and AI apps (docs/CONTAINERS.md): ready apps and own images of an account, and for an
// administrator the switch, the registries and the limits per package. Loaded by pages-extra.js on
// first use. Names, images and log lines come from customers, so every value goes through esc().

const post = (body, method = 'POST') => ({ method, body: JSON.stringify(body) });
const card = (title, body, intro = '') =>
  `<div class="card" style="margin-top:14px"><h2>${title}</h2>${intro ? `<p class="small muted">${intro}</p>` : ''}${body}</div>`;
const table = (heads, rows, empty) =>
  `<div class="table-wrap"><table><thead><tr>${heads.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('') || `<tr><td colspan="${heads.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;
const wrap = 'style="display:flex;gap:6px;flex-wrap:wrap;align-items:center"';

export async function containers(content, ui) {
  const { esc } = ui;
  const params = new URLSearchParams(location.search);
  const isAccount = ui.state.user.role === 'account';
  const isAdmin = ui.state.user.role === 'admin';
  const ctx = { ui, esc, accountId: 0 };
  const title = ui.head('Containers', 'Ready AI apps and other programs that run from a container image.');
  let accounts = [];
  if (!isAccount) {
    accounts = [...(await ui.api('/api/accounts')).items].sort((a, b) => a.domain.localeCompare(b.domain));
    const wanted = Number(params.get('account') || ui.state.appsAccount);
    ctx.accountId = accounts.some((a) => a.id === wanted) ? wanted : accounts[0]?.id || 0;
    ui.state.appsAccount = ctx.accountId;
  }
  ctx.call = (path, options) =>
    ui.api(
      isAccount
        ? `/api/account/containers${path}`
        : `/api/admin/containers${path}${path.includes('?') ? '&' : '?'}accountId=${ctx.accountId}`,
      options,
    );
  ctx.go = (values = {}) => {
    const query = new URLSearchParams(values);
    if (!isAccount) query.set('account', ctx.accountId);
    history.pushState(null, '', `/containers${String(query) ? `?${query}` : ''}`);
    ui.renderPage();
  };
  content.innerHTML = `${title}<div id="ct-server"></div><div id="ct-body"></div>`;
  const body = content.querySelector('#ct-body');
  const server = content.querySelector('#ct-server');
  if (!isAccount && !ctx.accountId) {
    body.innerHTML = '<div class="card muted">No accounts.</div>';
  } else {
    ctx.data = await ctx.call('');
    const edited = ctx.data.items.find((c) => String(c.id) === params.get('edit'));
    const ready = ctx.data.templates.find((t) => t.key === params.get('new'));
    if (ctx.data.enabled && params.get('new') === 'compose') return composePage(body, ctx);
    if (ctx.data.enabled && (edited || params.get('new'))) return formPage(body, ctx, edited, ready);
    listPage(body, ctx, accounts);
  }
  if (isAdmin) {
    // A chosen server that is offline must not take the account's list away.
    await serverCard(server, ctx).catch((error) => {
      server.innerHTML = `<div class="card" role="alert">${ctx.esc(error.message)}</div>`;
    });
  }
}

// act: one request; the button is off meanwhile and the page is drawn again after it.
async function act(ctx, button, work, done, wait = 0) {
  button.disabled = true;
  try {
    const r = await work();
    ctx.ui.toast(r?.warning || done);
    ctx.ui.renderSoon(wait);
  } catch (error) {
    if (!error.shown) ctx.ui.toast(error.message);
    button.disabled = false;
  }
}

// ---- The list --------------------------------------------------------------------------------
function listPage(body, ctx, accounts) {
  const { ui, esc, data } = ctx;
  const picker = accounts.length
    ? `<label class="small">Account <input id="ct-account-q" placeholder="Search domain" aria-label="Search domain" style="width:180px"> <select id="ct-account" aria-label="Account">${accounts.map((a) => `<option value="${esc(a.id)}" ${a.id === ctx.accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`
    : '';
  const button = (c, action, label, cls = '') =>
    `<button type="button" class="btn sm ${cls}" data-ct="${action}" data-id="${esc(c.id)}">${label}</button>`;
  const appName = (id) => data.apps.find((a) => a.id === id)?.name || '';
  const row = (c) => {
    const idle = c.status !== 'queued';
    return `<tr><td><strong>${esc(c.name)}</strong><div class="mono small muted">${esc(c.image)}</div>${c.lastError ? `<div class="small"><span class="badge danger">Problem</span> ${esc(c.lastError)}</div>` : ''}</td>
      <td>${ui.badge(c.status)}</td>
      <td class="small">${c.domain ? `<a href="http://${esc(c.domain)}/" target="_blank" rel="noopener noreferrer">${esc(c.domain)}</a>` : '<span class="muted" data-i18n>No domain</span>'}${c.linkAppId ? `<div class="muted" data-i18n>connected to ${esc(appName(c.linkAppId))}</div>` : ''}<div class="muted">connected apps reach it on <span class="mono">127.0.0.1:${esc(c.port)}</span></div></td>
      <td class="small">${esc(c.memoryMb)} MB, ${esc(c.cpuPct)}% CPU</td>
      <td><div ${wrap}>${[
        idle && c.status !== 'active' && button(c, 'start', 'Start', 'primary'),
        idle && c.status === 'active' && button(c, 'restart', 'Restart'),
        idle && c.status === 'active' && button(c, 'stop', 'Stop'),
        idle && button(c, 'update', 'Update'),
        idle && button(c, 'edit', 'Change'),
        button(c, 'logs', 'Log'),
        c.status === 'active' && button(c, 'usage', 'Usage'),
        idle && button(c, 'delete', 'Delete', 'danger'),
      ]
        .filter(Boolean)
        .join('')}</div></td></tr>`;
  };
  const { limits: max, used } = data;
  const ready = (t) => {
    const small = max.memoryMb < t.minMemoryMb;
    return `<div class="card"><h3>${esc(t.name)}</h3><p class="small">${esc(t.about)}</p><p class="small muted">${esc(t.note)}</p>
      <p class="small">Needs at least ${esc(t.minMemoryMb)} MB of memory.${small ? ' <span class="badge warn">More than the package allows</span>' : ''}</p>
      <button type="button" class="btn sm primary" data-ct-new="${esc(t.key)}" ${small ? 'disabled' : ''}>Set up</button></div>`;
  };
  body.innerHTML =
    (data.enabled
      ? ''
      : '<div class="card"><strong>Containers are not turned on for this account’s server.</strong></div>') +
    `<div class="card" style="margin-top:14px">${picker}<p class="small muted">${esc(used.maxApps)} of ${esc(max.maxApps)} containers, ${esc(used.memoryMb)} of ${esc(max.memoryMb)} MB of memory and ${esc(used.cpuPct)} of ${esc(max.cpuPct)}% CPU are given out.</p>
    ${table(['Container', 'State', 'Domain', 'Limits', ''], data.items.map(row), 'No containers yet. Set up a ready app below, or use your own image.')}</div><div id="ct-detail"></div>` +
    (data.enabled
      ? card(
          'Ready apps',
          `<div class="grid cols-2">${data.templates.map(ready).join('')}</div><p style="margin-top:12px"><button type="button" class="btn" data-ct-new="own">Use another image</button> <button type="button" class="btn" data-ct-new="compose">Import a compose file</button></p>`,
          'Each app comes from its own project. The first start downloads it, which can take some minutes.',
        )
      : '') +
    registriesCard(ctx);
  if (accounts.length) {
    const pick = (v) => {
      ctx.accountId = Number(v);
      ctx.go();
    };
    body.querySelector('#ct-account').onchange = (e) => pick(e.target.value);
    ui.selectSearch('ct-account-q', 'ct-account', pick);
  }
  body.querySelectorAll('[data-ct-new]').forEach((b) => (b.onclick = () => ctx.go({ new: b.dataset.ctNew })));
  body.querySelectorAll('[data-ct-login]').forEach((b) => (b.onclick = () => loginDialog(ctx, b.dataset.ctLogin)));
  body.querySelectorAll('[data-ct-logout]').forEach((b) => {
    b.onclick = () => {
      if (confirm(`Delete the login for ${b.dataset.name}?`))
        act(ctx, b, () => ctx.call(`/registries/${Number(b.dataset.ctLogout)}`, { method: 'DELETE' }), 'Deleted');
    };
  });
  body.querySelectorAll('[data-ct]').forEach((b) => {
    const c = data.items.find((x) => String(x.id) === b.dataset.id);
    b.onclick = () => click(body, ctx, b, c, b.dataset.ct);
  });
  if (data.items.some((c) => c.status === 'queued')) ui.renderSoon(4000);
}

function click(body, ctx, button, c, action) {
  const { ui, esc } = ctx;
  const send = (done, wait) => act(ctx, button, () => ctx.call(`/${c.id}/action`, post({ action })), done, wait);
  switch (action) {
    case 'edit':
      return ctx.go({ edit: c.id });
    case 'start':
      return send('Starting', 1500);
    case 'stop':
      if (confirm(`Stop ${c.name}? It stays off until you start it.`)) send('Stopped');
      return undefined;
    case 'restart':
      if (confirm(`Restart ${c.name}?`)) send('Restarted');
      return undefined;
    case 'update':
      if (
        confirm(
          `Download the newest version of ${c.image} and start ${c.name} with it? Make a backup first: a newer version may change its data.`,
        )
      )
        send('Updating', 1500);
      return undefined;
    case 'delete':
      return ui.openModal(
        `Delete ${c.name}`,
        'The container and its settings are deleted.',
        ui.field('data', 'Its data folder', 'keep', 'text', true, [
          { value: 'keep', label: `Keep it (containers/${c.name} in the home folder)` },
          { value: 'delete', label: 'Delete it too. This cannot be undone' },
        ]),
        async (v) => {
          const r = await ctx.call(`/${c.id}?data=${encodeURIComponent(v.data)}`, { method: 'DELETE' });
          ui.toast(r.warning || 'Deleted');
          ui.renderSoon(0);
        },
        'Delete',
      );
    default:
      return detail(body.querySelector('#ct-detail'), ctx, button, c, action, esc);
  }
}

async function detail(box, ctx, button, c, action, esc) {
  button.disabled = true;
  try {
    const r = await ctx.call(`/${c.id}/${action}`);
    box.innerHTML =
      action === 'logs'
        ? card(
            `Log of ${esc(c.name)}`,
            `<pre class="small" style="overflow:auto;max-height:420px">${esc(r.text || 'The log is empty.')}</pre>`,
          )
        : card(
            `Usage of ${esc(c.name)}`,
            table(
              ['State', 'Memory', 'CPU time', 'Processes', 'Running since'],
              [
                `<tr><td>${esc(r.state)}</td><td>${esc(r.memoryMb)} of ${esc(c.memoryMb)} MB</td><td>${esc(r.cpuSeconds)} s</td><td>${esc(r.tasks)}</td><td>${esc(r.since)}</td></tr>`,
              ],
              '',
            ),
          );
    box.scrollIntoView({ block: 'nearest' });
  } catch (error) {
    if (!error.shown) ctx.ui.toast(error.message);
  }
  button.disabled = false;
}

// ---- Private registries ----------------------------------------------------------------------
function registriesCard(ctx) {
  const { esc, data } = ctx;
  if (!data.enabled || (!data.privateRegistries && !data.logins.length)) return '';
  const row = (l) =>
    `<tr><td class="mono">${esc(l.registry)}</td><td>${esc(l.username)}${l.ready ? '' : '<div class="small"><span class="badge warn">Enter it again</span> A restore does not bring the password back.</div>'}</td>
      <td><div ${wrap}>${data.privateRegistries ? `<button type="button" class="btn sm" data-ct-login="${esc(l.registry)}">Change login</button>` : ''}<button type="button" class="btn sm danger" data-ct-logout="${esc(l.id)}" data-name="${esc(l.registry)}">Delete</button></div></td></tr>`;
  return card(
    'Private registries',
    table(['Registry', 'User', ''], data.logins.map(row), 'No logins yet.') +
      (data.privateRegistries
        ? '<p style="margin-top:12px"><button type="button" class="btn" data-ct-login="">Add a login</button></p>'
        : ''),
    data.privateRegistries
      ? 'With a login, this account may also use images from that registry. The password is stored encrypted and is never shown again.'
      : 'Private registries are turned off on this server: these logins are not used.',
  );
}

function loginDialog(ctx, registry) {
  const { ui, data } = ctx;
  const old = data.logins.find((l) => l.registry === registry);
  ui.openModal(
    old ? `Login for ${old.registry}` : 'Add a login',
    'Use an access token that can only read images, when the registry has them.',
    (old ? '' : ui.field('registry', 'Registry, for example registry.example.com')) +
      ui.field('username', 'User name', old?.username || '') +
      ui.field('password', 'Password or token', '', 'password'),
    async (v) => {
      await ctx.call(
        '/registries',
        post({ registry: old?.registry || v.registry, username: v.username, password: v.password }),
      );
      ui.toast('Saved');
      ui.renderSoon(0);
    },
  );
}

// ---- Compose files ---------------------------------------------------------------------------
function composePage(body, ctx) {
  const { ui, esc } = ctx;
  body.innerHTML = `<form id="ct-compose" class="card" style="margin-top:14px"><h2>Import a compose file</h2>
    <p class="small muted">The panel makes one container of its own for each service. It does not run compose: a setting it cannot follow is refused by name. Nothing is made before you have seen the result.</p>
    ${ui.field('compose', 'Compose file (at most 64 KB)', '', 'textarea')}
    <div class="actions"><button type="button" class="btn" id="ct-cancel">Cancel</button> <button class="btn primary">Show the result</button></div></form>
    <div id="ct-plan" aria-live="polite"></div>`;
  const form = body.querySelector('#ct-compose');
  const box = body.querySelector('#ct-plan');
  const text = form.elements.compose;
  text.rows = 18;
  text.classList.add('mono');
  text.spellcheck = false;
  text.oninput = () => (box.innerHTML = ''); // the result below is of the text as it was
  form.querySelector('#ct-cancel').onclick = () => ctx.go();
  const send = async (button, create) => {
    button.disabled = true;
    try {
      return await ctx.call('/compose', post({ compose: text.value, create }));
    } catch (error) {
      if (!create)
        box.innerHTML = `<div class="card" role="alert" style="margin-top:14px"><span class="badge danger">Not possible</span> ${esc(error.message)}</div>`;
      else if (!error.shown) ui.toast(error.message);
      return null;
    } finally {
      button.disabled = false;
    }
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const sent = text.value;
    const plan = await send(form.querySelector('button.primary'), false);
    if (!plan || text.value !== sent) return;
    box.innerHTML = planCard(ctx, plan);
    const make = box.querySelector('#ct-make');
    make.onclick = async () => {
      const made = await send(make, true);
      if (!made) return;
      ui.toast('Saved. The containers are being started');
      ctx.go();
    };
    box.scrollIntoView({ block: 'nearest' });
  };
}

function planCard(ctx, plan) {
  const { esc } = ctx;
  const list = (items) =>
    items.length ? `<ul class="small">${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : '';
  const row = (a, i) =>
    `<tr><td>${i + 1}. <strong>${esc(a.name)}</strong><div class="mono small muted">${esc(a.image)}</div>${list(a.notes)}</td>
      <td class="small">${esc(a.containerPort)}</td><td class="small">${esc(a.memoryMb)} MB, ${esc(a.cpuPct)}% CPU</td>
      <td class="small">${a.env.map((v) => `<div class="mono">${esc(v.name)}${v.secret ? ' <span class="badge">secret</span>' : ` = ${esc(v.value)}`}</div>`).join('') || '<span class="muted" data-i18n>None</span>'}</td>
      <td class="small">${a.volumes.map((v) => `<div class="mono">containers/${esc(a.name)}/${esc(v.folder)} → ${esc(v.path)}</div>`).join('') || '<span class="muted" data-i18n>None</span>'}</td></tr>`;
  return card(
    'What the file becomes',
    list(plan.notes) +
      table(
        ['Container, in start order', 'Port inside', 'Limits', 'Variables', 'Folders to keep'],
        plan.apps.map(row),
        '',
      ) +
      (plan.problem
        ? `<p role="alert" style="margin-top:12px"><span class="badge danger">Not possible</span> ${esc(plan.problem)}</p>`
        : '') +
      `<p style="margin-top:12px"><button type="button" class="btn primary" id="ct-make" ${plan.problem ? 'disabled' : ''}>Create and start</button></p>`,
  );
}

// ---- The form --------------------------------------------------------------------------------
function formPage(body, ctx, edited, ready) {
  const { ui, esc, data } = ctx;
  const own = {
    image: '',
    containerPort: '',
    runAs: 0,
    memoryMb: 256,
    env: [],
    volumes: [{ folder: 'data', path: '' }],
  };
  const start = edited || { cpuPct: Math.min(100, data.limits.cpuPct), ...(ready || own), name: ready?.key || '' };
  const template = ready || data.templates.find((t) => t.key === edited?.template);
  const others = data.apps.filter((a) => a.id !== edited?.id).map((a) => ({ value: a.id, label: a.name }));
  const envRow = (e = { name: '', value: '', secret: false }) =>
    `<tr><td><input name="envName" aria-label="Variable name" value="${esc(e.name)}" placeholder="NAME"></td>
      <td><input name="envValue" aria-label="Value" type="${e.secret ? 'password' : 'text'}" autocomplete="new-password" value="${esc(e.value)}" ${edited && e.secret ? 'placeholder="Saved. Empty keeps it"' : ''}></td>
      <td><label class="small"><input type="checkbox" name="envSecret" ${e.secret ? 'checked' : ''}> Secret</label></td><td><button type="button" class="btn sm" data-ct-drop>Remove</button></td></tr>`;
  const volumeRow = (v = { folder: '', path: '' }) =>
    `<tr><td><input name="volFolder" aria-label="Folder of the account" value="${esc(v.folder)}" placeholder="data"></td><td><input name="volPath" aria-label="Path in the container" value="${esc(v.path)}" placeholder="/var/lib/data"></td><td><button type="button" class="btn sm" data-ct-drop>Remove</button></td></tr>`;
  body.innerHTML = `<form id="ct-form" class="card" style="margin-top:14px"><h2>${edited ? `Change ${esc(edited.name)}` : ready ? `Set up ${esc(ready.name)}` : 'New container'}</h2>
    ${template ? `<p class="small muted">${esc(template.note)}</p>` : ''}
    <div class="grid cols-2">
    ${edited ? '' : ui.field('name', 'Name (small letters, digits and -)', start.name)}
    ${ui.field('image', `Image (from ${[...data.registries, ...(data.privateRegistries ? data.logins.map((l) => l.registry).filter((x) => !data.registries.includes(x)) : [])].join(', ')})`, start.image)}
    ${ui.field('containerPort', 'Port the program listens on', start.containerPort, 'number')}
    ${
      template?.noLogin
        ? ''
        : ui.field('domain', 'Domain', start.domain || '', 'text', false, [
            { value: '', label: 'None: not on the web' },
            ...data.domains.map((d) => ({ value: d, label: d })),
          ])
    }
    ${ui.field('memoryMb', `Memory in MB${template ? ` (at least ${template.minMemoryMb})` : ''}`, start.memoryMb, 'number')}
    ${ui.field('cpuPct', 'CPU in % (100 is one core)', start.cpuPct, 'number')}
    ${ui.field('linkAppId', 'Connect to another app', start.linkAppId || 0, 'text', true, [{ value: 0, label: 'None' }, ...others])}
    ${ui.field('runAs', 'User number in the container (0 unless the image names one)', start.runAs, 'number')}
    </div>
    <p class="small muted">A connected app answers inside the container on 127.0.0.1 and its own port. A domain shows the container instead of its files.</p>
    <h3>Variables</h3><p class="small muted">Settings the program reads when it starts. A secret value is stored encrypted and is never shown again.</p>
    <div class="table-wrap"><table><tbody id="ct-env">${(start.env || []).map(envRow).join('')}</tbody></table></div><button type="button" class="btn sm" id="ct-env-add">Add variable</button>
    <h3 style="margin-top:14px">Folders to keep</h3><p class="small muted">Only these survive a restart or an update. Each is a folder in containers/${edited ? esc(edited.name) : 'the name'} of the home folder.</p>
    <div class="table-wrap"><table><tbody id="ct-vol">${(start.volumes || []).map(volumeRow).join('')}</tbody></table></div><button type="button" class="btn sm" id="ct-vol-add">Add folder</button>
    <div class="actions" style="margin-top:16px"><button type="button" class="btn" id="ct-cancel">Cancel</button> <button class="btn primary">${edited ? 'Save and restart' : 'Create and start'}</button></div></form>`;
  const form = body.querySelector('#ct-form');
  form.onclick = (e) => {
    if (e.target.matches('[data-ct-drop]')) e.target.closest('tr').remove();
  };
  form.onchange = (e) => {
    if (e.target.name === 'envSecret')
      e.target.closest('tr').querySelector('[name=envValue]').type = e.target.checked ? 'password' : 'text';
  };
  const add = (id, html) => form.querySelector(id).insertAdjacentHTML('beforeend', html);
  form.querySelector('#ct-env-add').onclick = () => add('#ct-env', envRow());
  form.querySelector('#ct-vol-add').onclick = () => add('#ct-vol', volumeRow());
  form.querySelector('#ct-cancel').onclick = () => ctx.go();
  form.onsubmit = async (e) => {
    e.preventDefault();
    const text = (name) => form.elements[name]?.value.trim() || '';
    const cells = (id, read) => [...form.querySelectorAll(`${id} tr`)].map(read);
    const cell = (tr, name) => tr.querySelector(`[name=${name}]`);
    const button = form.querySelector('button.primary');
    button.disabled = true;
    try {
      await ctx.call(
        edited ? `/${edited.id}` : '',
        post(
          {
            name: text('name'),
            image: text('image'),
            domain: text('domain'),
            containerPort: Number(text('containerPort')),
            runAs: Number(text('runAs')),
            memoryMb: Number(text('memoryMb')),
            cpuPct: Number(text('cpuPct')),
            linkAppId: Number(text('linkAppId')),
            template: ready?.key || '',
            env: cells('#ct-env', (tr) => ({
              name: cell(tr, 'envName').value.trim(),
              value: cell(tr, 'envValue').value,
              secret: cell(tr, 'envSecret').checked,
            })).filter((v) => v.name || v.value),
            volumes: cells('#ct-vol', (tr) => ({
              folder: cell(tr, 'volFolder').value.trim(),
              path: cell(tr, 'volPath').value.trim(),
            })).filter((v) => v.folder && v.path),
          },
          edited ? 'PUT' : 'POST',
        ),
      );
      ui.toast('Saved. The container is being started');
      ctx.go();
    } catch (error) {
      if (!error.shown) ui.toast(error.message);
      button.disabled = false;
    }
  };
}

// ---- The server (administrator) --------------------------------------------------------------
async function serverCard(box, ctx) {
  const { ui, esc } = ctx;
  const s = await ui.api('/api/server/containers');
  const busy = ['queued', 'running'].includes(s.install?.status);
  const on = s.enabled && s.engine?.installed !== false; // a server that was installed again lost Podman
  const number = (p, key, label) =>
    `<td><input type="number" min="0" required data-package="${esc(p.id)}" data-key="${key}" aria-label="${label} for ${esc(p.name)}" value="${esc(p[key])}" style="width:110px"></td>`;
  const state = on
    ? `On, Podman ${esc(s.engine?.version || '')}. ${esc(s.engine?.memoryAvailableMb ?? '?')} MB of memory is free on the server now.`
    : 'Off. Turning it on installs Podman and its SELinux rules (container-selinux, passt-selinux) from the AlmaLinux repositories.';
  box.innerHTML = `<details class="card" ${on ? '' : 'open'}><summary><strong>Server settings</strong></summary>
    <p class="small">${state}</p>
    ${s.install?.status === 'failed' && !on ? `<p class="small" role="alert"><span class="badge danger">Installation failed</span> ${esc(s.install.error)}</p>` : ''}
    <button type="button" class="btn ${on ? '' : 'primary'}" id="ct-switch" ${busy ? 'disabled' : ''}>${busy ? 'Installing…' : on ? 'Turn off' : 'Turn on'}</button>
    <form id="ct-limits" style="margin-top:14px">${ui.field('registries', 'Registries images may come from', s.registries)}
    <label class="small" style="display:block"><input type="checkbox" name="privateRegistries" ${s.privateRegistries ? 'checked' : ''}> Private registries: an account may store a login for another registry and use its images. You no longer decide where all images come from</label>
    <p class="small muted">The limits count for all containers of one account together; 0 allows none. An account also needs "Containers and AI apps" in its <a href="/features">feature list</a>, where it starts off.</p>
    ${table(
      ['Package', 'Feature list', 'Containers', 'Memory in MB', 'CPU in %'],
      s.packages.map(
        (p) =>
          `<tr><td>${esc(p.name)}</td><td>${p.feature ? '<span class="badge ok">on</span>' : '<span class="badge">off</span>'}</td>${number(p, 'maxApps', 'Containers')}${number(p, 'memoryMb', 'Memory')}${number(p, 'cpuPct', 'CPU')}</tr>`,
      ),
      'No packages.',
    )}<button class="btn primary" style="margin-top:10px">Save</button></form></details>`;
  box.querySelector('#ct-switch').onclick = (e) => {
    const ask = on
      ? 'Turn containers off on this server? Podman stays installed.'
      : 'Install Podman on this server and allow containers? No running service is restarted.';
    if (!confirm(ask)) return;
    act(ctx, e.target, () => ui.api('/api/server/containers', post({ action: on ? 'off' : 'on' })), 'Done', 1500);
  };
  const form = box.querySelector('#ct-limits');
  form.onsubmit = (e) => {
    e.preventDefault();
    const packages = s.packages.map((p) => {
      const value = (key) => Number(form.querySelector(`[data-package="${Number(p.id)}"][data-key="${key}"]`).value);
      return { id: p.id, maxApps: value('maxApps'), memoryMb: value('memoryMb'), cpuPct: value('cpuPct') };
    });
    const body = {
      registries: form.elements.registries.value,
      privateRegistries: form.elements.privateRegistries.checked,
      packages,
    };
    act(ctx, form.querySelector('button.primary'), () => ui.api('/api/server/containers', post(body, 'PUT')), 'Saved');
  };
  if (busy) ui.renderSoon(5000);
}
