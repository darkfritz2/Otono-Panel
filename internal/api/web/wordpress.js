// WordPress (docs/APPS.md): the WordPress sites of an account and everything the panel does to one.
// Loaded by pages-extra.js on first use. Names, versions and addresses come from the customer's
// sites, so every value is escaped and a link needs an http(s) address.

const post = (body) => ({ method: 'POST', body: JSON.stringify(body) });
const button = (esc, label, data, cls = '') =>
  `<button type="button" class="btn sm ${cls}" ${Object.entries(data)
    .map(([k, v]) => `data-${k}="${esc(v)}"`)
    .join(' ')}>${esc(label)}</button>`;
const card = (title, body, actions = '') =>
  `<div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px"><h2>${title}</h2><div>${actions}</div></div>${body}</div>`;
// buttons: a row of buttons that wraps with space between the lines.
const buttons = (list) => `<div style="display:flex;gap:6px;flex-wrap:wrap">${list.filter(Boolean).join('')}</div>`;
const table = (cols, rows, empty) =>
  `<div class="table-wrap"><table><thead><tr>${cols.map((c) => `<th>${c}</th>`).join('')}</tr></thead><tbody>${rows.join('') || `<tr><td colspan="${cols.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;
const isWeb = (url) => /^https?:\/\//i.test(url);
const link = (esc, url) =>
  isWeb(url) ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a>` : esc(url);
const pill = (cls, text) => `<span class="badge ${cls}">${text}</span>`;
const updatesOf = (info) =>
  (info.coreUpdate ? 1 : 0) + info.plugins.filter((p) => p.update).length + info.themes.filter((t) => t.update).length;

export async function wordpress(content, ui) {
  const params = new URLSearchParams(location.search);
  const isAccount = ui.state.user.role === 'account';
  const ctx = { ui, esc: ui.esc, isAccount, accountId: 0, accounts: [] };
  if (!isAccount) {
    ctx.accounts = [...(await ui.api('/api/accounts')).items].sort((a, b) => a.domain.localeCompare(b.domain));
    if (!ctx.accounts.length) {
      content.innerHTML = ui.head('WordPress', 'No accounts.');
      return;
    }
    const wanted = Number(params.get('account') || ui.state.appsAccount);
    ctx.accountId = ctx.accounts.some((a) => a.id === wanted) ? wanted : ctx.accounts[0].id;
    ui.state.appsAccount = ctx.accountId;
  }
  // call: one request of this page, with the account an administrator works on.
  ctx.call = (path, options) =>
    ui.api(
      isAccount
        ? `/api/account${path}`
        : `/api/admin${path}${path.includes('?') ? '&' : '?'}accountId=${ctx.accountId}`,
      options,
    );
  ctx.go = (site) => {
    const query = new URLSearchParams();
    if (!isAccount) query.set('account', ctx.accountId);
    if (site) query.set('site', site);
    history.pushState(null, '', `/wordpress${String(query) ? `?${query}` : ''}`);
    ui.renderPage();
  };
  ctx.list = await ctx.call('/wordpress/sites');
  const site = ctx.list.items.find((s) => String(s.id) === params.get('site'));
  return site ? sitePage(content, ctx, site) : listPage(content, ctx);
}

// openAdmin signs in to wp-admin in a new tab. The secret goes there in a form, never in an
// address. The tab is opened before the request, or the browser would block it.
async function openAdmin(ctx, siteId, userId) {
  const tab = window.open('about:blank', '_blank');
  if (!tab) {
    ctx.ui.toast('Your browser blocked the new tab: allow pop-ups for the panel');
    return;
  }
  tab.opener = null; // the site must not reach the panel's tab
  try {
    tab.document.body.textContent = 'Signing in to WordPress…';
    const { url, token } = await ctx.call(`/wordpress/sites/${Number(siteId)}/login`, post({ userId: Number(userId) }));
    if (!isWeb(url)) throw new Error('The site has no usable address');
    const form = tab.document.createElement('form');
    const input = tab.document.createElement('input');
    form.method = 'post';
    form.action = url;
    form.rel = 'noreferrer';
    input.type = 'hidden';
    input.name = 'token';
    input.value = token;
    form.append(input);
    tab.document.body.append(form);
    form.submit();
  } catch (error) {
    tab.close();
    if (!error.shown) ctx.ui.toast(error.message);
  }
}

// signIn: as the only administrator, or as the one the user picks.
function signIn(ctx, siteId, admins) {
  if (admins.length === 1) return openAdmin(ctx, siteId, admins[0].id);
  if (!admins.length) return ctx.ui.toast('This site has no administrator');
  return ctx.ui.openModal(
    'Log in to wp-admin',
    'The link works once, for one minute.',
    ctx.ui.field(
      'userId',
      'Administrator',
      admins[0].id,
      'text',
      true,
      admins.map((a) => ({ value: a.id, label: a.login })),
    ),
    (v) => openAdmin(ctx, siteId, v.userId),
    'Log in',
  );
}

// run: do one thing, say so, draw the page again. Answers whether it worked.
async function run(ctx, el, work, done) {
  el.disabled = true;
  try {
    await work();
    ctx.ui.toast(done);
    ctx.ui.renderPage();
    return true;
  } catch (error) {
    if (!error.shown) ctx.ui.toast(error.message);
    el.disabled = false;
    return false;
  }
}

// ---- The list ------------------------------------------------------------------------------
async function listPage(content, ctx) {
  const { ui, esc, list } = ctx;
  const row = (s) => {
    const open = s.status === 'active';
    return `<tr data-wp-row="${esc(s.id)}"><td><strong data-wp="address">${link(esc, s.url)}</strong><div class="mono small muted">${esc(s.path)}</div>${s.lastError ? `<div class="small">${pill('warn', 'Last task')} ${esc(s.lastError)}</div>` : ''}</td>
      <td data-wp="version" class="small">${open ? '<span class="muted" data-i18n>Waiting…</span>' : ui.badge(s.status)}</td><td data-wp="updates"></td><td data-wp="plugins"></td><td data-wp="debug"></td>
      <td>${buttons([
        open && button(esc, 'Log in', { 'wp-login': s.id }),
        open && button(esc, 'Manage', { 'wp-open': s.id }, 'primary'),
        !s.installed && s.status !== 'queued' && button(esc, 'Remove from list', { 'wp-forget': s.id }),
      ])}</td></tr>`;
  };
  const picker = ctx.isAccount
    ? ''
    : `<label class="small">Account <input id="wp-account-q" placeholder="Search domain" aria-label="Search domain" style="width:180px"> <select id="wp-account" aria-label="Account">${ctx.accounts.map((a) => `<option value="${esc(a.id)}" ${a.id === ctx.accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`;
  content.innerHTML =
    ui.head(
      'WordPress',
      'Log in, update and look after your WordPress sites.',
      '<button class="btn" id="wp-scan">Find sites</button> <button class="btn primary" id="wp-install">Install WordPress</button>',
    ) +
    `<div id="wp-tools"></div><div class="card">${picker}${table(
      ['Site', 'Version', 'Updates', 'Plugins', 'Debug mode', ''],
      list.items.map(row),
      'No WordPress sites on the list. "Find sites" looks for ones that are already there.',
    )}</div><div id="wp-found"></div>`;

  if (!ctx.isAccount) {
    const pick = (v) => {
      ctx.accountId = Number(v);
      ctx.go();
    };
    document.getElementById('wp-account').onchange = (e) => pick(e.target.value);
    ui.selectSearch('wp-account-q', 'wp-account', pick);
    toolsNotice(ctx);
  }
  const infos = {};
  content.querySelectorAll('[data-wp-open]').forEach((b) => (b.onclick = () => ctx.go(b.dataset.wpOpen)));
  content.querySelectorAll('[data-wp-login]').forEach((b) => {
    b.disabled = true; // until the administrators are known
    b.onclick = () => signIn(ctx, b.dataset.wpLogin, infos[b.dataset.wpLogin].admins);
  });
  content.querySelectorAll('[data-wp-forget]').forEach(
    (b) =>
      (b.onclick = () => {
        if (!confirm('Take this site off the list? Its files and database stay as they are.')) return;
        const off = () => ctx.call(`/wordpress/sites/${b.dataset.wpForget}`, { method: 'DELETE' });
        run(ctx, b, off, 'Removed from the list');
      }),
  );
  document.getElementById('wp-install').onclick = () => installModal(ctx);
  document.getElementById('wp-scan').onclick = (e) => scan(ctx, e.target);

  // One site after the other: each starts its WordPress, and they share the account's limits.
  for (const s of list.items.filter((x) => x.status === 'active')) {
    const el = content.querySelector(`[data-wp-row="${Number(s.id)}"]`);
    if (!el?.isConnected) return; // the user went to another page
    const cell = (name, markup) => (el.querySelector(`[data-wp="${name}"]`).innerHTML = markup);
    cell('version', '<span class="muted">Checking…</span>');
    try {
      const { info, maintenance } = await ctx.call(`/wordpress/sites/${s.id}`);
      infos[s.id] = info;
      const n = updatesOf(info);
      cell(
        'version',
        `${esc(info.version)}${info.multisite ? ` ${pill('', 'network')}` : ''}${maintenance ? ` ${pill('warn', 'maintenance')}` : ''}`,
      );
      cell('address', link(esc, info.home || s.url)); // the site's own: the panel does not know a later https
      cell('updates', n ? pill('warn', esc(n)) : pill('ok', 'up to date'));
      cell('plugins', esc(info.plugins.length));
      cell('debug', info.debug ? pill('warn', 'on') : 'off');
      el.querySelector('[data-wp-login]').disabled = info.multisite;
    } catch (error) {
      if (error.shown) return;
      cell('version', `${pill('danger', 'no answer')} ${esc(error.message)}`);
    }
  }
}

// toolsNotice: an administrator installs WP-CLI, which every function here needs.
async function toolsNotice(ctx) {
  const box = document.getElementById('wp-tools');
  let tools;
  try {
    tools = await ctx.call('/wordpress/tools');
  } catch {
    return; // the server does not answer: the list says so
  }
  if (tools.current || !box.isConnected) return;
  box.innerHTML = card(
    tools.installed ? 'A newer WP-CLI is available' : 'WP-CLI is not installed on this server',
    `<p class="small muted">The panel manages WordPress with WP-CLI. It downloads version ${ctx.esc(tools.version)} from github.com/wp-cli and checks it before use.</p>`,
    '<button class="btn primary" id="wp-tools-install">Install WP-CLI</button>',
  );
  document.getElementById('wp-tools-install').onclick = (e) =>
    run(ctx, e.target, () => ctx.call('/wordpress/tools', post({})), 'WP-CLI installed');
}

function installModal(ctx) {
  const { ui } = ctx;
  ui.openModal(
    'Install WordPress',
    "Installs WordPress in a folder of the account's main domain and makes its database.",
    ui.field('path', 'Folder (public_html is the domain itself)', 'public_html/wp') +
      ui.field('title', 'Site title', 'My site') +
      ui.field('adminUser', 'Administrator name (better not "admin")', '') +
      ui.field('adminPassword', 'Password', '', 'password') +
      ui.field('adminEmail', 'Email', '', 'email'),
    async (v) => {
      await ui.api(ctx.isAccount ? '/api/account/wordpress' : `/api/wordpress?accountId=${ctx.accountId}`, post(v));
      ui.toast('The installation has started');
      ui.renderPage();
    },
    'Install',
  );
}

async function scan(ctx, el) {
  const { ui, esc } = ctx;
  el.disabled = true;
  el.textContent = 'Searching…';
  try {
    const found = await ctx.call('/wordpress/scan', post({}));
    const box = document.getElementById('wp-found');
    if (!box) return;
    const skipped = found.skipped
      ? ` ${esc(found.skipped)} more have spaces or special characters in their folder name; the panel cannot manage those.`
      : '';
    box.innerHTML = card(
      'Found sites',
      `<p class="small muted">WordPress sites in the folders of your domains that are not on the list.${skipped}</p>` +
        table(
          ['Folder', 'Domain', 'Version', ''],
          found.items.map(
            (s) =>
              `<tr><td class="mono small">${esc(s.path)}</td><td>${esc(s.domain)}</td><td>${esc(s.version)}</td><td>${button(esc, 'Add to list', { 'wp-add': s.path })}</td></tr>`,
          ),
          'No other WordPress sites.',
        ),
    );
    box.querySelectorAll('[data-wp-add]').forEach((b) => {
      const add = () => ctx.call('/wordpress/sites', post({ path: b.dataset.wpAdd }));
      b.onclick = () => run(ctx, b, add, 'Added to the list');
    });
  } catch (error) {
    if (!error.shown) ui.toast(error.message);
  } finally {
    el.disabled = false;
    el.textContent = 'Find sites';
  }
}

// ---- One site ------------------------------------------------------------------------------
const CORE_CHOICES = [
  ['off', 'Off'],
  ['minor', 'Security and small updates'],
  ['all', 'All updates'],
];
const STARTED = 'Started. This page shows the result after "Check for updates".';

async function sitePage(content, ctx, site, refresh = false) {
  const { ui, esc } = ctx;
  const title = site.url.replace(/^https?:\/\//, '').replace(/\/$/, '');
  const top = (actions) =>
    ui.head(title, `WordPress in ${site.path}`, `<button class="btn" id="wp-back">All sites</button> ${actions}`);
  content.innerHTML = `${top('')}<div class="card"><p class="muted">Asking the site…</p></div>`;
  const back = document.getElementById('wp-back');
  back.onclick = () => ctx.go();
  const path = `/wordpress/sites/${Number(site.id)}`;
  let data;
  try {
    data = await ctx.call(`${path}${refresh ? '?refresh=1' : ''}`);
  } catch (error) {
    if (error.shown || !back.isConnected) return;
    content.querySelector('.card').innerHTML =
      `<p>${pill('danger', 'no answer')} ${esc(error.message)}</p>${site.lastError ? `<p class="small">Last task: ${esc(site.lastError)}</p>` : ''}
      <p class="small muted">Did this start with a push to this site?</p><button class="btn" id="wp-push-undo">Undo last push</button>`;
    document.getElementById('wp-push-undo').onclick = (e) => undoPush(ctx, e.target, path);
    return;
  }
  if (!back.isConnected) return; // the user went to another page meanwhile
  const { info, maintenance, configWritable, pushedAt } = data;
  const single = !info.multisite;
  const n = updatesOf(info);

  const facts = [
    ['Address', link(esc, info.home || info.siteUrl)],
    ['Title', esc(info.title)],
    [
      'Version',
      `${esc(info.version)} ${info.coreUpdate ? pill('warn', `${esc(info.coreUpdate)} available`) : pill('ok', 'up to date')}`,
    ],
    ['Updates waiting', esc(n)],
  ];
  content.innerHTML = [
    top(
      `<button class="btn" id="wp-refresh">Check for updates</button>${single ? ' <button class="btn primary" id="wp-login">Log in to wp-admin</button>' : ''}`,
    ),
    card(
      'Overview',
      `<div class="table-wrap"><table><tbody>${facts.map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join('')}</tbody></table></div>
      ${site.lastError ? `<p class="small">${pill('warn', 'Last task')} ${esc(site.lastError)}</p>` : ''}
      ${single ? '' : '<p>This is a WordPress network (several sites in one). The panel shows it and updates it; manage the rest in its own network admin.</p>'}`,
      `${info.coreUpdate ? '<button class="btn" id="wp-update-core">Update WordPress</button> ' : ''}${n ? '<button class="btn primary" id="wp-update-all">Update everything</button>' : ''}`,
    ),
    single ? securityCard(ctx, info, configWritable) : '',
    single ? switchesCard(ctx, info, maintenance) : '',
    pluginsCard(ctx, info),
    themesCard(ctx, info),
    single ? adminsCard(ctx, info) : '',
    single
      ? card(
          'Copy this site',
          '<p class="small muted">A test copy stays out of search engines. A clone is a full second site, on any domain or folder of this account. Both get their own database; the original stays as it is.</p>',
          '<button class="btn" id="wp-staging">Make a test copy</button> <button class="btn" id="wp-clone">Clone</button>',
        )
      : '',
    single ? pushCard(ctx, site, pushedAt) : '',
  ].join('');

  const on = (id, fn) => {
    const el = document.getElementById(id);
    if (el) el.onclick = () => fn(el);
  };
  const each = (name, fn) =>
    content.querySelectorAll(`[data-${name}]`).forEach((el) => (el.onclick = () => fn(el, el.dataset)));
  const act = (el, body, done) => run(ctx, el, () => ctx.call(`${path}/action`, post(body)), done);
  const job = (el, body) => run(ctx, el, () => ctx.call(`${path}/extensions`, post(body)), STARTED);
  const apps = `/apps/${Number(site.id)}/wordpress`;
  const update = (el, body) => run(ctx, el, () => ctx.call(`${apps}/update`, post(body)), STARTED);

  on('wp-back', () => ctx.go());
  on('wp-refresh', () => sitePage(content, ctx, site, true));
  on('wp-login', () => signIn(ctx, site.id, info.admins));
  on('wp-update-core', (el) => update(el, { core: true }));
  on('wp-update-all', (el) => update(el, { core: true, plugins: true, themes: true }));
  on('wp-update-plugins', (el) => update(el, { plugins: true }));
  on('wp-update-themes', (el) => update(el, { themes: true }));

  each('wp-do', (el, { wpDo: action, wpName: name, wpLabel: label }) => {
    const questions = {
      'plugin-delete': `Delete ${label}? Its settings and data can go too.`,
      'theme-delete': `Delete the theme ${label}?`,
    };
    if (questions[action] && !confirm(questions[action])) return;
    act(el, { action, name }, 'Done');
  });
  each('wp-update', (el, d) => job(el, { kind: d.wpUpdate, action: 'update', name: d.wpName }));
  each('wp-search', (el, d) => searchModal(ctx, d.wpSearch, info, path));
  each('wp-fix', (el, d) => act(el, { action: d.wpFix, enable: false }, 'Fixed'));
  content.querySelectorAll('[data-wp-switch]').forEach((el) => {
    el.onchange = async () => {
      const enable = el.checked;
      if (!(await act(el, { action: el.dataset.wpSwitch, enable }, 'Saved'))) el.checked = !enable;
    };
  });
  on('wp-auto-save', (el) => {
    // Only what the user changed: an empty value leaves the site's own setting alone.
    const changed = (name, now) => {
      const { value } = document.getElementById(`wp-auto-${name}`);
      return value === now ? '' : value;
    };
    const body = {
      core: changed('core', info.autoCore),
      plugins: changed('plugins', info.autoPlugins),
      themes: changed('themes', info.autoThemes),
    };
    if (!body.core && !body.plugins && !body.themes) return ui.toast('Nothing changed');
    return act(el, { action: 'auto', ...body }, 'Automatic updates saved');
  });
  each('wp-as', (el, d) => openAdmin(ctx, site.id, d.wpAs));
  each('wp-password', (el, d) =>
    ui.openModal(
      `New password for ${d.wpLabel}`,
      'At least 12 characters. It is not shown again, and the user is signed out everywhere.',
      ui.field('password', 'New password', '', 'password') +
        ui.field('again', 'The same password again', '', 'password'),
      async (v) => {
        if (v.password !== v.again) throw new Error('The two passwords differ');
        await ctx.call(
          `${path}/action`,
          post({ action: 'password', userId: Number(d.wpPassword), password: v.password }),
        );
        ui.toast('Password changed');
      },
      'Change password',
    ),
  );
  const copied = async (request) => {
    await request;
    ui.toast('The copy has started; it appears on the list');
    ctx.go();
  };
  on('wp-push', () => pushModal(ctx, site, path));
  on('wp-push-undo', (el) => undoPush(ctx, el, path));
  const ownsDomain = ctx.list.domains.some((d) => d.folder === site.path);
  on('wp-staging', () =>
    ui.openModal(
      'Make a test copy',
      'Files and database are copied. Search engines are told to stay away.',
      ui.field(
        'path',
        'Folder of the copy (empty or new)',
        ownsDomain ? `${site.path}/staging` : `${site.path}-staging`,
      ),
      (v) => copied(ctx.call(`${apps}/staging`, post(v))),
      'Copy',
    ),
  );
  on('wp-clone', () =>
    ui.openModal(
      'Clone this site',
      'The folder must be empty or new. Without a folder the clone becomes the domain itself, so the folder of that domain must be empty: delete its welcome page (index.html) in the file manager first.',
      ui.field(
        'domain',
        'Domain',
        site.domain,
        'text',
        true,
        ctx.list.domains.map((d) => ({ value: d.domain, label: `${d.domain} (${d.folder})` })),
      ) + ui.field('folder', 'Folder on that domain, such as shop', '', 'text', false),
      (v) => copied(ctx.call(`${path}/clone`, post(v))),
      'Clone',
    ),
  );
}

// liveSites: the sites a copy can be pushed to: the one it was made from, or for a copy from before
// the panel kept that, the others of the account.
function liveSites(ctx, site) {
  const others = ctx.list.items.filter((s) => s.id !== site.id && s.status === 'active');
  const original = ctx.list.items.find((s) => s.id === site.stagingOf);
  return original ? others.filter((s) => s === original) : others;
}

function pushCard(ctx, site, pushedAt) {
  const { esc } = ctx;
  return [
    site.copy && liveSites(ctx, site).length
      ? card(
          'Push to live',
          '<p class="small muted">Puts this copy over the live site. The live site keeps its address, its own wp-config.php and its search engine setting. What is replaced is saved first.</p>',
          '<button class="btn" id="wp-push">Push to live</button>',
        )
      : '',
    pushedAt
      ? card(
          'Undo last push',
          `<p class="small muted">A copy was pushed over this site on ${esc(new Date(pushedAt).toLocaleString())}. Undo puts back what it replaced. Changes made to that since then are lost.</p>`,
          '<button class="btn" id="wp-push-undo">Undo last push</button>',
        )
      : '',
  ].join('');
}

function undoPush(ctx, el, path) {
  if (
    !confirm(
      'Undo the last push? Orders, comments and other changes made to this site since then can be lost. A plugin, theme or WordPress updated since then may need the update again.',
    )
  )
    return;
  run(ctx, el, () => ctx.call(`${path}/push`, post({ what: 'undo' })), 'The undo has started');
}

function pushModal(ctx, site, path) {
  const { ui, esc } = ctx;
  const name = (s) => `${s.url} (${s.path})`;
  const sites = liveSites(ctx, site);
  ui.openModal(
    'Push to live',
    `The copy in ${site.path} goes over the live site. Visitors see a "back soon" page meanwhile.`,
    ui.field(
      'liveId',
      'Live site',
      sites[0].id,
      'text',
      true,
      sites.map((s) => ({ value: s.id, label: name(s) })),
    ) +
      ui.field('what', 'What to push', 'files', 'text', true, [
        { value: 'files', label: 'Files: WordPress, plugins, themes and uploads' },
        { value: 'database', label: 'Database: posts, pages, settings and users' },
        { value: 'both', label: 'Files and database' },
      ]) +
      `<p class="small"><strong>${esc('Database: everything added to the live site since the copy was made is overwritten: orders, comments, posts, users.')}</strong></p>
      <p class="small">${esc('Files: plugins and themes that the copy does not have are deleted from the live site. Its uploads stay. Folders that are not part of WordPress are left alone.')}</p>`,
    async (v) => {
      const live = sites.find((s) => String(s.id) === v.liveId);
      const lost = [
        v.what !== 'database' &&
          'Its WordPress, plugins and themes become those of the copy, also when they are older.',
        v.what !== 'files' && 'Orders, comments and posts added there since the copy was made will be overwritten.',
        'An earlier push to it can no longer be undone.',
      ];
      if (!confirm([`Push to ${name(live)}?`, ...lost.filter(Boolean)].join('\n\n')))
        throw new Error('Nothing was pushed');
      await ctx.call(`${path}/push`, post({ liveId: live.id, what: v.what }));
      ui.toast('The push has started. The result is on the page of the live site.');
    },
    'Push to live',
  );
}

// Each check: is it fine, what it says, and the action that fixes it.
function securityCard({ esc }, info, configWritable) {
  const named = info.admins.some((a) => a.login.toLowerCase() === 'admin');
  const https = /^https:\/\//i.test(info.siteUrl);
  const waiting = updatesOf(info) > 0;
  const checks = [
    [!waiting, waiting ? 'Updates are waiting. Most break-ins use old plugins.' : 'Everything is up to date.'],
    [
      !info.fileEditor,
      info.fileEditor
        ? 'wp-admin can edit program files. Someone who gets in could plant code there.'
        : 'Program files cannot be edited in wp-admin.',
      'file-editor',
    ],
    [
      !named,
      named
        ? 'An administrator is called "admin", the first name attackers try. Add another administrator in wp-admin and delete this one.'
        : 'No administrator is called "admin".',
    ],
    [
      !configWritable,
      configWritable ? 'Others than you may change wp-config.php.' : 'Only you may change wp-config.php.',
      'config-mode',
    ],
    [
      !info.debugDisplay,
      info.debugDisplay ? 'Visitors see error messages (debug mode).' : 'Visitors see no error messages.',
      'debug',
    ],
    [
      https,
      https
        ? 'The site uses https.'
        : 'The site uses http, so passwords travel unprotected. Issue a certificate, then change the address in wp-admin, Settings, General.',
    ],
  ];
  return card(
    'Security check',
    table(
      ['', 'Finding', ''],
      checks.map(
        ([ok, text, fix]) =>
          `<tr><td>${ok ? pill('ok', 'good') : pill('warn', 'check')}</td><td data-i18n>${esc(text)}</td><td>${!ok && fix ? button(esc, 'Fix', { 'wp-fix': fix }) : ''}</td></tr>`,
      ),
      '',
    ),
  );
}

function switchesCard({ esc }, info, maintenance) {
  const toggle = (name, on, label, text) =>
    `<p style="display:flex;gap:12px;align-items:flex-start"><label class="switch"><input type="checkbox" data-wp-switch="${name}" aria-label="${label}" ${on ? 'checked' : ''}><span></span></label><span><strong>${label}</strong><br><span class="small muted">${text}</span></span></p>`;
  const select = (name, label, now, choices) =>
    `<div class="field"><label for="wp-auto-${name}">${label}</label><select id="wp-auto-${name}">${choices.map(([v, l]) => `<option value="${v}" ${v === now ? 'selected' : ''}>${l}</option>`).join('')}</select></div>`;
  const some = (now) => [['off', 'Off'], ...(now === 'some' ? [['some', 'Some of them']] : []), ['all', 'On']];
  const log = info.debug && info.debugLog ? ` File: <span class="mono">${esc(info.debugLog)}</span>` : '';
  return card(
    'Settings',
    toggle(
      'maintenance',
      maintenance,
      'Maintenance mode',
      'Visitors see a short "back soon" page. You can still sign in to wp-admin.',
    ) +
      toggle(
        'debug',
        info.debug,
        'Debug mode',
        info.debugDisplay
          ? 'Errors are shown to visitors. Switch this off and on again: then they go to a file.'
          : `WordPress writes errors to a file; visitors do not see them.${log}`,
      ) +
      toggle(
        'file-editor',
        info.fileEditor,
        'File editor in wp-admin',
        'Lets administrators change program files of plugins and themes. Safer off.',
      ) +
      `<h3 style="margin-top:14px">Automatic updates</h3>
      ${info.autoBlocked ? `<p class="small">${pill('warn', 'blocked')} wp-config.php turns every automatic update off (${esc(info.autoBlocked)}).</p>` : ''}
      ${info.cronOff ? `<p class="small">${pill('warn', 'note')} The site's own timer is off (DISABLE_WP_CRON). Automatic updates run only if a cron job opens wp-cron.php.</p>` : ''}
      <div class="grid cols-3">${select('core', 'WordPress', info.autoCore, CORE_CHOICES)}${select('plugins', 'Plugins', info.autoPlugins, some(info.autoPlugins))}${select('themes', 'Themes', info.autoThemes, some(info.autoThemes))}</div>
      <button class="btn" id="wp-auto-save">Save automatic updates</button>`,
  );
}

const UNMANAGED = '<span class="small muted">unusual folder name: manage it in wp-admin</span>';
const versionCell = (esc, x) => `${esc(x.version)}${x.update ? ` ${pill('warn', `${esc(x.update)} available`)}` : ''}`;

function pluginsCard({ esc }, info) {
  const rows = info.plugins.map((p) => {
    const data = { 'wp-name': p.slug, 'wp-label': p.name };
    const notes = [
      p.requires.length ? `Needs ${p.requires.join(', ')}` : '',
      p.requiredBy.length ? `Needed by ${p.requiredBy.join(', ')}` : '',
    ].filter(Boolean);
    const actions = [p.update ? button(esc, 'Update', { 'wp-update': 'plugin', ...data }) : ''];
    if (!info.multisite) {
      actions.push(
        button(esc, p.active ? 'Switch off' : 'Switch on', { 'wp-do': p.active ? 'plugin-off' : 'plugin-on', ...data }),
      );
      if (!p.active) actions.push(button(esc, 'Delete', { 'wp-do': 'plugin-delete', ...data }, 'danger'));
    }
    return `<tr><td><strong>${esc(p.name)}</strong>${notes.map((t) => `<div class="small muted">${esc(t)}</div>`).join('')}</td><td>${versionCell(esc, p)}</td><td data-i18n>${p.active ? pill('ok', 'on') : 'off'}</td><td>${p.manageable ? buttons(actions) : UNMANAGED}</td></tr>`;
  });
  return card(
    `Plugins (${esc(info.plugins.length)})`,
    table(['Plugin', 'Version', 'Status', ''], rows, 'No plugins.'),
    `${info.plugins.some((p) => p.update) ? '<button class="btn" id="wp-update-plugins">Update all plugins</button> ' : ''}${info.multisite ? '' : '<button class="btn" data-wp-search="plugin">Add plugin</button>'}`,
  );
}

function themesCard({ esc }, info) {
  const rows = info.themes.map((t) => {
    const data = { 'wp-name': t.slug, 'wp-label': t.name };
    const actions = [t.update ? button(esc, 'Update', { 'wp-update': 'theme', ...data }) : ''];
    if (!info.multisite && !t.active) {
      actions.push(button(esc, 'Use', { 'wp-do': 'theme-on', ...data }));
      if (!t.parent) actions.push(button(esc, 'Delete', { 'wp-do': 'theme-delete', ...data }, 'danger'));
    }
    return `<tr><td><strong>${esc(t.name)}</strong>${t.parent ? '<div class="small muted" data-i18n>The theme in use is built on this one</div>' : ''}</td><td>${versionCell(esc, t)}</td><td>${t.active ? pill('ok', 'in use') : ''}</td><td>${t.manageable ? buttons(actions) : UNMANAGED}</td></tr>`;
  });
  return card(
    `Themes (${esc(info.themes.length)})`,
    table(['Theme', 'Version', 'Status', ''], rows, 'No themes.'),
    `${info.themes.some((t) => t.update) ? '<button class="btn" id="wp-update-themes">Update all themes</button> ' : ''}${info.multisite ? '' : '<button class="btn" data-wp-search="theme">Add theme</button>'}`,
  );
}

function adminsCard({ esc }, info) {
  return card(
    'Administrators',
    table(
      ['Name', 'Email', ''],
      info.admins.map(
        (a) =>
          `<tr><td><strong>${esc(a.login)}</strong><div class="small muted">${esc(a.name)}</div></td><td>${esc(a.email)}</td><td>${buttons([button(esc, 'Log in', { 'wp-as': a.id }), button(esc, 'New password', { 'wp-password': a.id, 'wp-label': a.login })])}</td></tr>`,
      ),
      'No administrators.',
    ),
  );
}

// searchModal looks in the wordpress.org directory. Enter searches; the buttons install.
function searchModal(ctx, kind, info, path) {
  const { ui, esc } = ctx;
  const plugin = kind === 'plugin';
  const have = new Set((plugin ? info.plugins : info.themes).map((x) => x.slug));
  ui.openModal(
    plugin ? 'Add a plugin' : 'Add a theme',
    'From the official directory on wordpress.org.',
    `${ui.field('q', 'Name or what it should do', '')}<label class="small"><input type="checkbox" name="enable"> ${plugin ? 'Switch it on after the install' : 'Use it at once'}</label><div id="wp-results" style="max-height:50vh;overflow:auto;margin-top:10px"></div>`,
    null, // the form is handled below: searching must not close it
    'Search',
  );
  const form = document.getElementById('modal-form');
  const results = document.getElementById('wp-results');
  const line = (x) => {
    const stars = x.ratings ? `${esc((x.rating / 20).toFixed(1))} of 5 stars` : 'No ratings';
    const php = x.requiresPhp ? ` · needs PHP ${esc(x.requiresPhp)}` : '';
    const action = have.has(x.slug)
      ? pill('ok', 'installed')
      : button(esc, 'Install', { 'wp-install': x.slug }, 'primary');
    return `<tr><td><strong>${esc(x.name)}</strong> <span class="small muted">${esc(x.version)}</span><div class="small">${esc(x.description)}</div><div class="small muted">${stars}${php}</div></td><td class="small">${x.installs ? `${esc(x.installs.toLocaleString())}+ sites` : ''}</td><td>${action}</td></tr>`;
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const submit = form.querySelector('button[type=submit]');
    submit.disabled = true;
    results.innerHTML = '<p class="muted">Searching…</p>';
    try {
      const q = encodeURIComponent(form.elements.q.value.trim());
      const { items } = await ctx.call(`/wordpress/search?kind=${kind}&q=${q}`);
      results.innerHTML = table(['Name', 'Used by', ''], items.map(line), 'Nothing found.');
      results.querySelectorAll('[data-wp-install]').forEach((b) => {
        b.onclick = async () => {
          const body = { kind, action: 'install', name: b.dataset.wpInstall, enable: form.elements.enable.checked };
          if (await run(ctx, b, () => ctx.call(`${path}/extensions`, post(body)), STARTED))
            form.querySelector('#cancel')?.click();
        };
      });
    } catch (error) {
      results.innerHTML = `<p>${esc(error.message)}</p>`;
    } finally {
      submit.disabled = false;
    }
  };
}
