// LiteSpeed Cache (docs/LITESPEED.md): the page cache of each site on a LiteSpeed web stack and the
// LiteSpeed Cache plugin of its WordPress sites. Administrators see every site of the chosen server,
// account users their own. Domains, paths and versions go through esc().

const PLUGIN = 'litespeed-cache';
const SHOWN = 50; // rows on the page; "Show more" adds as many again
const send = (method, body) => ({ method, body: JSON.stringify(body) });
const row = 'style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"';
const pill = (cls, text) => `<span class="badge ${cls}">${text}</span>`;
const sizeText = (n) => {
  if (n === null || n === undefined) return 'unknown';
  if (n < 1048576) return `${Math.round(n / 1024)} KB`;
  return n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(1)} GB`;
};
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

export async function lscache(content, ui) {
  const { esc } = ui;
  const isAccount = ui.state.user.role === 'account';
  const base = isAccount ? '/api/account/lscache' : '/api/server/lscache';
  const title = ui.head('LiteSpeed Cache', 'Keeps finished pages and sends them without starting PHP.');
  const data = await ui.api(base);
  if (!data.available) {
    content.innerHTML = `${title}<div class="card"><p>${esc(data.reason)}</p><p class="small muted">${esc(data.instead)}</p>
      <div ${row}>${data.stack === 'nginx_apache' ? '<a class="btn" href="/accounts">Accounts</a>' : ''}<a class="btn" href="/serverconfig">Server configuration</a></div></div>`;
    return;
  }
  const sites = data.sites;
  const picked = new Set(); // site ids; kept while the list is searched
  const plugins = {}; // WordPress site id to its plugin: {active, version}, {missing} or {error}
  let limit = SHOWN;
  let search = '';

  content.innerHTML = `<div id="lc-page">${title}${data.statusError ? `<div class="alert">${esc(data.statusError)}</div>` : ''}${isAccount ? '' : serverCard(data, esc)}
    <div class="card" style="margin-top:14px"><div ${row}>
      <input id="lc-search" placeholder="Search domain${isAccount ? '' : ' or account'}" aria-label="Search sites" style="max-width:240px">
      <label class="small"><input type="checkbox" id="lc-all"> Choose all shown</label><span class="small muted" id="lc-count" aria-live="polite"></span></div>
      <div ${row.replace('style="', 'style="margin:10px 0;')} id="lc-bulk">
        <button type="button" class="btn sm" data-bulk="on">Turn cache on</button>
        <button type="button" class="btn sm" data-bulk="off">Turn cache off</button>
        <button type="button" class="btn sm" data-bulk="purge">Empty cache</button>
        ${
          data.wordpress
            ? `<button type="button" class="btn sm" data-bulk="plugin-on">Install and activate plugin</button>
        <button type="button" class="btn sm" data-bulk="plugin-off">Turn plugin off</button>`
            : ''
        }</div>
      <div class="table-wrap"><table><thead><tr><th><span class="muted">Choose</span></th><th>Site</th><th>Cache</th><th>Size</th>${data.wordpress ? '<th>WordPress plugin</th>' : ''}<th></th></tr></thead><tbody id="lc-rows"></tbody></table></div>
      <div id="lc-more" style="margin-top:10px"></div>
      <p class="small muted" style="margin-top:10px">LiteSpeed stores a page only when the site asks for it. WordPress does that through the LiteSpeed Cache plugin, so a WordPress site needs both: the cache on and the plugin active.</p></div></div>`;

  const body = document.getElementById('lc-rows');
  const matches = () =>
    sites.filter((s) => !search || s.domain.includes(search) || (!isAccount && s.account.includes(search)));

  const pluginCell = (app) => {
    const p = plugins[app.id];
    let state = '<span class="muted">Waiting…</span>';
    if (p?.error) state = `${pill('warn', 'not readable')} ${esc(p.error)}`;
    else if (p?.missing) state = pill('', 'not installed');
    else if (p) state = `${p.active ? pill('ok', 'active') : pill('', 'installed, off')} ${esc(p.version)}`;
    const button =
      !p || p.error
        ? ''
        : p.active
          ? `<button type="button" class="btn sm" data-plugin-off="${Number(app.id)}">Turn off</button>`
          : `<button type="button" class="btn sm" data-plugin-on="${Number(app.id)}">${p.missing ? 'Install and activate' : 'Activate'}</button>`;
    return `<div class="small mono muted">${esc(app.path)}</div><div ${row}><span class="small">${state}</span>${button}</div>${app.lastError ? `<div class="small">${pill('warn', 'Last task')} ${esc(app.lastError)}</div>` : ''}`;
  };
  const siteRow = (s) => {
    const id = Number(s.id);
    const cache = s.app ? `${pill('', 'off')} <span class="small muted">served by an app</span>` : '';
    return `<tr><td><input type="checkbox" data-pick="${id}" aria-label="Choose ${esc(s.domain)}" ${picked.has(id) ? 'checked' : ''}></td>
      <td><strong>${esc(s.domain)}</strong>${isAccount ? '' : `<div class="small muted">${esc(s.account)}</div>`}</td>
      <td>${cache || pill(s.enabled ? 'ok' : '', s.enabled ? 'on' : 'off')}</td><td class="small">${esc(sizeText(s.size))}</td>
      ${data.wordpress ? `<td>${s.wordpress.map((app) => `<div data-app="${Number(app.id)}" style="margin-bottom:6px">${pluginCell(app)}</div>`).join('') || '<span class="small muted" data-i18n>No WordPress</span>'}</td>` : ''}
      <td><div ${row}>${s.app ? '' : `<button type="button" class="btn sm" data-cache="${id}">Turn cache ${s.enabled ? 'off' : 'on'}</button>`}<button type="button" class="btn sm" data-purge="${id}">Empty cache</button></div></td></tr>`;
  };
  const draw = () => {
    const found = matches();
    body.innerHTML =
      found.slice(0, limit).map(siteRow).join('') ||
      `<tr><td colspan="${data.wordpress ? 6 : 5}" class="muted">${sites.length ? 'No site matches.' : 'No sites.'}</td></tr>`;
    document.getElementById('lc-more').innerHTML =
      found.length > limit
        ? `<button type="button" class="btn sm" id="lc-next">Show more (${found.length - limit} left)</button>`
        : '';
    count();
  };
  const count = () => {
    document.getElementById('lc-count').textContent = `${plural(sites.length, 'site', 'sites')}, ${picked.size} chosen`;
    const shown = matches().slice(0, limit);
    document.getElementById('lc-all').checked = shown.length > 0 && shown.every((s) => picked.has(s.id));
  };

  // run: one request; the buttons of the page wait for it.
  const run = async (path, method, payload, done) => {
    const buttons = [...content.querySelectorAll('button')];
    buttons.forEach((b) => (b.disabled = true));
    try {
      const r = await ui.api(base + path, send(method, payload));
      ui.toast(typeof done === 'function' ? done(r) : done);
      ui.renderSoon(2500); // the work goes on in a job
    } catch (error) {
      if (!error.shown) ui.toast(error.message);
      buttons.forEach((b) => (b.disabled = false));
    }
  };
  const setCache = (list, enabled) => {
    const ids = list.filter((s) => !s.app && s.enabled !== enabled).map((s) => s.id);
    if (!ids.length)
      return ui.toast(`The cache of these sites is already ${enabled ? 'on' : 'off'}, or an app serves them`);
    const names = ids.length === 1 ? list.find((s) => s.id === ids[0]).domain : plural(ids.length, 'site', 'sites');
    if (!enabled && !confirm(`Turn the cache off for ${names}? The stored pages are deleted.`)) return null;
    return run('', 'PATCH', { sites: ids, enabled }, 'Saved. The web server is being updated.');
  };
  const purge = (list) => {
    const names = list.length === 1 ? list[0].domain : plural(list.length, 'site', 'sites');
    if (!confirm(`Empty the cache of ${names}? Pages are stored again as visitors open them.`)) return null;
    return run('/purge', 'POST', { sites: list.map((s) => s.id) }, 'The cache is being emptied');
  };
  const setPlugin = (apps, enable) => {
    if (!apps.length) return ui.toast('No WordPress site to change among the chosen sites');
    const names = plural(apps.length, 'WordPress site', 'WordPress sites');
    const question = enable
      ? `Install the LiteSpeed Cache plugin from wordpress.org and activate it on ${names}?`
      : `Turn the LiteSpeed Cache plugin off on ${names}? It stays installed.`;
    if (!confirm(question)) return null;
    return run('/plugin', 'POST', { apps: apps.map((a) => a.id), enable }, (r) =>
      r.busy?.length
        ? `Queued for ${r.queued}. Skipped, as another task runs there: ${r.busy.join(', ')}`
        : 'The plugin is being changed',
    );
  };
  const appById = (id) => sites.flatMap((s) => s.wordpress).find((a) => a.id === Number(id));
  const siteById = (id) => sites.find((s) => s.id === Number(id));

  // On this page's own element: content stays when the user goes to another page.
  document.getElementById('lc-page').onclick = (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const d = b.dataset;
    if (b.id === 'lc-next') {
      limit += SHOWN;
      draw();
      loadPlugins();
    } else if (b.id === 'lc-empty-all') {
      if (confirm('Empty the cache of every site on this server? Until it fills again, every page starts PHP.'))
        run('/purge', 'POST', { all: true }, 'The cache is being emptied');
    } else if (d.cache) setCache([siteById(d.cache)], !siteById(d.cache).enabled);
    else if (d.purge) purge([siteById(d.purge)]);
    else if (d.pluginOn) setPlugin([appById(d.pluginOn)], true);
    else if (d.pluginOff) setPlugin([appById(d.pluginOff)], false);
    else if (d.bulk) {
      const list = sites.filter((s) => picked.has(s.id));
      const apps = list.flatMap((s) => s.wordpress);
      if (!list.length) ui.toast('Choose sites in the list first');
      else if (d.bulk === 'on' || d.bulk === 'off') setCache(list, d.bulk === 'on');
      else if (d.bulk === 'purge') purge(list);
      else setPlugin(apps, d.bulk === 'plugin-on');
    }
  };
  body.onchange = (e) => {
    const id = Number(e.target.dataset.pick);
    if (!id) return;
    if (e.target.checked) picked.add(id);
    else picked.delete(id);
    count();
  };
  document.getElementById('lc-all').onchange = (e) => {
    for (const s of matches().slice(0, limit)) {
      if (e.target.checked) picked.add(s.id);
      else picked.delete(s.id);
    }
    draw();
  };
  document.getElementById('lc-search').oninput = (e) => {
    search = e.target.value.trim().toLowerCase();
    limit = SHOWN;
    draw();
    loadPlugins();
  };

  // One WordPress after the other, only for the rows on the page: each answer starts that site's
  // WordPress. A search while it runs changes which rows are next.
  let loading = false;
  async function loadPlugins() {
    if (loading || !data.wordpress) return;
    loading = true;
    for (;;) {
      const next = matches()
        .slice(0, limit)
        .flatMap((s) => s.wordpress.map((app) => ({ app, account: s.accountId })))
        .find(({ app }) => !plugins[app.id]);
      if (!next || !body.isConnected) break;
      const id = Number(next.app.id);
      try {
        const { info } = await ui.api(
          isAccount
            ? `/api/account/wordpress/sites/${id}`
            : `/api/admin/wordpress/sites/${id}?accountId=${Number(next.account)}`,
        );
        const p = info.plugins.find((x) => x.slug === PLUGIN);
        plugins[id] = p ? { active: p.active, version: p.version } : { missing: true };
      } catch (error) {
        plugins[id] = { error: error.message };
      }
      const cell = body.querySelector(`[data-app="${id}"]`);
      if (cell) cell.innerHTML = pluginCell(next.app);
    }
    loading = false;
  }
  draw();
  loadPlugins(); // not awaited: the page is usable meanwhile
}

// serverCard: the state of the server's cache module, for administrators.
function serverCard(data, esc) {
  let module = pill('', 'unknown');
  let note =
    'The cache is built into LiteSpeed Enterprise, but the licence must include LSCache. LiteSpeed does not tell the panel: check the licence type under Server configuration.';
  if (data.stack === 'openlitespeed') {
    note = '';
    if (data.moduleOn) module = pill('ok', 'on');
    else if (data.modulePresent !== undefined) {
      module = pill('danger', data.modulePresent ? 'off' : 'not set up');
      note =
        'Turn the module "cache" on in the web server’s WebAdmin console. The panel opens it for its own server only (Server configuration, Web server). Until then sites may not store pages.';
    }
  }
  return `<div class="card"><h2>Server</h2><div class="table-wrap"><table><tbody>
    <tr><th>Web server</th><td>${esc(data.stackLabel)}</td></tr><tr><th>Cache module</th><td>${module}${note ? `<div class="small muted">${esc(note)}</div>` : ''}</td></tr>
    <tr><th>Cache folder</th><td class="mono">${esc(data.root || 'unknown')}</td></tr><tr><th>Size, all sites</th><td>${esc(sizeText(data.size))}</td></tr></tbody></table></div>
    <div style="margin-top:10px"><button type="button" class="btn danger" id="lc-empty-all">Empty the cache of all sites</button></div></div>`;
}
