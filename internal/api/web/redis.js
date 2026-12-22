// Redis per account (docs/REDIS.md): an account turns its own Redis on or off and reads how an
// app connects to it; the administrator installs the server program. Values go through esc().

const send = (body) => ({ method: 'POST', body: JSON.stringify(body) });
const row = 'style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"';
const pill = (cls, text) => `<span class="badge ${cls}">${text}</span>`;

export async function redis(content, ui) {
  const { esc } = ui;
  const isAccount = ui.state.user.role === 'account';
  const title = ui.head('Redis', 'A fast store in memory for the object cache and sessions of an app.');
  const base = isAccount ? '/api/account/redis' : '/api/server/redis';
  const data = await ui.api(base);

  // run: one request; the buttons of the page wait for it.
  const run = async (path, body, done) => {
    const buttons = [...content.querySelectorAll('button')];
    buttons.forEach((b) => (b.disabled = true));
    try {
      const res = await ui.api(path, send(body));
      ui.toast(typeof done === 'function' ? done(res) : done);
      ui.renderSoon(300);
    } catch (error) {
      if (!error.shown) ui.toast(error.message);
      buttons.forEach((b) => (b.disabled = false));
    }
  };

  if (!isAccount) {
    const users = data.users || [];
    content.innerHTML = `${title}<div class="card">
      <p>${
        data.installed
          ? `${pill('ok', 'installed')} ${esc(data.version || data.server)}`
          : `${pill('', 'not installed')} Accounts cannot turn Redis on until the server program is installed.`
      }</p>
      <p class="small muted">Each account gets its own Redis: one process as the account's user, reachable only through a socket
        file that no other account can open, with ${esc(data.limitMb)} MB of memory. Nothing is written to disk and no network port is opened.
        ${users.length} ${users.length === 1 ? 'account uses' : 'accounts use'} it now.</p>
      <p class="small muted">Redis is off for every package until you turn on “Redis (own object cache)” in a feature list.
        On AlmaLinux 10 the program is Valkey, the open continuation of Redis; apps use it the same way.</p>
      ${
        (data.phpWithout || []).length
          ? `<p class="small">PHP without the “redis” extension: ${data.phpWithout.map((v) => esc(v.replace('/', ' '))).join(', ')}.
        Sites on these versions cannot use Redis until it is installed.</p>`
          : ''
      }
      <div ${row}>${data.installed ? '' : '<button type="button" class="btn primary" id="rd-install">Install Redis</button>'}
        ${
          (data.phpWithout || []).length
            ? '<button type="button" class="btn" id="rd-php">Install the PHP extension</button>'
            : ''
        }
        <a class="btn" href="/features">Feature lists</a><a class="btn" href="/settings">Memory limit (Tweak settings, System)</a></div></div>
      ${
        users.length
          ? `<div class="card" style="margin-top:14px"><h3>Accounts with Redis</h3>
        <p class="small muted">The panel turns an account’s Redis off when its feature list loses the feature. You can also turn it off here.</p>
        <div ${row}><input id="rd-user-q" placeholder="Search account" aria-label="Search account" style="max-width:180px">
          <select id="rd-user" aria-label="Account">${users.map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join('')}</select>
          <button type="button" class="btn danger" id="rd-user-off">Turn off</button></div></div>`
          : ''
      }`;
    if (users.length) ui.selectSearch('rd-user-q', 'rd-user', (v) => (document.getElementById('rd-user').value = v));
    document.getElementById('rd-user-off')?.addEventListener('click', () => {
      const user = document.getElementById('rd-user').value;
      if (confirm(`Turn Redis off for ${user}? Its content is deleted.`))
        run('/api/server/redis/disable', { username: user }, 'Redis is off');
    });
    document.getElementById('rd-install')?.addEventListener('click', () => {
      if (confirm('Install the Redis server program from the distribution’s packages? No shared Redis is started.'))
        run('/api/server/redis/install', {}, 'Redis is installed');
    });
    document.getElementById('rd-php')?.addEventListener('click', () => {
      if (
        confirm('Install PHP’s redis extension for the versions listed? PHP restarts for a moment on all their sites.')
      )
        run('/api/server/redis/php', {}, (res) => (res.notes || []).join('; ') || 'Nothing to install');
    });
    return;
  }

  // An account that still has a Redis sees it, also when the program was removed since.
  if (!data.installed && !data.enabled) {
    content.innerHTML = `${title}<div class="card"><p>Redis is not installed on this server yet. Ask your hosting provider to install it.</p></div>`;
    return;
  }
  const state = !data.enabled ? pill('', 'off') : data.active ? pill('ok', 'running') : pill('danger', 'stopped');
  const sock = esc(data.socket);
  content.innerHTML = `${title}<div class="card">
    <p>${state} ${
      data.enabled
        ? `Uses ${esc(data.usedMb)} MB of ${esc(data.memoryMb)} MB. When it is full, the entries not used for the longest time leave.`
        : `Your own Redis with ${esc(data.limitMb)} MB of memory. Only your account can reach it.`
    }</p>
    <div ${row}>${
      data.enabled
        ? '<button type="button" class="btn" id="rd-flush">Empty Redis</button><button type="button" class="btn danger" id="rd-off">Turn off</button>'
        : '<button type="button" class="btn primary" id="rd-on">Turn on</button>'
    }</div></div>
    ${
      data.enabled
        ? `<div class="card" style="margin-top:14px"><h3>Connect an app</h3>
      <p class="small muted">Redis listens on a socket file, not on a network port, and needs no password.</p>
      <p><label class="small" for="rd-sock">Socket</label><br><input id="rd-sock" readonly value="${sock}" style="max-width:420px">
        <button type="button" class="btn sm" id="rd-copy">Copy</button></p>
      <p class="small"><strong>WordPress with the LiteSpeed Cache plugin:</strong> Cache, Object, Method “Redis”, Host <code>${sock}</code>, Port <code>0</code>.</p>
      <p class="small"><strong>WordPress with the Redis Object Cache plugin:</strong> add to wp-config.php, then enable the plugin's object cache:</p>
      <pre class="small" style="overflow:auto">define('WP_REDIS_SCHEME', 'unix');
define('WP_REDIS_PATH', '${sock}');</pre>
      <p class="small"><strong>PHP sessions or your own code:</strong> <code>unix://${sock}</code> (phpredis: <code>$redis->connect('${sock}');</code>).</p>
      ${
        (data.phpWithout || []).length
          ? `<p class="small">${pill('danger', 'missing')} PHP ${data.phpWithout.map(esc).join(', ')}, which your sites use, has no “redis” extension.
        Those sites cannot use Redis: ask your hosting provider to install it, or choose another PHP version.</p>`
          : ''
      }
      <p class="small muted">The content is a cache: it is empty again after a restart of Redis or of the server, and it is not in backups.</p></div>`
        : ''
    }`;
  document.getElementById('rd-on')?.addEventListener('click', () => run(base, { action: 'enable' }, 'Redis is on'));
  document.getElementById('rd-off')?.addEventListener('click', () => {
    if (confirm('Turn Redis off? Its content is deleted, and an app that still points to it must be changed first.'))
      run(base, { action: 'disable' }, 'Redis is off');
  });
  document.getElementById('rd-flush')?.addEventListener('click', () => {
    if (confirm('Empty Redis? Apps fill their cache again; visitors signed in through Redis sessions are signed out.'))
      run(base, { action: 'flush' }, 'Redis is empty');
  });
  document.getElementById('rd-copy')?.addEventListener('click', () =>
    navigator.clipboard.writeText(data.socket).then(
      () => ui.toast('Copied'),
      () => ui.toast('Copy the path from the field'),
    ),
  );
}
