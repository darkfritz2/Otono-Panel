// The panel UI: one single-page app for administrators (port 2087), hosting accounts (port 2083)
// and resellers. index.html loads this file as a module; otonod embeds it and serves it under
// /assets.
//
// This file holds the shell (sign-in, sidebar, quick-jump, router) and most pages. Newer pages live
// in pages-extra.js and load on first use.
//
// How a page works: renderPage() reads the route from location.pathname (/dns?zone=1) and calls a render function
// with the content element. The render function fetches JSON with api(), writes HTML with template
// strings, then attaches the event handlers. Attach handlers only after the last write to
// content.innerHTML: a later write rebuilds the elements and drops them.
//
// Every value from the server or the user must pass through esc() before it enters HTML. Hosting
// accounts are not trusted, and they choose many of these strings: domains, file names, mail
// addresses, log lines.

import { askCode, lacksFiles, linkedLogins, navAllowed, signInMessages } from './account-access.js';
import { browserLanguage, setLanguage, translate } from './i18n.js';

const app = document.getElementById('app');
const toastEl = document.getElementById('toast');
const modalEl = document.getElementById('modal');

// state: the signed-in user, the CSRF token of this session, the current route and the branding.
// Pages also keep their own choices here (picked account, filters, open tab) so a re-render keeps
// them.
const state = { user: null, csrf: '', route: '', data: {}, brand: {} };

// esc: make a value safe as HTML text and inside a quoted attribute. It does not check URLs: a link
// built from data still needs a known scheme.
const esc = (value) =>
  String(value ?? '').replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );

// badge: a coloured status pill. The class comes from a fixed set; the text is escaped.
const badge = (status) =>
  `<span class="badge ${status === 'active' || status === 'online' ? 'ok' : ['suspended', 'offline', 'critical'].includes(status) ? 'danger' : 'warn'}">${esc(status)}</span>`;

// fmt: a number with thousands separators. The result is never markup.
const fmt = (v) => Number(v || 0).toLocaleString();

// toast: show a short message for 3 seconds. It sets textContent, so the message needs no escaping.
// A warning stays for 10 seconds, also when the page says "Saved" right after it.
function toast(message, warning = '') {
  if (warning) Object.assign(toast, { _warning: warning, _until: Date.now() + 10000 });
  const kept = Date.now() < (toast._until || 0) ? toast._warning : '';
  toastEl.textContent = [message, kept]
    .filter(Boolean)
    .map((text) => translate(String(text)))
    .join('. ');
  toastEl.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(
    () => {
      toastEl.hidden = true;
    },
    kept ? 10000 : 3000,
  );
}

// A button handler that does not catch its own error would otherwise fail without a word.
addEventListener('unhandledrejection', (event) => {
  const reason = event.reason;
  if (reason?.message && !reason.shown) toast(reason.message);
});

// api: call the panel API and return the parsed JSON body. On any failed answer it throws an Error
// that carries the server's message, so a caller can show error.message.
// resellerPath: a reseller works on one customer's account at a time (the picker on its DNS, SSL and
// backup pages); those requests name it. The server checks that the reseller owns it.
const resellerPath = (path) =>
  state.user?.role === 'reseller' && /^\/api\/(dns|certificates|backups|account\/backups)\b/.test(path)
    ? `${path}${path.includes('?') ? '&' : '?'}accountId=${Number(state.resellerAccount?.id) || 0}`
    : path;

// Which server a page is about (docs/REMOTE_NODES.md). serverPages: the pages that show one server
// at a time and the requests that name it (?node=); commonPages: settings that all servers get, or
// one server as its own; panelOnly: pages about the panel's own server. The strip above the page says which one it is.
const serverPages = {
  services: /^\/api\/server\/(services|processes)\b/,
  serverlogs: /^\/api\/server\/logs\b/,
  serverconfig: /^\/api\/server\/(webstack|litespeed|nginx|nginx\/cache\/purge|log-retention|watchdog)(\?|$)/,
  lscache: /^\/api\/server\/lscache\b/,
  phpstack: /^\/api\/php\/stack\b/,
  software: /^\/api\/server\/software\b/,
  mariadb: /^\/api\/server\/mariadb$/,
  dbservers: /^\/api\/server\/mariadb-upgrade\b/,
  advisor: /^\/api\/server\/security-advisor$/,
  waf: /^\/api\/server\/waf\b/,
  redis: /^\/api\/server\/redis\b/,
  firewall: /^\/api\/firewall\b/,
  csf: /^\/api\/firewall\/csf$/,
  queries: /^\/api\/databases\/queries\b/,
  mailqueue: /^\/api\/mail\/queue\b/,
  mailtracking: /^\/api\/mail\/tracking\b/,
  mailfilter: /^\/api\/(mailfilter|mail\/mailscanner|mail\/queue)\b/,
  ipaddresses: /^\/api\/server\/addresses\b/,
  containers: /^\/api\/server\/containers\b/,
};
const commonPages = {
  mailserver: /^\/api\/(mail\/(country-filter|smtp-checks|relay|scanners|mailscanner|tls)|server\/config\/postfix)\b/,
  securitycenter: /^\/api\/security\/(center|host-access)\b/,
  ftp: /^\/api\/ftp\/settings$/,
  php: /^\/api\/php\/(versions|extensions)\b/,
  isolation: /^\/api\/security\/isolation$/,
  crs: /^\/api\/security\/crs\b/,
};
// hostingPages: with a panel's server for the panel only, these leave it out: it has no sites and
// no mailboxes to show.
const hostingPages = [
  'lscache',
  'waf',
  'redis',
  'queries',
  'mailqueue',
  'mailtracking',
  'mailfilter',
  'mailserver',
  'securitycenter',
  'isolation',
  'crs',
  'ftp',
  'php',
  'containers',
];
const panelOnly = ['networking'];
// Delivery tracking and ModSecurity show one server or, with this in state.server, all of them
// together. A request for the server of one row names it itself (node=).
const togetherPages = ['mailtracking', 'waf'];
const ALL_SERVERS = -1;
const serverPath = (path) =>
  state.server &&
  state.user?.role === 'admin' &&
  (serverPages[state.route] || commonPages[state.route])?.test(path) &&
  !/[?&]node=/.test(path)
    ? `${path}${path.includes('?') ? '&' : '?'}node=${state.server === ALL_SERVERS ? 'all' : state.server}`
    : path;

// serverStrip: the server choice above a page, or a line that says which servers it is about.
// Nothing with one server. It is outside #content, which every page draws anew.
async function serverStrip(route) {
  const common = Object.hasOwn(commonPages, route);
  const choice = common || Object.hasOwn(serverPages, route);
  const shown = state.user.role === 'admin' && (choice || panelOnly.includes(route));
  // A failed list is an error of the page: without it the page would be about the wrong server.
  let list = shown
    ? (await api('/api/nodes')).items.filter(
        // A server for DNS only has logs and nothing else that a page here shows. One that was
        // replaced is held back (chosenServer refuses it).
        (n) => n.status !== 'joining' && !n.replacedBy && (n.role !== 'dns' || route === 'serverlogs'),
      )
    : [];
  if (state.route !== route) return; // the user went on meanwhile
  document.getElementById('server-strip')?.remove();
  // A server that was removed must not leave its number behind: the next page would ask for it.
  const everywhere = state.server === ALL_SERVERS && togetherPages.includes(route);
  if (shown && !everywhere && !list.some((n) => n.id === state.server && !n.isLocal)) state.server = 0;
  // Where a save becomes the server's own setting, a choice made on another page does not count.
  if ((common || route === 'serverconfig') && state.serverRoute !== route) state.server = 0;
  const alone = list.some((n) => n.isLocal && n.role === 'panel') && list.length > 1; // the panel's server hosts nothing
  const withoutPanel = alone && hostingPages.includes(route);
  const canAll = togetherPages.includes(route) && list.length - (withoutPanel ? 1 : 0) > 1;
  if (canAll && !state.server && state.serverRoute !== route) state.server = ALL_SERVERS;
  if (!canAll && state.server === ALL_SERVERS) state.server = 0;
  if (withoutPanel) {
    list = list.filter((n) => !n.isLocal);
    if (!common && !state.server) {
      state.server = list[0].id;
      state.serverRoute = '';
    }
  } else if (list.length < 2) return;
  const strip = document.createElement('div');
  strip.id = 'server-strip';
  strip.className = 'content server-strip small'; // content: the page's own side margins
  if (choice) {
    strip.innerHTML = `<label for="server-pick">Server</label><select id="server-pick">${common ? '<option value="0">All servers</option>' : ''}${canAll ? `<option value="${ALL_SERVERS}" ${state.server === ALL_SERVERS ? 'selected' : ''}>All servers</option>` : ''}${list
      .filter((n) => !common || !n.isLocal)
      .map((n) => {
        const id = n.isLocal ? 0 : n.id;
        const note = n.isLocal
          ? n.role === 'panel'
            ? ' (the panel’s own, no sites)'
            : ' (the panel’s own)'
          : n.status === 'online'
            ? ''
            : ` (${n.status})`;
        return `<option value="${id}" ${id === state.server ? 'selected' : ''}>${esc(n.name + note)}</option>`;
      })
      .join('')}</select><span class="muted">${
      common
        ? state.server
          ? route === 'crs'
            ? 'This page changes the chosen server only. Rules turned off here stay off when you change all servers.'
            : 'What you save here is this server’s own setting: a change for all servers then leaves it alone. The Servers page lists such settings.'
          : `Settings for all servers, shown as ${esc(list[0].name)} has them.${
              route === 'mailserver'
                ? `${alone ? ' Postfix and the mail relay are shown as the panel’s server has them.' : ''} MailScanner and mail TLS are one server’s: choose it here to see them for another one.`
                : ''
            }`
        : route === 'serverconfig'
          ? state.server
            ? 'The web server and the watchdog are the chosen server’s. Log retention and NGINX settings saved here are this server’s own.'
            : 'Web servers lists every server for accounts. The clock, log retention, NGINX settings, the skeleton and the configuration files go to all of them. The panel updates, the watchdog and the other cards are about the panel’s own server.'
          : route === 'ipaddresses'
            ? 'The list is the chosen server’s. A move to new addresses is about the panel’s own server.'
            : route === 'containers'
              ? 'Containers are turned on for the chosen server. Registries and limits are the same on every server.'
              : state.server === ALL_SERVERS
                ? 'All servers together. A button in a row changes that row’s server only.'
                : 'This page shows and changes the chosen server.'
    }</span>`;
    strip.querySelector('select').onchange = (event) => {
      state.server = Number(event.target.value);
      state.serverRoute = route;
      modalClose();
      renderPage();
    };
  } else {
    strip.textContent = 'This page is about the panel’s own server.';
  }
  document.getElementById('content')?.before(strip);
}

async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  // Only requests that change something carry the CSRF token. It came with the login or /api/me
  // answer and lives in memory only.
  if (state.csrf && options.method && options.method !== 'GET') headers['X-CSRF-Token'] = state.csrf;
  const res = await fetch(serverPath(resellerPath(path)), { credentials: 'same-origin', ...options, headers });
  let data = null;
  try {
    data = await res.json();
  } catch {}
  if (!res.ok) {
    const error = new Error(data?.error?.message || `Request failed (${res.status})`);
    error.code = data?.error?.code; // for callers that answer one refusal (older_backups)
    // These answers open a screen of their own, so the message is not shown again.
    error.shown = res.status === 401 || error.code === 'password_change_required' || error.code === 'maintenance';
    // The session ended: show the sign-in form. The caller still gets the error below.
    if (res.status === 401) {
      state.user = null;
      renderLogin('Your session expired. Sign in again.');
    }
    if (res.status === 403 && data?.error?.code === 'password_change_required') renderForcedPassword();
    // The database is down: the server shows its recovery or maintenance page instead.
    if (res.status === 503 && data?.error?.code === 'maintenance') location.reload();
    throw error;
  }
  // Saved, but not every server took it (it gets the setting again when it comes back).
  if (data?.otherServers?.length) toast('', `Not on every server: ${data.otherServers.join('; ')}`);
  // A change may have queued a job: the activity panel looks for it.
  if (options.method && options.method !== 'GET' && !path.startsWith('/api/activity')) activity.kick();
  return data;
}

// ---- Activity: progress of queued and running jobs -----------------------------------------
// A panel in the corner lists the jobs the user may follow (GET /api/activity), each with a
// progress bar (a percentage when the job reports one, else a moving bar), its latest step
// and, opened, its whole log. It polls every 2 seconds while a job is queued or running and
// stops when none is; a change made in the panel starts it again.
const activityLabels = {
  'site.apply': 'Apply site settings',
  'backup.create': 'Backup',
  'backup.fetch': 'Fetch backup from destination',
  'backup.restore': 'Restore',
  'backup.upload': 'Upload backup',
  'account.provision': 'Create account',
  'account.terminate': 'Terminate account',
  'account.suspend': 'Suspend account',
  'account.unsuspend': 'Unsuspend account',
  'web.stack': 'Web server switch',
  'node.php': 'Install PHP versions on a new server',
  'wordpress.install': 'Install WordPress',
  'wordpress.update': 'Update WordPress',
  'wordpress.staging': 'Copy WordPress site',
  'wordpress.push': 'Push WordPress copy to live',
  'wordpress.extension': 'WordPress plugin or theme',
  'wordpress.lscache': 'LiteSpeed Cache plugin',
  'lscache.purge': 'Empty LiteSpeed cache',
  'catalog.install': 'Install application',
  'container.deploy': 'Start container',
  'container.install': 'Install Podman',
  'panel.setup': 'Set up this server',
  'server.hosting': 'Install mail, DNS and FTP',
  'node.webmail': 'Install webmail and calendars',
  'migration.restore': 'Restore archive',
  'migration.transfer': 'Transfer from another server',
  'account.transfer': 'Move account to another server',
  'account.transfer.undo': 'Return account to its old server',
  'account.transfer.clean': 'Delete old copy of an account',
  'mail.domain': 'Mail domain',
  'mail.mailbox': 'Mailbox',
  'ssl.issue': 'Issue certificate',
  'ssl.install': 'Install certificate',
  'dns.apply': 'DNS zone',
  'php.configure': 'PHP settings',
  'database.create': 'Create database',
};
const activity = {
  timer: null,
  polling: false,
  seen: new Set(), // jobs this page saw queued or running: only those are shown once ended
  open: new Set(), // jobs whose log is unfolded
  hidden: new Set(), // ended jobs the user closed
  ended: [], // ended jobs on screen, for Close all
  el() {
    let el = document.getElementById('activity');
    if (!el) {
      el = document.createElement('div');
      el.id = 'activity';
      el.className = 'activity';
      el.hidden = true;
      el.setAttribute('aria-live', 'polite');
      document.body.appendChild(el);
      el.addEventListener('click', (e) => {
        const t = e.target.closest('[data-act-toggle],[data-act-close]');
        if (!t) return;
        const id = Number(t.dataset.actToggle || t.dataset.actClose);
        if (t.dataset.actClose === 'ended') this.ended.forEach((x) => this.hidden.add(x));
        else if (t.dataset.actClose) this.hidden.add(id);
        else if (this.open.has(id)) this.open.delete(id);
        else this.open.add(id);
        this.kick();
      });
    }
    return el;
  },
  kick() {
    if (!state.user || !['admin', 'account'].includes(state.user.role)) return;
    clearTimeout(this.timer);
    // A poll in flight re-arms the timer itself: one chain only.
    if (this.polling) this.again = true;
    else this.timer = setTimeout(() => this.poll(), 400);
  },
  // reset: signed out. Nothing of the last user's jobs stays on screen.
  reset() {
    clearTimeout(this.timer);
    this.seen.clear();
    this.open.clear();
    this.hidden.clear();
    this.ended = [];
    document.getElementById('activity')?.remove();
  },
  async poll() {
    if (!state.user) return;
    this.polling = true;
    this.again = false;
    try {
      await this.pollOnce();
    } finally {
      this.polling = false;
    }
  },
  async pollOnce() {
    // A plain fetch: a 401 here must not render the sign-in form a second time.
    const res = await fetch('/api/activity', { credentials: 'same-origin' }).catch(() => null);
    const data = res && res.ok ? await res.json().catch(() => null) : null;
    if (!data || !state.user) return;
    const items = data.items.filter((j) => {
      if (j.status === 'queued' || j.status === 'running') this.seen.add(j.id);
      return this.seen.has(j.id) && !this.hidden.has(j.id);
    });
    const logs = {};
    await Promise.all(
      items
        .filter((j) => this.open.has(j.id))
        .map((j) =>
          fetch(`/api/activity/${j.id}`, { credentials: 'same-origin' })
            .then((r) => (r.ok ? r.json() : null))
            .then((d) => d && (logs[j.id] = d.lines))
            .catch(() => {}),
        ),
    );
    if (!state.user) return;
    this.render(items, logs);
    if (this.again || items.some((j) => j.status === 'queued' || j.status === 'running')) {
      clearTimeout(this.timer);
      this.timer = setTimeout(() => this.poll(), this.again ? 400 : 2000);
    }
  },
  render(items, logs) {
    const el = this.el();
    el.hidden = !items.length;
    if (!items.length) return (el.innerHTML = '');
    const scroll = {};
    el.querySelectorAll('pre[data-act-log]').forEach(
      (p) => (scroll[p.dataset.actLog] = p.scrollTop + p.clientHeight >= p.scrollHeight - 4 ? -1 : p.scrollTop),
    );
    this.ended = items.filter((j) => j.status === 'completed' || j.status === 'failed').map((j) => j.id);
    const closeAll =
      this.ended.length > 1
        ? `<div class="act-all"><button class="btn sm" data-act-close="ended">Close all finished (${this.ended.length})</button></div>`
        : '';
    const rows = items
      .map((j) => {
        const label = activityLabels[j.type] || j.type;
        const ended = j.status === 'completed' || j.status === 'failed';
        const since = new Date(j.startedAt || j.createdAt);
        const secs = Math.max(
          0,
          Math.round(((ended && j.finishedAt ? new Date(j.finishedAt) : new Date()) - since) / 1000),
        );
        const time = secs >= 60 ? `${Math.floor(secs / 60)}m ${secs % 60}s` : `${secs}s`;
        const pct = j.status === 'completed' ? 100 : j.progress;
        const bar =
          pct != null
            ? `<div class="act-bar"><span style="width:${Number(pct)}%"></span></div>`
            : `<div class="act-bar act-indeterminate"><span></span></div>`;
        const shown =
          j.status === 'failed'
            ? '<span class="act-failed">failed</span>'
            : j.status === 'completed'
              ? '<span class="act-done">done</span>'
              : j.status === 'queued'
                ? 'queued'
                : pct != null
                  ? `${Number(pct)}%`
                  : 'running';
        const last = j.status === 'queued' ? j.waiting || '' : (j.last || '').replace(/^\d\d:\d\d:\d\d /, '');
        const log = logs[j.id]
          ? `<pre class="mono small" data-act-log="${j.id}">${esc(logs[j.id].join('\n'))}</pre>${j.error ? `<p class="small act-failed">${esc(j.error)}</p>` : ''}`
          : '';
        return `<div class="act-item"><div class="act-head"><strong>${esc(label)}</strong> <span class="small muted">#${j.id} · ${esc(time)} · ${shown}</span><span class="act-tools"><button class="btn sm" data-act-toggle="${j.id}">${this.open.has(j.id) ? 'Hide log' : 'Log'}</button>${ended ? `<button class="btn sm" data-act-close="${j.id}" aria-label="Close">×</button>` : ''}</span></div>${j.status === 'failed' ? '' : bar}<div class="small muted act-last">${esc(last)}</div>${log}</div>`;
      })
      .join('');
    el.innerHTML = closeAll + rows;
    el.querySelectorAll('pre[data-act-log]').forEach((p) => {
      const was = scroll[p.dataset.actLog];
      p.scrollTop = was === undefined || was === -1 ? p.scrollHeight : was;
    });
  },
};

// modalClose: hide the dialog and remove its markup, which may hold a one-time secret.
function modalClose() {
  modalEl.hidden = true;
  modalEl.innerHTML = '';
}

// modalShownOnce: the dialog shows something that cannot be shown again (a recovery key, one-time codes),
// so only its own button closes it, not a stray click or Escape.
const modalShownOnce = () => !!modalEl.querySelector('[data-shown-once]');

// A click on the backdrop, outside the dialog, closes it. The press must start there too: selecting
// text in a field and letting go over the backdrop is not a click on it.
let modalPressed = null;
modalEl.addEventListener('mousedown', (event) => (modalPressed = event.target));
modalEl.addEventListener('click', (event) => {
  if (event.target === modalEl && modalPressed === modalEl && !modalShownOnce()) modalClose();
});
// Every dialog, however it was built: named for screen readers, focus moved in and given back, and
// closed with Escape.
let modalOpener = null;
new MutationObserver(() => {
  if (modalEl.hidden) {
    if (modalOpener?.isConnected) modalOpener.focus();
    modalOpener = null;
    return;
  }
  const box = modalEl.querySelector('.modal');
  if (!box || box.getAttribute('role')) return;
  box.setAttribute('role', 'dialog');
  box.setAttribute('aria-modal', 'true');
  box.setAttribute('aria-label', box.querySelector('h2')?.textContent || 'Dialog');
  modalOpener ||= document.activeElement;
  if (!box.contains(document.activeElement))
    (box.querySelector('input:not([type=hidden]), select, textarea, button') || box).focus();
}).observe(modalEl, { attributes: true, attributeFilter: ['hidden'], childList: true });
addEventListener('keydown', (event) => {
  // Not from a text box with content: Escape there would throw away what was typed.
  if (event.key !== 'Escape' || modalEl.hidden || event.defaultPrevented || modalShownOnce()) return;
  // CodeMirror keeps its text itself, so an editor always counts as filled.
  if (event.target.closest?.('.CodeMirror') || (event.target.matches?.('textarea') && event.target.value)) return;
  modalClose();
});

// xhrUpload sends one file as a multipart upload and reports its progress to the
// <progress id="upload-progress"> of the open dialog. XMLHttpRequest, not fetch: only it
// reports upload progress. The browser sets the multipart Content-Type with its boundary;
// the CSRF header is added by hand.
function xhrUpload(url, file) {
  const bar = document.getElementById('upload-progress');
  if (bar) bar.hidden = false;
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url);
    xhr.setRequestHeader('X-CSRF-Token', state.csrf);
    xhr.upload.onprogress = (e) => {
      if (bar && e.lengthComputable) bar.value = Math.round((e.loaded / e.total) * 100);
    };
    xhr.onload = () => {
      let data = null;
      try {
        data = JSON.parse(xhr.responseText);
      } catch {}
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
      else reject(new Error(data?.error?.message || `Upload failed (${xhr.status})`));
    };
    xhr.onerror = () => reject(new Error('Upload failed: the connection was lost'));
    const fd = new FormData();
    fd.append('file', file);
    xhr.send(fd);
  });
}

// uploadBackupFile puts a downloaded backup back into the signed-in account's ~/backups
// (made private first: another user of the server could read a file in a 0755 folder).
async function uploadBackupFile(file) {
  if (!/^backup-[A-Za-z0-9._() -]{1,100}\.tar\.gz$/.test(file.name))
    throw new Error('The file name must start with backup- and end with .tar.gz, as downloaded');
  await api('/api/account/files/mkdir', { method: 'POST', body: JSON.stringify({ path: 'backups' }) }).catch(() => {});
  await api('/api/account/files/chmod', { method: 'POST', body: JSON.stringify({ path: 'backups', mode: '0700' }) });
  await xhrUpload('/api/account/files/upload?path=backups', file);
}

// automaticServer is the first choice of a server list: the panel picks one (node_accounts.go).
const automaticServer = (items) =>
  items.length > 1 ? [{ value: '', label: 'Automatic: the server with the most room' }] : [];

// importServer is the choice of a server for imported accounts; nothing to choose with the panel's own only.
const importServer = (nodes, label = 'Server for new accounts') => {
  const open = nodes.items.filter((n) => n.newAccounts);
  return nodes.items.length < 2
    ? ''
    : field('nodeId', label, '', 'text', false, [
        ...automaticServer(nodes.items),
        ...open.map((n) => ({ value: n.id, label: n.name })),
      ]);
};

// restoreUploadedArchive asks where an uploaded account archive goes: over the account of
// the same name (after a confirmation), or into a new account the restore creates.
async function restoreUploadedArchive(archivePath) {
  const [info, packages, nodes] = await Promise.all([
    api('/api/migrations/inspect', { method: 'POST', body: JSON.stringify({ archivePath }) }),
    api('/api/packages'),
    api('/api/nodes?ready=1'),
  ]);
  const ex = info.existingAccount;
  const otono = info.format === 'otono';
  // An Otono backup's databases carry its account's name: it can only go over that account.
  const targets = ex
    ? [{ value: ex.id, label: `Overwrite the account ${ex.domain} (${info.username})` }].concat(
        otono ? [] : [{ value: '', label: 'Create a new account (needs another user name)' }],
      )
    : [{ value: '', label: 'Create the account' }];
  openModal(
    'Restore uploaded backup',
    `Backup of the account ${info.username} (${otono ? 'Otono Panel' : 'cPanel'} format).${ex ? ' An account of that name exists in the panel.' : ' No account of that name exists yet: it is created.'}`,
    field('target', 'Restore into', ex ? ex.id : '', 'text', true, targets) +
      (ex && otono
        ? ''
        : `<p class="small muted">For a new account:</p>` +
          field('domain', 'Domain', ex ? '' : info.domain || '', 'text', false) +
          field('username', 'User name', ex ? '' : info.username, 'text', false) +
          field('email', "Owner email (blank = the archive's contact email)", '', 'email', false) +
          field(
            'packageId',
            'Package',
            packages.items[0]?.id,
            'text',
            false,
            packages.items.map((p) => ({ value: p.id, label: p.name })),
          ) +
          importServer(nodes)),
    async (v) => {
      if (
        v.target &&
        !confirm(
          `Restore over ${ex.domain}?\n\nFiles in the backup replace the same files in its home (other files stay). Databases in the backup replace the account's databases of the same name, and its cron jobs and certificates are replaced too. This cannot be undone.`,
        )
      )
        throw new Error('Not restored'); // keeps the dialog open
      if (!v.target && !v.domain) throw new Error('Enter the domain of the new account');
      const r = await api('/api/migrations/restore', {
        method: 'POST',
        body: JSON.stringify({
          archivePath,
          accountId: v.target ? Number(v.target) : 0,
          domain: v.domain || '',
          email: v.email || '',
          username: v.username || '',
          packageId: v.packageId ? Number(v.packageId) : 0,
          nodeId: v.nodeId ? Number(v.nodeId) : 0,
        }),
      });
      if (r.password) alert('Account created. One-time password:\n\n' + r.password);
      toast('Restore queued: its progress is under Migration');
      navigate('/migrations');
    },
    'Restore',
  );
}

const uploadProgressHtml =
  '<progress id="upload-progress" max="100" value="0" style="width:100%" hidden aria-label="Upload progress"></progress>';

// openModal: show a form dialog. title and subtitle are escaped here. bodyHtml is inserted as it
// is, so the caller builds it with field() and esc(). onSubmit receives the form values as an
// object.
//
// The dialog closes when onSubmit resolves. When onSubmit throws, the message is shown and the
// dialog stays open. A dialog that onSubmit opens itself (to show a one-time secret) stays open:
// only this form's own dialog is closed.
// submitLabel names the action ("Issue", "Upload"); the default is Save.
function openModal(title, subtitle, bodyHtml, onSubmit, submitLabel = 'Save') {
  modalEl.innerHTML = `<div class="modal"><h2>${esc(title)}</h2><p class="sub">${esc(subtitle || '')}</p>
    <form id="modal-form">${bodyHtml}<div class="actions"><button type="button" class="btn" id="cancel">Cancel</button><button type="submit" class="btn primary">${esc(submitLabel)}</button></div></form></div>`;
  modalEl.hidden = false;
  document.getElementById('cancel').onclick = modalClose;
  document.getElementById('modal-form').onsubmit = async (event) => {
    event.preventDefault();
    const button = event.target.querySelector('button[type=submit]');
    button.disabled = true;
    try {
      await onSubmit(Object.fromEntries(new FormData(event.target).entries()));
      if (document.getElementById('modal-form') === event.target) modalClose();
    } catch (error) {
      toast(error.message);
      button.disabled = false;
    }
  };
}

// terminateModal shows what a terminate removes and asks for the domain before it queues one.
async function terminateModal(a, reason) {
  let p;
  try {
    p = await api(`/api/accounts/${a.id}/terminate-preview`);
  } catch (error) {
    toast(error.message);
    return;
  }
  const c = p.counts;
  const rows = [
    ['Linux user and home', `${p.username}, ${p.homeDir} (${p.diskUsedMb} MB)`],
    ['Sites', c.sites],
    ['DNS zones', c.dnsZones],
    ['Mail domains', c.mailDomains],
    ['Mailboxes', c.mailboxes],
    ['Forwarders', c.forwarders],
    ['Databases', c.databases],
    ['FTP logins', c.ftpAccounts],
    ['Applications', c.apps],
  ];
  openModal(
    `Terminate ${p.domain}`,
    'Everything below is deleted, except what you choose to keep. This cannot be undone.',
    `<div class="table-wrap"><table><tbody>${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('')}</tbody></table></div>
    <label class="small" style="display:block"><input type="checkbox" name="backupFirst"> Back up first; nothing is deleted if the backup fails</label>
    ${
      state.user.role === 'admin'
        ? `<label class="small" style="display:block"><input type="checkbox" name="keepDns"> Keep the DNS zones (they stay without an account; a new account for the domain takes its zone over)</label>
    <label class="small" style="display:block"><input type="checkbox" name="keepHome"> Keep the home folder, as root, in ${esc(p.homeDir.replace(/\/[^/]*$/, ''))}/.otono-kept</label>`
        : ''
    }
    <p class="small">${c.backups ? `${esc(c.backups)} backup(s) stay until retention removes them. Backups in the home are deleted.` : 'No backup outside the home exists: nothing can be restored afterwards.'}</p>
    ${field('confirm', `Type ${p.domain} to confirm`)}`,
    async () => {
      await api(`/api/accounts/${a.id}/action`, {
        method: 'POST',
        body: JSON.stringify({
          action: 'terminate',
          reason,
          ...Object.fromEntries(['backupFirst', 'keepDns', 'keepHome'].map((k) => [k, !!form[k]?.checked])),
        }),
      });
      toast('Terminate queued');
      renderPage();
    },
    'Terminate',
  );
  const form = document.getElementById('modal-form');
  const button = form.querySelector('button[type=submit]');
  button.className = 'btn danger';
  button.disabled = true;
  form.confirm.oninput = () => {
    button.disabled = form.confirm.value.trim().toLowerCase() !== p.domain.toLowerCase();
  };
}

// restoreByDate: pick a backup by its date, browse its home folder, tick files, folders and
// databases, and restore only those (POST /api/account/backups/{id}/restore with a body).
function restoreByDate(backups) {
  let chosen = new Set();
  let databases = new Set();
  let dir = '';
  const when = (b) => new Date(b.createdAt).toLocaleString();
  openModal(
    'Restore by date',
    'Choose the date, then the files, folders and databases to put back. Chosen files replace your current ones; files added since stay. A chosen database goes back to the state of that date.',
    `<div class="field"><label>Backup of</label><select name="backup">${backups.map((b) => `<option value="${esc(b.id)}">${esc(when(b))}</option>`).join('')}</select></div><div id="rbd-browser"><p class="muted">Loading…</p></div><p class="small" id="rbd-count"></p>`,
    async () => {
      const id = document.getElementById('modal-form').backup.value;
      if (!chosen.size && !databases.size) throw new Error('Tick at least one file, folder or database');
      await api(`/api/account/backups/${encodeURIComponent(id)}/restore`, {
        method: 'POST',
        body: JSON.stringify({ paths: [...chosen], databases: [...databases] }),
      });
      toast('Restore queued');
      renderPage();
    },
    'Restore chosen',
  );
  const form = document.getElementById('modal-form');
  const box = document.getElementById('rbd-browser');
  const count = () => {
    document.getElementById('rbd-count').textContent =
      `${chosen.size} file(s) or folder(s), ${databases.size} database(s) chosen`;
  };
  const load = async () => {
    box.innerHTML = '<p class="muted">Loading…</p>';
    let data;
    try {
      data = await api(
        `/api/account/backups/${encodeURIComponent(form.backup.value)}/browse?dir=${encodeURIComponent(dir)}`,
      );
    } catch (error) {
      box.innerHTML = `<p class="muted">${esc(error.message)}</p>`;
      return;
    }
    const parts = dir ? dir.split('/') : [];
    const crumbs = [`<a href="#" data-rbd-dir="">home</a>`]
      .concat(parts.map((p, i) => `<a href="#" data-rbd-dir="${esc(parts.slice(0, i + 1).join('/'))}">${esc(p)}</a>`))
      .join(' / ');
    const rows = data.items
      .map((it) => {
        const path = dir ? `${dir}/${it.name}` : it.name;
        const name = it.type === 'dir' ? `<a href="#" data-rbd-dir="${esc(path)}">${esc(it.name)}/</a>` : esc(it.name);
        return `<tr><td><input type="checkbox" aria-label="Select ${esc(it.name)}" data-rbd-path="${esc(path)}" ${chosen.has(path) ? 'checked' : ''}></td><td class="mono small">${name}</td><td class="small">${it.type === 'dir' ? '' : esc(fmt(it.size))}</td><td class="mono small">${esc(it.mode)}</td><td class="small">${esc(new Date(it.modified).toLocaleString())}</td></tr>`;
      })
      .join('');
    const dbs = dir
      ? ''
      : (data.databases || [])
          .map(
            (d) =>
              `<label class="small" style="display:block"><input type="checkbox" data-rbd-db="${esc(d.name)}" ${databases.has(d.name) ? 'checked' : ''} ${d.current ? '' : 'disabled'}> <span class="mono">${esc(d.name)}</span>${d.current ? '' : ' <span class="muted">(deleted since: not restored)</span>'}</label>`,
          )
          .join('');
    box.innerHTML = `${dir ? '' : `<div class="field"><label>Databases</label>${dbs || '<p class="muted small">No databases in this backup.</p>'}</div>`}<div class="small" style="margin-bottom:6px">${crumbs}</div>${data.truncated ? '<p class="small muted">Only the first 5,000 entries are shown: choose the folder itself to restore all of it.</p>' : ''}<div class="table-wrap" style="max-height:45vh;overflow:auto"><table><thead><tr><th></th><th>Name</th><th>Size</th><th>Mode</th><th>Modified</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="muted">Empty folder.</td></tr>'}</tbody></table></div>`;
    box.querySelectorAll('[data-rbd-dir]').forEach((a) => {
      a.onclick = (event) => {
        event.preventDefault();
        dir = a.dataset.rbdDir;
        load();
      };
    });
    box.querySelectorAll('[data-rbd-path]').forEach((c) => {
      c.onchange = () => {
        if (c.checked) chosen.add(c.dataset.rbdPath);
        else chosen.delete(c.dataset.rbdPath);
        count();
      };
    });
    box.querySelectorAll('[data-rbd-db]').forEach((c) => {
      c.onchange = () => {
        if (c.checked) databases.add(c.dataset.rbdDb);
        else databases.delete(c.dataset.rbdDb);
        count();
      };
    });
  };
  form.backup.onchange = () => {
    // Another date is another backup: the choices start over.
    chosen = new Set();
    databases = new Set();
    dir = '';
    count();
    load();
  };
  count();
  load();
}

// codeEditor turns a textarea in the open dialog into a CodeMirror 5 editor (vendor/, loaded on
// first use as a classic script: it is a UMD build that sets window.CodeMirror) with line
// numbers and colours chosen from the file name. It returns null, leaving the textarea, when
// the editor cannot load. CodeMirror draws text as text, never as HTML.
let codeMirrorLoad = null;
async function codeEditor(textarea, name) {
  if (!document.getElementById('cm-css'))
    document.head.insertAdjacentHTML(
      'beforeend',
      '<link id="cm-css" rel="stylesheet" href="/assets/vendor/codemirror.css">',
    );
  codeMirrorLoad ||= new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = '/assets/vendor/codemirror.js';
    script.onload = resolve;
    script.onerror = () => {
      codeMirrorLoad = null;
      reject(new Error('editor did not load'));
    };
    document.head.append(script);
  });
  try {
    await codeMirrorLoad;
  } catch {
    return null;
  }
  if (!textarea.isConnected) return null; // the dialog was closed meanwhile
  const base = name.split('/').pop().toLowerCase();
  const ext = base.includes('.') ? base.split('.').pop() : '';
  const modes = {
    php: 'application/x-httpd-php',
    phtml: 'application/x-httpd-php',
    inc: 'application/x-httpd-php',
    html: 'htmlmixed',
    htm: 'htmlmixed',
    tpl: 'htmlmixed',
    twig: 'htmlmixed',
    js: 'javascript',
    mjs: 'javascript',
    cjs: 'javascript',
    ts: 'text/typescript',
    json: 'application/json',
    css: 'css',
    scss: 'text/x-scss',
    less: 'text/x-less',
    xml: 'xml',
    svg: 'xml',
    sql: 'sql',
    sh: 'shell',
    bash: 'shell',
    py: 'python',
    yml: 'yaml',
    yaml: 'yaml',
    md: 'markdown',
    ini: 'properties',
    env: 'properties',
    conf: 'nginx',
    c: 'text/x-csrc',
    h: 'text/x-csrc',
    cpp: 'text/x-c++src',
    java: 'text/x-java',
  };
  const mode =
    base === '.htaccess' || base === '.env' || base === '.user.ini' ? 'properties' : modes[ext] || 'text/plain';
  const modal = textarea.closest('.modal');
  // Nearly the whole window: files are edited here, not glanced at.
  if (modal) {
    modal.style.width = '96vw';
    modal.style.maxWidth = '1800px';
    modal.style.maxHeight = '96vh';
  }
  return window.CodeMirror.fromTextArea(textarea, {
    mode,
    lineNumbers: true,
    // Long lines (minified HTML, one-line JSON) wrap: scrolling sideways through them is unworkable.
    lineWrapping: true,
    indentUnit: 4,
    tabSize: 4,
    matchBrackets: true,
    autoCloseBrackets: true,
    styleActiveLine: true,
    extraKeys: { 'Ctrl-S': () => textarea.form?.requestSubmit(), 'Cmd-S': () => textarea.form?.requestSubmit() },
  });
}

// field: one labelled form control, with every part escaped. options (a list of {value, label})
// makes a <select>; type 'textarea' makes a <textarea>.
let fieldCount = 0;
function field(name, label, value = '', type = 'text', required = true, options = null) {
  // A number in the id: two forms on one page may use the same field name.
  const id = `f-${esc(name)}-${++fieldCount}`;
  const open = `<div class="field"><label for="${id}">${esc(label)}</label>`;
  if (options) {
    return `${open}<select id="${id}" name="${esc(name)}">${options.map((o) => `<option value="${esc(o.value)}" ${String(o.value) === String(value) ? 'selected' : ''}>${esc(o.label)}</option>`).join('')}</select></div>`;
  }
  if (type === 'textarea')
    return `${open}<textarea id="${id}" name="${esc(name)}" rows="4" ${required ? 'required' : ''}>${esc(value)}</textarea></div>`;
  return `${open}<input id="${id}" name="${esc(name)}" type="${esc(type)}" value="${esc(value)}" ${required ? 'required' : ''}></div>`;
}

// tweak: a public Tweak setting (GET /api/branding .tweaks), with a fallback before it loads.
const tweak = (key, fallback) => state.brand?.tweaks?.[key] ?? fallback;

// After logout: the Tweak settings page may send the browser elsewhere (validated http(s) URL).
function afterLogout() {
  const url = tweak('ui.logout_redirect_url', '');
  if (/^https?:\/\//i.test(url)) {
    location.href = url;
    return;
  }
  renderLogin();
}

async function signOut() {
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch {}
  state.user = null;
  afterLogout();
}

// ---- Sign-in screens ------------------------------------------------------------------------
// openPanel: a good login returns the user and a fresh CSRF token; drop what the previous user left
// in state.
function openPanel(data) {
  // Nothing of the user before: no picked account, search text or cached list.
  for (const key of Object.keys(state)) if (key !== 'brand') delete state[key];
  Object.assign(state, { route: '', data: {} });
  state.user = data.user;
  state.csrf = data.csrf;
  state.access = data.access;
  state.setup = data.setup;
  state.languageFor = null; // read the language and design again, also for the same user
  state.accountFeatures = null;
  state.accountUnavailable = null;
  history.replaceState(null, '', '/dashboard');
  renderShell();
}

// signInLanguage: before the panel knows the user, its pages speak the browser's language.
const signInLanguage = async () => {
  const code = await browserLanguage();
  if (!state.user) await setLanguage(code);
};

function renderLogin(message = '') {
  modalClose(); // a dialog of the page before would stay on top
  activity.reset();
  applyDesign();
  const fill = tweak('security.login_autocomplete', true);
  app.innerHTML = `<div class="login"><form class="login-card" id="login" ${fill ? '' : 'autocomplete="off"'}><div class="brand" style="color:var(--ink)">${brandMark()}</div>
    <h1 class="login-brand">Sign in</h1><p class="login-sub">Otono Control Panel</p>
    ${message ? `<div class="alert">${esc(message)}</div>` : ''}
    <div class="field"><label for="login-user">Username</label><input id="login-user" name="username" autocomplete="${fill ? 'username' : 'off'}" required autofocus></div>
    <div class="field"><label for="login-pass">Password</label><input id="login-pass" name="password" type="password" autocomplete="${fill ? 'current-password' : 'off'}" required></div>
    <div class="field"><label for="login-code">2FA / recovery code (if enabled)</label><input id="login-code" name="code" autocomplete="one-time-code"></div>
    <button class="btn primary" style="width:100%">Sign in</button>
    ${state.brand?.oidc?.enabled ? `<a class="btn" style="display:block;text-align:center;margin-top:10px" href="/api/auth/oidc/start">Sign in with ${esc(state.brand.oidc.label || 'an external login')}</a>` : ''}
    ${tweak('security.password_reset_email', false) ? '<p class="small" style="text-align:center;margin-top:12px"><a href="#" id="forgot">Forgot your password?</a></p>' : ''}</form></div>`;
  const forgot = document.getElementById('forgot');
  if (forgot)
    forgot.onclick = (event) => {
      event.preventDefault();
      renderReset();
    };
  document.getElementById('login').onsubmit = async (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(event.target).entries());
    try {
      openPanel(await api('/api/auth/login', { method: 'POST', body: JSON.stringify(values) }));
    } catch (error) {
      renderLogin(error.message);
    }
  };
}

// Password reset by e-mail (Tweak setting): without a token, ask for the link; with one (the
// e-mailed #/reset/<token>), choose the new password. Account users and sub-users only.
function renderReset(token = '', message = '') {
  modalClose();
  app.innerHTML = `<div class="login"><form class="login-card" id="reset"><div class="brand" style="color:var(--ink)">${brandMark()}</div>
    <h1 class="login-brand">${token ? 'Choose a new password' : 'Reset your password'}</h1>
    <p class="login-sub">${token ? 'The link works once.' : 'We e-mail a one-time link to the address on your account.'}</p>
    ${message ? `<div class="alert">${esc(message)}</div>` : ''}
    ${
      token
        ? `<div class="field"><label for="reset-pass">New password</label><input id="reset-pass" name="password" type="password" autocomplete="new-password" required autofocus></div>`
        : `<div class="field"><label for="reset-user">Username</label><input id="reset-user" name="username" autocomplete="username" required autofocus></div>`
    }
    <button class="btn primary" style="width:100%">${token ? 'Set password' : 'E-mail me a link'}</button>
    <p class="small" style="text-align:center;margin-top:12px"><a href="#" id="back-login">Back to sign in</a></p></form></div>`;
  document.getElementById('back-login').onclick = (event) => {
    event.preventDefault();
    history.replaceState(null, '', location.pathname);
    renderLogin();
  };
  document.getElementById('reset').onsubmit = async (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(event.target).entries());
    try {
      if (token) {
        await api('/api/auth/password-reset/confirm', {
          method: 'POST',
          body: JSON.stringify({ token, password: values.password }),
        });
        history.replaceState(null, '', location.pathname);
        renderLogin('Password changed. Sign in with the new password.');
      } else {
        const r = await api('/api/auth/password-reset', { method: 'POST', body: JSON.stringify(values) });
        renderLogin(r.message);
      }
    } catch (error) {
      renderReset(token, error.message);
    }
  };
}

// ---- Navigation model ------------------------------------------------------------------
// One source per role: the sidebar, quick-jump, breadcrumb and dashboard tiles all read it.
// Group: [id, label, items]; item: [route, label, search keywords].
const ICONS = {
  overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  accounts: 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21v-1a7 7 0 0 1 14 0v1M17 4a4 4 0 0 1 0 7M22 21v-1a6 6 0 0 0-4-5.7',
  sites: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3.5 3.5 3.5 14.5 0 18M12 3c-3.5 3.5-3.5 14.5 0 18',
  php: 'M8 7l-5 5 5 5M16 7l5 5-5 5M14 4l-4 16',
  email: 'M3 5h18v14H3zM3 6l9 7 9-7',
  databases:
    'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
  files: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
  security: 'M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6zM9 12l2 2 4-4',
  backups: 'M4 4h16v5H4zM5 9v11h14V9M10 13h4',
  server: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  menu: 'M4 6h16M4 12h16M4 18h16',
  plus: 'M12 5v14M5 12h14',
  theme: 'M12 3a9 9 0 1 0 9 9 7 7 0 0 1-9-9z',
  design: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM16.5 13a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7z',
  ssl: 'M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4M12 15v2',
  network:
    'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9s1-6.5 3.5-9z',
  dns: 'M4 5h16v5H4zM4 14h16v5H4zM7 7.5h.01M7 16.5h.01',
  software: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  services:
    'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1',
  tools: 'M14 6a4 4 0 0 0-5 5l-6 6 3 3 6-6a4 4 0 0 0 5-5l-2.5 2.5-2.5-.5-.5-2.5z',
  health: 'M3 12h4l3-7 4 14 3-7h4',
  dev: 'M8 8l-4 4 4 4M16 8l4 4-4 4M13 6l-2 12',
};

// svg: the icon markup for a name in ICONS. An unknown name gets the overview icon.
const svg = (name) =>
  `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="${ICONS[name] || ICONS.overview}"/></svg>`;

const NAV = {
  admin: [
    ['overview', 'Overview', [['dashboard', 'Home', 'dashboard start']]],
    // Grouped by task, like a hosting server manager: setup, networking, accounts, backup, then services.
    [
      'server',
      'Server setup',
      [
        [
          'serverconfig',
          'Server configuration',
          'basic setup time ntp timezone updates skeleton apache dovecot php-fpm web server nginx litespeed watchdog',
        ],
        ['settings', 'Tweak settings', 'tweak configuration options'],
        ['profile', 'Contact & language', 'server contact email notices language locale'],
        ['notifications', 'Notifications', 'alerts email contact'],
        ['branding', 'Branding', 'logo color name theme'],
        [
          'webpages',
          'Standard pages',
          'suspended page default page parked domain catch-all new site index html template',
        ],
      ],
    ],
    [
      'network',
      'Networking',
      [
        ['networking', 'Hostname & resolvers', 'change hostname fqdn server name resolvers resolv.conf nameservers'],
        [
          'ipaddresses',
          'IP addresses',
          'add remove ip alias reserve reserved ip move migrate migration new address renumber nameserver glue network card',
        ],
        ['reversedns', 'Reverse DNS', 'ptr in-addr.arpa rdns'],
        ['nettools', 'Network tools', 'dns lookup traceroute'],
      ],
    ],
    [
      'accounts',
      'Accounts',
      [
        ['accounts', 'Hosting accounts', 'users create suspend terminate list'],
        [
          'accounttools',
          'Account tools',
          'change owner reseller move home partition rearrange convert addon domain to account split',
        ],
        ['shellaccess', 'Shell access', 'ssh shell jail jailed bash nologin terminal disabled'],
        ['bandwidth', 'Disk & bandwidth', 'bandwidth disk space limits usage traffic quota'],
        ['emailusers', 'Email all users', 'broadcast message notice announcement'],
        ['packages', 'Packages', 'plans limits quotas'],
        ['features', 'Feature lists', 'features permissions'],
        ['resellers', 'Resellers', 'delegate reseller accounts'],
      ],
    ],
    [
      'backups',
      'Backup & transfers',
      [
        ['backups', 'Backup configuration', 'backup schedule retention destinations create snapshots offsite'],
        ['restore', 'Restore', 'restore backups download archives wizard'],
        [
          'restoreremote',
          'Restore from destination',
          'rebuild wiped new server disaster recovery ssh nfs s3 remote offsite',
        ],
        ['migrations', 'Transfers & migration', 'cpanel transfer restore import copy account'],
      ],
    ],
    // Sites, domains, site settings, files and FTP live in the account panel only (open it from Hosting accounts).
    [
      'dns',
      'DNS',
      [
        ['dns', 'DNS zones', 'zone editor bind records'],
        ['dnstemplate', 'Zone template', 'default records new zones standard dns template'],
        ['dnsttl', 'Change TTL', 'ttl many zones lower before move site migration'],
        ['dnscluster', 'DNS cluster', 'peers sync cluster'],
      ],
    ],
    [
      'ssl',
      'SSL/TLS',
      [['certificates', 'SSL/TLS certificates', 'certificates autossl acme letsencrypt zerossl ca https import csr']],
    ],
    [
      'email',
      'Email',
      [
        [
          'mailserver',
          'Mail server settings',
          'spamassassin clamav antivirus mailscanner smtp checks greylisting blocklist rbl send limit tls certificate postfix',
        ],
        ['mailqueue', 'Mail queues', 'postfix queue flush frozen deferred retry delete spam queued'],
        [
          'mailfilter',
          'Mail filtering (MailScanner)',
          'spam quarantine message log mailscanner whitelist blacklist allow block digest rules config service',
        ],
        ['mailtracking', 'Delivery tracking', 'track delivery logs'],
        ['mailinglists', 'Mailing lists', 'list members'],
        [
          'emailtools',
          'Email tools',
          'routing mx cleanup old mail gpg encryption keys domain forward csv import archive repair permissions shared calendar country',
        ],
      ],
    ],
    [
      'databases',
      'Databases',
      [
        ['databases', 'Databases', 'mysql mariadb phpmyadmin remote sql'],
        ['dbservers', 'Database servers', 'mysql mariadb remote server upgrade version'],
        ['queries', 'Running queries', 'process list slow stop kill connections sql mysql mariadb'],
        ['mariadb', 'MariaDB tuning', 'my.cnf innodb configuration sql'],
      ],
    ],
    [
      'software',
      'Software',
      [
        ['php', 'PHP versions & INI', 'php versions php.ini manager selector multiphp site domain change'],
        ['phpstack', 'PHP stacks', 'remi openlitespeed lsphp install versions'],
        ['software', 'Extensions & modules', 'php extensions apache modules packages'],
        ['apps', 'Applications', 'node python wordpress installer'],
        ['wordpress', 'WordPress', 'wp-admin login plugins themes updates staging clone maintenance'],
        ['lscache', 'LiteSpeed Cache', 'lscache page cache purge openlitespeed wordpress plugin'],
        ['redis', 'Redis', 'object cache valkey memory socket install'],
        ['containers', 'Containers & AI apps', 'podman docker image ollama open webui n8n flowise'],
      ],
    ],
    [
      'services',
      'Services',
      [
        ['services', 'Service manager', 'restart services status processes kill'],
        ['terminal', 'Terminal', 'root shell console command ssh'],
        ['jobs', 'Jobs', 'queue tasks worker'],
      ],
    ],
    [
      'security',
      'Security',
      [
        ['firewall', 'Firewall', 'firewalld csf ports open close'],
        ['csf', 'CSF', 'configserver csf lfd firewall block allow ignore temporary ban settings'],
        ['securitycenter', 'Security center', 'fork bomb compilers smtp process killer host access'],
        ['detections', 'Detections', 'compromise hacked malware miner webshell spam quarantine findings'],
        [
          'isolation',
          'Isolation',
          'cloudlinux lve limits resource usage cpu memory ep nproc iops io hidepid homes tmp ssh jail',
        ],
        ['advisor', 'Security advisor', 'scan recommendations'],
        ['security', 'Brute-force protection', 'brute force login failures countries'],
        ['ipblocker', 'IP blocker', 'deny block'],
        ['malware', 'Malware scanner', 'virus clamav infected webshell quarantine clean scan'],
        ['waf', 'ModSecurity', 'waf modsec firewall web application hits list rules list'],
        ['crs', 'OWASP rule set', 'crs modsecurity rules'],
        ['geoip', 'GeoIP', 'country database'],
        ['2fa', 'Two-factor', '2fa totp authentication'],
        ['identities', 'External login', 'sso link my login'],
        ['oidc', 'Sign-in provider', 'sso openid connect oidc single sign-on'],
        ['passwordpolicy', 'Password policy', 'strength'],
      ],
    ],
    // Git deploy, cron jobs, statistics, Web Disk and leech protection belong to one account:
    // they are in the account panel (open it from Hosting accounts).
    [
      'health',
      'Server status',
      [
        ['metrics', 'Metrics', 'cpu memory load disk health'],
        ['monitor', 'Monitor', 'php x-ray tracer slow scripts errors database queries bots probes'],
        ['nodes', 'Servers', 'nodes agents cluster'],
        ['serverlogs', 'Server logs', 'journal messages errors maillog error_log syslog journalctl'],
        ['audit', 'Audit log', 'history events'],
        ['layout', 'Architecture', 'layout overview'],
      ],
    ],
    [
      'dev',
      'API & integrations',
      [
        ['tokens', 'API tokens', 'api keys'],
        ['webhooks', 'Webhooks', 'events notifications http'],
      ],
    ],
  ],
  reseller: [
    ['overview', 'Overview', [['dashboard', 'Home', 'dashboard start']]],
    [
      'accounts',
      'Accounts',
      [
        ['accounts', 'My accounts', 'create suspend terminate'],
        ['rpackages', 'Packages', 'plans limits'],
        ['webpages', 'Standard pages', 'suspended page new site default page'],
      ],
    ],
    [
      'sites',
      'Customer sites',
      [
        ['dns', 'DNS zones', 'records nameservers'],
        ['dnsttl', 'Change TTL', 'ttl lower before move site'],
        ['ssl', 'SSL/TLS', 'certificates https letsencrypt'],
        ['backups', 'Backups', 'restore download'],
      ],
    ],
    ['server', 'Server', [['resources', 'IPs & nameservers', 'ip addresses ns']]],
    [
      'security',
      'Security',
      [
        ['security', 'Password', 'change password'],
        ['identities', 'External login', 'sso openid connect oidc single sign-on'],
        ['profile', 'Contact & language', 'email notices language'],
      ],
    ],
  ],
  account: [
    [
      'overview',
      'Overview',
      [
        ['dashboard', 'Home', 'dashboard start'],
        ['metrics', 'Resource usage', 'metrics cpu memory'],
        ['diskusage', 'Disk usage', 'quota space'],
      ],
    ],
    [
      'sites',
      'Domains & Sites',
      [
        ['sites', 'My sites', 'websites'],
        ['domains', 'Domains', 'addon subdomain alias redirect'],
        ['dns', 'Zone editor', 'dns records'],
        ['dnsttl', 'Change TTL', 'dns ttl lower before move site'],
        ['ssl', 'SSL/TLS', 'certificates https letsencrypt'],
        ['apps', 'Applications', 'node python wordpress installer'],
        ['wordpress', 'WordPress', 'wp-admin login plugins themes updates staging clone maintenance'],
        ['containers', 'Containers & AI apps', 'podman docker image ollama open webui n8n flowise'],
        ['git', 'Git deploy', 'repository'],
        ['cache', 'NGINX cache', 'purge'],
        ['lscache', 'LiteSpeed Cache', 'page cache purge wordpress plugin'],
        ['redis', 'Redis', 'object cache valkey memory socket wordpress sessions'],
        ['stats', 'Statistics', 'awstats visitors'],
        ['sitetools', 'Site tools', 'htaccess redirects hotlink'],
        ['sitesettings', 'Site settings', 'mime types handlers compression error pages raw access logs starter page'],
        ['logs', 'Error log', 'error log php'],
        ['nettools', 'Network tools', 'dns lookup traceroute track'],
      ],
    ],
    ['php', 'PHP & Web server', [['php', 'PHP version & INI', 'php versions php.ini selector']]],
    [
      'email',
      'Email',
      [
        ['mail', 'Email accounts', 'mailboxes forwarders autoresponders filters'],
        ['mailtracking', 'Delivery tracking', 'track delivery'],
        ['mailfilter', 'Mail filtering', 'spam quarantine held mail allow block list digest'],
        ['mailinglists', 'Mailing lists', 'list members'],
        [
          'emailtools',
          'Email tools',
          'routing cleanup gpg encryption domain forward csv import archive repair permissions shared calendar',
        ],
      ],
    ],
    [
      'databases',
      'Databases',
      [
        ['databases', 'Databases', 'mysql mariadb phpmyadmin'],
        ['queries', 'Running queries', 'process list slow stop connections sql mysql mariadb'],
      ],
    ],
    [
      'files',
      'Files',
      [
        ['files', 'File manager', 'upload edit'],
        ['ftp', 'FTP accounts', 'ftp'],
        ['ssh', 'SSH access', 'keys'],
        ['terminal', 'Terminal', 'shell console'],
        ['cron', 'Cron jobs', 'crontab scheduled'],
        ['webdisk', 'Web Disk', 'webdav network drive'],
        ['leech', 'Leech protection', 'shared password logins'],
      ],
    ],
    [
      'security',
      'Security',
      [
        ['malware', 'Malware scanner', 'virus infected hacked clean scan quarantine'],
        ['waf', 'WAF', 'modsecurity firewall'],
        ['ipblocker', 'IP blocker', 'deny block'],
        ['2fa', 'Two-factor', '2fa totp'],
        ['users', 'People', 'users sub-users team access invite'],
        ['apitokens', 'API tokens', 'api keys bearer'],
        ['security', 'Password', 'change password'],
        ['identities', 'External login', 'sso openid connect oidc single sign-on'],
        ['profile', 'Contact & language', 'email notices language'],
      ],
    ],
    ['backups', 'Backups', [['backups', 'Backups', 'download restore']]],
  ],
};

// Common tasks: [label, route, id of the page button to press ('' = just open the page), icon]. The page opens and the button is clicked.
const ACTIONS = {
  admin: [
    ['Create account', 'accounts', 'add-account', 'accounts'],
    ['Create database', 'databases', 'add-db', 'databases'],
    ['Create DNS zone', 'dns', 'add-zone', 'sites'],
    ['Issue SSL certificate', 'certificates', 'issue-cert', 'security'],
    ['Create backup', 'backups', 'add-backup', 'backups'],
    ['Install application', 'apps', 'add-app', 'sites'],
    ['Add reseller', 'resellers', 'add-reseller', 'accounts'],
    ['Add package', 'packages', 'add-package', 'accounts'],
    ['Add server', 'nodes', 'add-node', 'server'],
  ],
  reseller: [
    ['Create account', 'accounts', 'reseller-add-account', 'accounts'],
    ['Add package', 'rpackages', 'rp-add', 'accounts'],
  ],
  account: [
    ['Add domain', 'domains', 'add-domain', 'sites'],
    ['Create database', 'databases', 'add-db', 'databases'],
    ['Add mailbox', 'mail', 'add-mailbox', 'email'],
    ['Issue SSL certificate', 'ssl', 'issue-cert', 'security'],
    ['Backups', 'backups', '', 'backups'],
    ['Add FTP account', 'ftp', 'add-ftp', 'files'],
    ['Install application', 'apps', 'add-app', 'sites'],
    ['Add cron job', 'cron', 'add-cron', 'files'],
  ],
};

// Feature key that gates each customer page added for the account tools.
const accountFeatureKey = {
  mail: 'mail_accounts',
  dns: 'zone_editor',
  dnsttl: 'zone_editor',
  ftp: 'ftp_accounts',
  ssl: 'ssl_certificates',
  php: 'php_selectors',
  diskusage: 'disk_usage',
  logs: 'metrics',
  ssh: 'ssh_access',
  queries: 'databases',
};

// Feature key that decides whether an account sees each sidebar item. Only a feature set to false
// hides the item.
const accountNavGate = {
  ...accountFeatureKey,
  databases: 'databases',
  backups: 'backup_manager',
  files: 'file_manager',
  metrics: 'metrics',
  ipblocker: 'ip_blocker',
  cron: 'cron_jobs',
  stats: 'awstats',
  cache: 'nginx_cache',
  lscache: 'lscache',
  redis: 'redis',
  git: 'app_manager',
  apps: 'app_manager',
  wordpress: 'wordpress_installer',
  containers: 'containers',
  terminal: 'browser_terminal',
  webdisk: 'web_disk',
  leech: 'directory_privacy',
  mailinglists: 'mailing_lists',
  mailfilter: 'mail_accounts',
  emailtools: 'mail_accounts',
  nettools: 'network_tools',
  malware: 'malware_scanner',
  users: 'subusers',
  apitokens: 'api_tokens',
};

// The privilege a reseller needs for each page on its customers' accounts.
const resellerNavGate = { dns: 'manage_dns', dnsttl: 'manage_dns', ssl: 'manage_ssl', backups: 'manage_backups' };

// currentNav: the NAV groups of the signed-in role. For an account, items of features that are
// turned off are left out, and so are groups that become empty.
function currentNav() {
  return roleNav()
    .map(([id, label, items]) => [
      id,
      label,
      items.filter(([key]) => navAllowed(state.access, key) && (key !== 'identities' || state.brand?.oidc?.enabled)),
    ])
    .filter((g) => g[2].length);
}

function roleNav() {
  const role = state.user?.role === 'account' ? 'account' : state.user?.role === 'reseller' ? 'reseller' : 'admin';
  if (role === 'admin') return NAV.admin;
  if (role === 'reseller')
    return NAV.reseller
      .map(([id, label, items]) => [
        id,
        label,
        items.filter(([key]) => !resellerNavGate[key] || state.resellerPrivileges?.includes(resellerNavGate[key])),
      ])
      .filter((g) => g[2].length);
  return NAV.account
    .map(([id, label, items]) => [
      id,
      label,
      items.filter(
        ([key]) =>
          !accountNavGate[key] || (state.accountFeatures?.[accountNavGate[key]] !== false && !moduleOffReason(key)),
      ),
    ])
    .filter((g) => g[2].length);
}

// moduleOffReason: why an account page's server module is not active (NGINX for the cache, for
// example), or '' when it is. Such a page leaves the menu and shows the reason when opened.
const moduleOffReason = (route) =>
  (state.user?.role === 'account' &&
    (state.accountUnavailable?.[accountNavGate[route]] || state.accountUnavailable?.[route])) ||
  '';

// navItems: currentNav() as a flat list, one entry per page.
const navItems = () =>
  currentNav().flatMap(([group, groupLabel, items]) =>
    items.map(([key, label, kw]) => ({ key, label, kw: kw || '', group, groupLabel })),
  );

// currentActions: the common tasks of the role, limited to pages that are in the user's sidebar.
function currentActions() {
  const role = state.user?.role === 'account' ? 'account' : state.user?.role === 'reseller' ? 'reseller' : 'admin';
  const allowed = new Set(navItems().map((i) => i.key));
  return ACTIONS[role].filter(([, route]) => allowed.has(route));
}

// Sidebar groups the user folded; remembered in this browser.
// A damaged value must not stop the whole panel from loading.
const collapsedGroups = new Set();
try {
  JSON.parse(localStorage.getItem('otono-v3-nav-collapsed') || '[]').forEach((id) => collapsedGroups.add(id));
} catch {}

// renderShell: draw the frame around every page (sidebar, top bar, quick-jump, theme switch), then
// the current page.
async function renderShell() {
  if (!state.user) return renderLogin();
  if (state.languageFor !== state.user.id) {
    state.languageFor = state.user.id;
    const [language, design] = await Promise.all(
      ['language', 'design'].map((key) => api('/api/me/' + key).catch(() => ({}))),
    );
    state.design = design.design;
    await setLanguage(language.language);
  }
  applyDesign();
  // A new panel: the first administrator says what the server is for.
  if (state.setup)
    return (await import('./setup.js')).setup(app, extraUI(), brandMark(), {
      signOut,
      open: (route) => {
        state.setup = false;
        history.replaceState(null, '', `/${route}`);
        renderShell();
      },
    });
  activity.kick(); // jobs already running when the page opens
  // An account loads its feature list once. If that fails, every item stays visible.
  if (state.user.role === 'account' && !state.accountFeatures) {
    try {
      const r = await api('/api/account/features');
      state.accountFeatures = r.features;
      state.accountUnavailable = r.unavailable || {};
    } catch {
      state.accountFeatures = {};
      state.accountUnavailable = {};
    }
  }
  if (state.user.role === 'reseller')
    state.resellerPrivileges = (await api('/api/reseller/overview').catch(() => ({}))).privileges || [];
  const roleLabel = state.access
    ? 'Account user'
    : state.user.role === 'account'
      ? 'Account'
      : state.user.role === 'reseller'
        ? 'Reseller'
        : 'Administrator';
  app.innerHTML = `<div class="shell"><aside class="sidebar" id="sidebar"><div class="brand">${brandMark()}</div><nav class="nav-groups" aria-label="Main">
    ${currentNav()
      .map(([id, label, items]) =>
        items.length === 1 && (id !== 'overview' || document.documentElement.dataset.design === 'aurora')
          ? `<a class="nav nav-solo" data-nav="${items[0][0]}" href="/${items[0][0]}">${svg(id)}<span>${esc(items[0][1])}</span></a>`
          : `<details class="nav-group" data-group="${id}" ${collapsedGroups.has(id) ? '' : 'open'}><summary>${svg(id)}<span>${esc(label)}</span></summary><div class="dock-menu">${items.map(([key, l]) => `<a class="nav" data-nav="${key}" href="/${key}">${esc(l)}</a>`).join('')}</div></details>`,
      )
      .join('')}</nav>
    <div class="foot"><div class="user"><div class="avatar">${esc(state.user.username.slice(0, 2).toUpperCase())}</div><div><strong>${esc(state.user.username)}</strong><small>${roleLabel}</small></div></div><button class="btn ghost" id="logout">Sign out</button></div></aside>
    <div class="scrim" id="scrim"></div>
    <main class="main"><header class="top"><button class="btn ghost icon-btn menu-btn" id="menu" aria-label="Open menu">${svg('menu')}</button>
      <div class="crumbs" id="crumbs"></div>
      <div class="jump" id="jump-wrap"><label class="jump-box">${svg('search')}<input id="jump" type="search" placeholder="Find a tool or task…" autocomplete="off" aria-label="Find a tool or task" role="combobox" aria-expanded="false" aria-controls="jump-list"><kbd>Ctrl K</kbd></label><div class="jump-list" id="jump-list" role="listbox" hidden></div></div>
      <div class="top-actions"><button class="btn ghost icon-btn" id="design" aria-label="Choose a design" title="Choose a design">${svg('design')}</button><button class="btn ghost icon-btn" id="theme" aria-label="Toggle theme" title="Toggle theme">${svg('theme')}</button></div></header><section class="content" id="content"></section></main></div>`;
  document.getElementById('logout').onclick = signOut;
  document.getElementById('theme').onclick = () => {
    const dark = document.documentElement.dataset.theme === 'dark';
    document.documentElement.dataset.theme = dark ? 'light' : 'dark';
    localStorage.setItem('otono-v3-theme', dark ? 'light' : 'dark');
  };
  document.getElementById('design').onclick = designModal;
  dockMenus();
  app.querySelectorAll('.nav-group').forEach((d) =>
    d.addEventListener('toggle', () => {
      if (docked()) {
        // One menu at a time, and not remembered: it covers the page.
        if (d.open) app.querySelectorAll('.nav-group[open]').forEach((o) => (o.open = o === d));
        return;
      }
      if (d.open) collapsedGroups.delete(d.dataset.group);
      else collapsedGroups.add(d.dataset.group);
      localStorage.setItem('otono-v3-nav-collapsed', JSON.stringify([...collapsedGroups]));
    }),
  );
  const setDrawer = (open) => app.querySelector('.shell').classList.toggle('drawer-open', open);
  document.getElementById('menu').onclick = () => setDrawer(true);
  document.getElementById('scrim').onclick = () => setDrawer(false);
  setupJump();
  renderPage();
}

// ---- Quick-jump: search every page and common task of the current role ----------------
function jumpEntries() {
  return [
    ...navItems().map((i) => ({
      label: i.label,
      hint: i.groupLabel,
      href: `/${i.key}`,
      text: `${i.label} ${i.groupLabel} ${i.kw} ${i.key}`.toLowerCase(),
      icon: i.group,
    })),
    ...currentActions().map(([label, route, id, icon]) => ({
      label,
      hint: 'Task',
      href: actionHref(route, id),
      text: `${label} new add create`.toLowerCase(),
      icon: 'plus',
    })),
  ];
}

// setupJump: wire the quick-jump box: filter while typing, arrow keys to move, Enter to open.
function setupJump() {
  const input = document.getElementById('jump');
  const list = document.getElementById('jump-list');
  let matches = [];
  let active = 0;
  const close = () => {
    list.hidden = true;
    input.setAttribute('aria-expanded', 'false');
  };
  const draw = () => {
    const words = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    matches = words.length
      ? jumpEntries()
          .filter((e) => words.every((w) => e.text.includes(w)))
          .sort(
            (a, b) =>
              (b.label.toLowerCase().startsWith(words[0]) ? 1 : 0) -
              (a.label.toLowerCase().startsWith(words[0]) ? 1 : 0),
          )
          .slice(0, 12)
      : [];
    active = 0;
    list.innerHTML = matches.length
      ? matches
          .map(
            (m, i) =>
              `<a class="jump-item${i === active ? ' active' : ''}" role="option" href="${esc(m.href)}" data-i="${i}">${svg(m.icon)}<span>${esc(m.label)}</span><small>${esc(m.hint)}</small></a>`,
          )
          .join('')
      : `<div class="jump-empty">${words.length ? 'No matching tool.' : 'Type to search pages and tasks.'}</div>`;
    list.hidden = false;
    input.setAttribute('aria-expanded', 'true');
  };
  const go = (m) => {
    if (!m) return;
    close();
    input.value = '';
    input.blur();
    navigate(m.href);
  };
  input.addEventListener('input', draw);
  input.addEventListener('focus', draw);
  // The delay lets a click on a result arrive before the list goes away.
  input.addEventListener('blur', () => setTimeout(close, 150));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!matches.length) return;
      active = (active + (e.key === 'ArrowDown' ? 1 : matches.length - 1)) % matches.length;
      list.querySelectorAll('.jump-item').forEach((el, i) => el.classList.toggle('active', i === active));
      list.querySelector('.jump-item.active')?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter') {
      e.preventDefault();
      go(matches[active]);
    } else if (e.key === 'Escape') {
      close();
      input.blur();
    }
  });
  list.addEventListener('mousedown', (e) => {
    const a = e.target.closest('.jump-item');
    if (a) {
      e.preventDefault();
      go(matches[Number(a.dataset.i)]);
    }
  });
}

// Ctrl+K or Cmd+K anywhere, or "/" outside a form control, puts the cursor in the quick-jump box.
addEventListener('keydown', (e) => {
  const input = document.getElementById('jump');
  if (!input || !modalEl.hidden) return;
  const typing =
    /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
  if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing)) {
    e.preventDefault();
    input.focus();
    input.select();
  }
});

// actionHref: the link to a page. With an id it also asks renderPage to press that button (?do=id).
const actionHref = (route, id) => (id ? `/${route}?do=${id}` : `/${route}`);

// Grid of tiles for every tool of the role, grouped by area: the "home screen" of each dashboard.
function toolDirectory() {
  return `<div class="tool-groups">${currentNav()
    .filter(([id]) => id !== 'overview')
    .map(
      ([id, label, items]) =>
        `<section class="card tool-group"><h2>${svg(id)}${esc(label)}</h2><div class="tool-links">${items.map(([key, l]) => `<a href="/${key}">${esc(l)}</a>`).join('')}</div></section>`,
    )
    .join('')}</div>`;
}

// quickActions: the row of common-task tiles on a dashboard.
function quickActions() {
  const actions = currentActions();
  return actions.length
    ? `<div class="quick-actions">${actions.map(([label, route, id, icon]) => `<a class="quick-action" href="${actionHref(route, id)}">${svg(icon)}<span>${esc(label)}</span></a>`).join('')}</div>`
    : '';
}

// statCard: one number tile. Only the label is escaped here. value, sub and href go in as they are,
// so pass numbers, fixed text or markup that is already escaped.
const statCard = (label, value, sub = '', href = '') =>
  `<${href ? `a href="${href}"` : 'div'} class="card kpi"><div class="label">${esc(label)}</div><div class="value">${value}</div>${sub ? `<div class="sub">${sub}</div>` : ''}</${href ? 'a' : 'div'}>`;

const isAdmin = () => state.user?.role === 'admin';
// Customers get a one-item account list so the shared admin forms keep working.
async function accountsList() {
  if (isAdmin()) return api('/api/accounts');
  if (state.user?.role === 'reseller') return { items: [state.resellerAccount] };
  const o = await api('/api/account/overview');
  return { items: [{ id: o.accountId, domain: o.domain }] };
}

// head: the title block of a page. title and subtitle are escaped; actions is button markup from
// the caller.
function head(title, subtitle, actions = '') {
  return `<div class="page-head"><div><h1>${esc(title)}</h1><p>${esc(subtitle)}</p></div><div>${actions}</div></div>`;
}

// ---- Router ---------------------------------------------------------------------------------
async function renderPage() {
  if (!state.user) return;
  const route = location.pathname.slice(1) || 'dashboard';
  const query = location.search.slice(1);
  // A different page starts at the top, without the dialog of the page before. A re-render of the
  // same page keeps both.
  if (route !== state.route) {
    scrollTo(0, 0);
    modalClose();
    state.serverRoute = ''; // a server's own settings are chosen anew on every visit
  }
  state.route = route;
  document.querySelectorAll('.nav').forEach((el) => {
    el.classList.toggle('active', el.dataset.nav === route);
    const group = el.closest('.nav-group');
    if (el.dataset.nav === route && group && !docked()) group.open = true;
  });
  app.querySelector('.shell')?.classList.remove('drawer-open');
  const entry = navItems().find((i) => i.key === route);
  const crumbs = document.getElementById('crumbs');
  if (crumbs)
    crumbs.innerHTML =
      entry && route !== 'dashboard'
        ? `<a href="/dashboard">Home</a><span>/</span>${esc(entry.groupLabel)}<span>/</span><strong>${esc(entry.label)}</strong>`
        : `<strong>${entry ? 'Home' : esc(route)}</strong>`;
  // Each render gets its own element: an earlier render that is still loading keeps the old one and
  // can no longer write over this page. The old page stays visible until the new one is drawn.
  const before = document.getElementById('content');
  if (!before) return; // a sign-in or new-password screen is up
  const focused = document.activeElement;
  const content = before.cloneNode(false);
  content.append(...before.childNodes);
  before.replaceWith(content);
  if (content.contains(focused)) focused.focus({ preventScroll: true });
  try {
    await serverStrip(route);
    if (state.route !== route) return;
    const off = moduleOffReason(route);
    if (off) content.innerHTML = `<div class="card"><h2>Not available</h2><p>${esc(off)}</p></div>`;
    else await renderRoute(route, content);
  } catch (error) {
    content.innerHTML = `<div class="alert">${esc(error.message)}</div>`;
  }
  // Deep link from a task tile (/route?do=button-id): press that page button once, then drop the param.
  const doId = new URLSearchParams(query).get('do');
  if (doId) {
    history.replaceState(null, '', `/${route}`);
    // Only whitelisted task buttons: a crafted link must not fire arbitrary page actions.
    if (state.route === route && currentActions().some(([, r, id]) => r === route && id === doId))
      document.getElementById(doId)?.click();
  }
  // Deep link to one part of a page (/securitycenter#smtp-restriction): bring it into view and mark
  // it for a moment, then drop the hash so a re-render does not jump again.
  const anchor = location.hash.match(/^#([a-z0-9-]{1,40})$/)?.[1];
  if (anchor && state.route === route) {
    history.replaceState(null, '', location.pathname + location.search);
    const el = document.getElementById(anchor);
    if (el) {
      // A card taller than the window starts below the top bar instead of being centred off screen.
      el.style.scrollMarginTop = '70px';
      el.scrollIntoView({ block: el.offsetHeight + 70 > innerHeight ? 'start' : 'center' });
      el.style.outline = '2px solid var(--teal)';
      setTimeout(() => (el.style.outline = ''), 2500);
    }
  }
}

// Pages for features added after the main screens live in pages-extra.js, loaded on first use.
let extraPages = null;
const extraUI = () => ({
  api,
  head,
  field,
  openModal,
  toast,
  esc,
  badge,
  navigate,
  renderPage,
  renderSoon,
  serverPath,
  state,
  selectSearch,
  addDestination,
});

// renderSoon: draw the page again after a background step on the server, unless the user has gone
// to another page by then (a redraw there would empty a form they are typing in).
function renderSoon(ms) {
  // With the query: /containers?edit= is a form on the same route as the list.
  const page = location.pathname + location.search;
  setTimeout(() => location.pathname + location.search === page && renderPage(), ms);
}

// renderRoute: choose the function that draws a route. A page in pages-extra.js wins when the route
// is in the user's sidebar. Then come the account pages, the reseller pages and, last, the
// administrator pages below.
async function renderRoute(route, content) {
  if (navItems().some((i) => i.key === route)) {
    extraPages ||= (await import('./pages-extra.js')).pages;
    if (extraPages[route]) return extraPages[route](content, extraUI());
  }
  if (state.user.role === 'account') return renderAccountPage(route, content);
  if (state.user.role === 'reseller') return renderResellerPage(route, content);
  if (route === 'dashboard') return renderDashboard(content);
  if (route === 'accounts') return renderAccounts(content);
  if (route === 'resellers') return renderResellers(content);
  if (route === 'packages') return renderPackages(content);
  if (route === 'nodes') return (await import('./nodes.js')).nodes(content, extraUI());
  if (route === 'metrics') return (await import('./metrics.js')).metrics(content, extraUI());
  if (route === 'migrations') return renderMigrations(content);
  if (route === 'firewall') return renderFirewall(content);
  if (route === '2fa') return renderTwoFactor(content);
  if (route === 'php') return renderPHP(content);
  if (route === 'serveradmin') return renderServerAdmin(content, 'all');
  if (['networking', 'services', 'dnscluster', 'bandwidth', 'emailusers'].includes(route))
    return renderServerAdmin(content, route);
  if (route === 'restore') return renderBackups(content, 'restore');
  if (route === 'shellaccess') return renderShellAccess(content);
  if (route === 'terminal') return renderAdminTerminal(content);
  if (route === 'apps') return renderApps(content);
  if (route === 'git') return renderGit(content);
  if (route === 'cron') return renderCron(content);
  if (route === 'stats') return renderStats(content);
  if (route === 'dns') return renderDNS(content);
  if (route === 'mailtracking') return renderMailTracking(content);
  if (route === 'waf') return renderWAF(content);
  if (route === 'databases') return renderDatabases(content);
  if (route === 'backups') return renderBackups(content);
  if (route === 'certificates') return renderCertificates(content);
  if (route === 'jobs') return renderJobs(content);
  if (route === 'ipblocker') return renderIPBlocker(content);
  if (route === 'security') return renderSecurity(content);
  if (route === 'geoip') return renderGeoIP(content);
  if (route === 'layout') return renderLayout(content);
  if (route === 'tokens') return renderTokens(content);
  if (route === 'features') return renderFeatures(content);
  if (route === 'audit') return renderAudit(content);
  if (route === 'settings') return renderSettings(content);
  if (route === 'advisor') return renderAdvisor(content);
  if (route === 'passwordpolicy') return renderPasswordPolicy(content);
  if (route === 'mariadb') return renderMariaDB(content);
  if (route === 'crs') return renderCRS(content);
  if (route === 'branding') return renderBranding(content);
  if (route === 'notifications') return renderNotifications(content);
  if (route === 'software') return renderSoftware(content);
  if (route === 'phpstack') return renderPHPStack(content);
  content.innerHTML = head('Not found', route);
}

// ---- Admin: dashboard (/dashboard) ---------------------------------------------------------
async function renderDashboard(content) {
  const data = await api('/api/dashboard');
  const c = data.counts;
  content.innerHTML =
    head(
      `Welcome back, ${state.user.username}`,
      'Server overview, common tasks and every tool in one place.',
      `<a class="btn primary" href="/accounts?do=add-account">${svg('plus')}Create account</a>`,
    ) +
    `<div class="grid cols-4">${statCard('Accounts', fmt(c.accounts), 'Hosting accounts', '/accounts')}${statCard('Sites', fmt(c.sites), 'Domains served', '/accounts')}${statCard('Databases', fmt(c.databases), 'Customer databases', '/databases')}${statCard('Servers', fmt(c.nodes), '<span id="servers-online">Agents and their state</span>', '/nodes')}</div><div id="server-problems" role="status"></div>` +
    `<h2 class="section-title">Common tasks</h2>${quickActions()}` +
    `<div class="dash-split"><div><h2 class="section-title">All tools</h2>${toolDirectory()}</div>
      <aside><h2 class="section-title">Recent jobs <a class="small" href="/jobs">View all</a></h2><div class="card list-card">${data.jobs?.length ? data.jobs.map((j) => `<div class="list-row"><strong>${esc(j.type)}</strong> ${badge(j.status)}${j.error ? `<div class="small muted">${esc(j.error)}</div>` : ''}</div>`).join('') : '<p class="muted small">No jobs yet.</p>'}</div></aside></div>`;
  watchServers(content);
}

// watchServers: what is wrong on the servers now, asked again every minute while Home is open. Only
// this box is drawn anew: the page has a search field.
async function watchServers(content) {
  const box = content.querySelector('#server-problems');
  const now = await api('/api/server/problems').catch(() => null);
  if (now) {
    content.querySelector('#servers-online').textContent = `${now.online} of ${now.servers} online`;
    const html = now.items.length
      ? `<div class="alert" style="margin:14px 0 0"><strong>${now.items.length === 1 ? 'A server needs a look' : `${now.items.length} things on your servers need a look`}</strong><ul>${now.items
          .map(
            (p) =>
              `<li>${badge(p.severity)} <strong>${esc(p.server)}</strong>: ${esc(p.message)} <span class="small">since ${esc(new Date(p.since).toLocaleString())}</span></li>`,
          )
          .join(
            '',
          )}</ul><p class="small" style="margin:8px 0 0"><a href="/nodes">Servers</a>, <a href="/metrics">Metrics</a></p></div>`
      : '';
    if (box.dataset.shown !== html) {
      box.innerHTML = html;
      box.dataset.shown = html;
    }
  }
  setTimeout(() => box.isConnected && watchServers(content), 60000);
}

// ---- Admin: hosting accounts (/accounts) ---------------------------------------------------
async function renderAccounts(content) {
  const [data, features] = await Promise.all([api('/api/accounts'), api('/api/feature-lists')]);
  const { bulkAccounts } = await import('./bulk-accounts.js');
  const featureOptions = features.items.map((f) => ({ value: f.id, label: f.name }));
  content.innerHTML = head(
    'Accounts',
    'Hosting accounts, packages and nodes.',
    `<button class="btn primary" id="add-account">Create account</button>`,
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Domain</th><th>User</th><th>Package</th><th>Server</th><th>Status</th><th></th></tr></thead><tbody>
    ${data.items.map((a) => `<tr><td><strong>${esc(a.domain)}</strong><div class="mono small muted">${esc(a.homeDir)}</div></td><td>${esc(a.username)}</td><td>${esc(a.package)}</td><td>${esc(a.node)}</td><td>${badge(a.status)}</td><td class="row-actions"><button class="btn sm primary" data-login="${a.id}" ${a.status === 'active' ? '' : 'disabled'} title="Open this account's panel">Log in</button> <select class="sm" data-account="${a.id}" aria-label="Actions for ${esc(a.domain)}"><option value="">Actions…</option>${ACCOUNT_ACTIONS.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></td></tr>`).join('') || '<tr><td colspan="6" class="muted">No accounts.</td></tr>'}</tbody></table></div>`;
  bulkAccounts(content, data.items, extraUI());
  document.getElementById('add-account').onclick = async () => {
    const [packages, nodes] = await Promise.all([api('/api/packages'), api('/api/nodes?ready=1')]);
    nodes.items = nodes.items.filter((n) => n.newAccounts);
    if (!nodes.items.length) {
      toast('No server takes new accounts: add one, or allow them on the Servers page');
      return;
    }
    openModal(
      'Create account',
      'Creates the panel user, account and primary site record.',
      field('domain', 'Primary domain') +
        field('email', 'Owner email', '', 'email') +
        field('username', 'Linux username (blank = from domain)', '', 'text', false) +
        field('password', 'Initial password', '', 'password') +
        field(
          'packageId',
          'Package',
          packages.items[0]?.id,
          'text',
          true,
          packages.items.map((p) => ({ value: p.id, label: p.name })),
        ) +
        field('nodeId', 'Server', '', 'text', false, [
          ...automaticServer(nodes.items),
          ...nodes.items.map((n) => ({ value: n.id, label: n.isLocal ? n.name : `${n.name} (${n.hostname})` })),
        ]) +
        (nodes.items.length > 1 || !nodes.items[0].isLocal
          ? field('ipAddress', "Public IP address (blank = the server's own)", '', 'text', false)
          : '') +
        field('featureListId', 'Feature list', featureOptions[0]?.value || '', 'text', true, featureOptions),
      async (v) => {
        await api('/api/accounts', {
          method: 'POST',
          body: JSON.stringify({
            ...v,
            packageId: Number(v.packageId),
            nodeId: Number(v.nodeId),
            featureListId: Number(v.featureListId),
          }),
        });
        toast('Account created');
        renderPage();
      },
    );
  };
  content.querySelectorAll('[data-login]').forEach((button) => {
    button.onclick = () => loginAsAccount(data.items.find((x) => String(x.id) === button.dataset.login));
  });
  content.querySelectorAll('select[data-account]').forEach((select) => {
    select.onchange = () => {
      const a = data.items.find((x) => String(x.id) === select.dataset.account);
      const action = select.value;
      // Back to "Actions…" so the same action can be picked again.
      select.value = '';
      const acts = {
        suspend: () =>
          openModal(
            'Suspend account',
            a.domain,
            field('reason', 'Reason', 'Administrator action') +
              `<label class="small" style="display:flex;gap:7px;align-items:center"><input type="checkbox" name="prevent"> Prevent unsuspend</label>`,
            async (v) => {
              await api(`/api/accounts/${a.id}/action`, {
                method: 'POST',
                body: JSON.stringify({ action: 'suspend', reason: v.reason, preventUnsuspend: v.prevent === 'on' }),
              });
              modalClose();
              toast('Suspend queued');
              renderPage();
            },
          ),
        unsuspend: async () => {
          try {
            await api(`/api/accounts/${a.id}/action`, {
              method: 'POST',
              body: JSON.stringify({ action: 'unsuspend' }),
            });
            modalClose();
            toast('Unsuspend queued');
            renderPage();
          } catch (e) {
            toast(e.message);
          }
        },
        package: async () => {
          const packages = await api('/api/packages');
          openModal(
            'Change package',
            a.domain,
            field(
              'packageId',
              'Package',
              a.packageId,
              'text',
              true,
              packages.items.map((p) => ({ value: p.id, label: p.name })),
            ),
            async (v) => {
              const { warning } = await api(`/api/accounts/${a.id}/action`, {
                method: 'POST',
                body: JSON.stringify({ action: 'change_package', packageId: Number(v.packageId) }),
              });
              modalClose();
              toast('Package change queued', warning);
              renderPage();
            },
          );
        },
        quota: () =>
          openModal(
            'Change disk quota',
            a.domain,
            field('quotaMb', 'Disk quota MB (0 = unlimited)', a.quotaOverrideMb ?? '', 'number'),
            async (v) => {
              await api(`/api/accounts/${a.id}/action`, {
                method: 'POST',
                body: JSON.stringify({ action: 'change_quota', quotaMb: Number(v.quotaMb) }),
              });
              modalClose();
              toast('Quota change queued');
              renderPage();
            },
          ),
        ip: async () => {
          // The addresses its own server has. Without an answer the address can still be typed.
          const { items } = await api(`/api/server/addresses?node=${a.nodeId}`).catch(() => ({ items: [] }));
          const free = items.filter((i) => i.interface && !i.address.includes(':') && !i.reserved);
          if (free.length && !free.some((i) => i.address === a.ipAddress)) free.unshift({ address: a.ipAddress });
          openModal(
            'Change account IP',
            a.domain,
            (free.length
              ? field(
                  'ipAddress',
                  'IPv4 address',
                  a.ipAddress,
                  'text',
                  true,
                  free.map((i) => ({
                    value: i.address,
                    label: !i.interface
                      ? i.address
                        ? `${i.address} (now, not offered on this server)`
                        : 'Choose an address'
                      : i.main
                        ? `${i.address} (main address, shared)`
                        : i.accountCount
                          ? `${i.address} (${i.accountCount} ${i.accountCount === 1 ? 'account' : 'accounts'})`
                          : `${i.address} (free)`,
                  })),
                )
              : '') +
              field(
                'other',
                free.length ? 'Or another IPv4 address, when a router in front of the server has it' : 'IPv4 address',
                free.length ? '' : a.ipAddress,
                'text',
                !free.length,
              ) +
              '<p class="small muted">New addresses are added under Networking &gt; IP addresses.</p>',
            async (v) => {
              const { warning } = await api(`/api/accounts/${a.id}/action`, {
                method: 'POST',
                body: JSON.stringify({ action: 'change_ip', ipAddress: v.other || v.ipAddress }),
              });
              modalClose();
              toast('IP change queued', warning);
              renderPage();
            },
          );
        },
        features: () =>
          openModal(
            `Feature list: ${a.domain}`,
            'Per-account feature-list override. The package default applies when this is empty.',
            field(
              'featureListId',
              'Feature list',
              a.featureListId || featureOptions[0]?.value || '',
              'text',
              true,
              featureOptions,
            ),
            async (v) => {
              await api(`/api/accounts/${a.id}/action`, {
                method: 'POST',
                body: JSON.stringify({ action: 'change_features', featureListId: Number(v.featureListId) }),
              });
              toast('Feature list updated');
              renderPage();
            },
          ),
        logdays: async () => {
          const path = `/api/account/log-retention?accountId=${a.id}`;
          const r = await api(path);
          openModal(
            `Web log retention: ${a.domain}`,
            "Rotated access and error logs of the account's sites older than this are deleted each day. It can only shorten what the server keeps.",
            field('days', 'Days (0 = as the server)', String(r.days), 'number'),
            async (v) => {
              await api(path, { method: 'PUT', body: JSON.stringify({ days: Number(v.days) }) });
              toast('Saved');
            },
          );
        },
        terminate: () => terminateModal(a, 'Administrator action'),
        forcepw: () => forcePassword(a),
        outmail: () => outgoingMailModal(a),
        transfer: async () => {
          try {
            await (
              await import('./account-transfer.js')
            ).accountTransfer(a, { api, esc, field, openModal, toast, activity, renderPage });
          } catch (error) {
            toast(error.message);
          }
        },
        cache: async () => {
          const c = await api(`/api/accounts/${a.id}/cache`);
          openModal(
            `Page cache: ${a.domain}`,
            'NGINX page cache for every site of this account (NGINX + Apache stack). Tick "Clear cache now" to empty it.',
            `<label class="small" style="display:flex;gap:7px;align-items:center"><input type="checkbox" name="enabled" ${c.enabled ? 'checked' : ''}> Enable page cache</label>${field('ttl', 'Cache TTL seconds', c.ttl || 600, 'number')}<label class="small" style="display:flex;gap:7px;align-items:center;margin-top:10px"><input type="checkbox" name="purge"> Clear cache now</label>`,
            async (v) => {
              const form = document.getElementById('modal-form');
              const r = await api(`/api/accounts/${a.id}/cache`, {
                method: 'PATCH',
                body: JSON.stringify({ enabled: form.enabled.checked, ttl: Number(v.ttl) }),
              });
              let msg = `Cache ${r.enabled ? 'enabled' : 'disabled'} for ${r.sites} site(s)`;
              if (form.purge.checked) {
                const p = await api(`/api/accounts/${a.id}/cache/purge`, { method: 'POST' });
                msg += ` · cleared for ${p.cleared} site(s)`;
              }
              modalClose();
              toast(msg);
            },
          );
        },
        edit: () =>
          openModal('Edit account', a.domain, field('notes', 'Notes', a.notes || '', 'textarea', false), async (v) => {
            await api(`/api/accounts/${a.id}`, { method: 'PATCH', body: JSON.stringify({ notes: v.notes }) });
            toast('Saved');
            renderPage();
          }),
      };
      acts[action]?.();
    };
  });
}

// outgoingMailModal holds or releases one account's outgoing mail or one of its mailboxes, and
// lists, filters, sends or deletes the mail kept (mail_outhold.go, mail_outhold_auto.go).
async function outgoingMailModal(a, q = '') {
  const url = `/api/accounts/${a.id}/outgoing-mail`;
  const st = await api(`${url}?${new URLSearchParams({ q })}`);
  const rows = st.messages
    .map(
      (m) =>
        `<tr><td><input type="checkbox" class="oh-pick" value="${esc(m.id)}" aria-label="Select"></td><td class="small">${esc(m.time)}</td><td class="small">${esc(m.sender)}</td><td class="small">${esc(m.recipient)}</td><td class="small">${esc(m.subject)}${m.reason ? ` <span class="muted">(${esc(m.reason)})</span>` : ''}</td></tr>`,
    )
    .join('');
  const matching = st.matching ?? st.count;
  const list = st.count
    ? `<div style="display:flex;gap:8px;align-items:end;margin-bottom:6px"><div class="field" style="flex:1;margin:0"><label>Filter (sender, recipient, subject, reason)</label><input id="oh-q" value="${esc(q)}"></div><button type="button" class="btn" id="oh-filter">Filter</button></div>
      <p class="small">${esc(st.count)} message(s) kept${q ? `, ${esc(matching)} matching` : ''}${matching > st.messages.length ? `, newest ${esc(st.messages.length)} shown` : ''}.</p>
      <div class="table-wrap" style="max-height:260px;overflow:auto"><table><thead><tr><th><input type="checkbox" id="oh-all" aria-label="Select all shown"></th><th>Time</th><th>From</th><th>To</th><th>Subject</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="muted">No kept message matches.</td></tr>'}</tbody></table></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px"><button type="button" class="btn sm" id="oh-send-sel">Send selected</button><button type="button" class="btn sm danger" id="oh-del-sel">Delete selected</button>${q && matching ? `<button type="button" class="btn sm" id="oh-send-q">Send all ${esc(matching)} matching</button><button type="button" class="btn sm danger" id="oh-del-q">Delete all ${esc(matching)} matching</button>` : ''}</div>`
    : '<p class="small muted">No mail kept.</p>';
  const boxes = (st.mailboxes || [])
    .map(
      (b) =>
        `<li class="small">${esc(b.mailbox)}${b.auto ? ` <span class="badge warn">held automatically: ${esc(b.reason)}</span>` : ''} <button type="button" class="btn sm" data-oh-unhold="${esc(b.mailbox)}">Stop holding</button></li>`,
    )
    .join('');
  const free = (st.accountMailboxes || []).filter((m) => !(st.mailboxes || []).some((b) => b.mailbox === m));
  const boxPart = st.held
    ? ''
    : `<div style="margin-top:10px"><div class="stat-label">Hold one mailbox</div>${boxes ? `<ul style="margin:4px 0">${boxes}</ul>` : ''}${
        free.length
          ? `<div style="display:flex;gap:6px;align-items:center"><input id="oh-box-q" placeholder="Search" style="width:140px"><select id="oh-box">${free.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('')}</select><button type="button" class="btn sm" id="oh-box-hold">Hold this mailbox</button></div><p class="small muted" style="margin:4px 0 0">Only mail sent with that mailbox's login (mail apps, webmail) is kept; the site's scripts still send.</p>`
          : ''
      }</div>`;
  const pull = st.pull;
  const pullPart =
    st.held || (st.mailboxes || []).length
      ? `<p class="small">${pull ? (pull.running ? "Moving this account's mail out of the mail queue…" : `Mail queue: ${esc(pull.moved)} message(s) moved here${pull.left ? `, ${esc(pull.left)} still on hold in the mail queue` : ''}${pull.error ? ` (${esc(pull.error)})` : ''}.`) : ''} <button type="button" class="btn sm" id="oh-pull">Move queued mail here</button></p>`
      : '';
  const dropped = st.dropped
    ? `<p class="small"><span class="badge danger">${esc(st.dropped)} dropped</span> since the agent started: the kept mail was full (10,000 messages).</p>`
    : '';
  openModal(
    `Outgoing mail: ${a.domain}`,
    st.releasing
      ? 'Kept mail is being sent right now. Open this again in a minute.'
      : st.held
        ? `Held since ${st.since}${st.auto ? ` automatically (${st.reason})` : ''}. Mail this account sends (its mailboxes over SMTP, its scripts and cron) is kept here instead of leaving.`
        : 'Mail this account sends leaves normally. Holding keeps it here until you send or delete it.',
    `${dropped}${pullPart}${list}${boxPart}<div class="grid cols-2" style="margin-top:10px">${st.held || st.count || (st.mailboxes || []).length ? `<button type="button" class="btn primary" id="oh-release">${st.held || (st.mailboxes || []).length ? 'Release all and send kept mail' : 'Send all kept mail'}</button>` : ''}<button type="button" class="btn${st.held ? '' : ' danger'}" id="oh-hold">${st.held ? 'Update held domains' : 'Hold the whole account'}</button>${st.count ? '<button type="button" class="btn danger" id="oh-discard">Delete all kept mail</button>' : ''}</div>`,
    async () => modalClose(),
    'Close',
  );
  const act = async (body, confirmText) => {
    if (confirmText && !confirm(confirmText)) return;
    try {
      const r = await api(url, { method: 'POST', body: JSON.stringify(body) });
      if (r.sent !== undefined) toast(`${r.sent} sent${r.failed ? ` · ${r.failed} failed (still kept)` : ''}`);
      else if (r.discarded !== undefined) toast(`${r.discarded} message(s) deleted`);
      else toast('Saved');
      outgoingMailModal(a, body.action === 'release' || body.action === 'discard' ? '' : q);
    } catch (e) {
      toast(e.message);
    }
  };
  const on = (id, fn) => document.getElementById(id) && (document.getElementById(id).onclick = fn);
  const picked = () => [...document.querySelectorAll('.oh-pick:checked')].map((c) => c.value);
  const filter = () => outgoingMailModal(a, document.getElementById('oh-q').value.trim());
  on('oh-filter', filter);
  const qIn = document.getElementById('oh-q');
  if (qIn)
    qIn.onkeydown = (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        filter();
      }
    };
  on('oh-all', () => {
    const v = document.getElementById('oh-all').checked;
    document.querySelectorAll('.oh-pick').forEach((c) => (c.checked = v));
  });
  const withPicked = (action, text) => () => {
    const ids = picked();
    if (!ids.length) return toast('Select messages first');
    act({ action, ids }, text?.(ids.length));
  };
  on('oh-send-sel', withPicked('send'));
  on(
    'oh-del-sel',
    withPicked('delete', (n) => `Delete the ${n} selected message(s)? This cannot be undone.`),
  );
  on('oh-send-q', () => act({ action: 'send', q }, `Send all ${matching} kept message(s) matching "${q}"?`));
  on('oh-del-q', () =>
    act({ action: 'delete', q }, `Delete all ${matching} kept message(s) matching "${q}"? This cannot be undone.`),
  );
  on('oh-pull', () => act({ action: 'pull' }));
  on('oh-hold', () => act({ action: 'hold' }));
  on('oh-release', () =>
    act({ action: 'release' }, `Send the ${st.count} kept message(s) and stop every hold on ${a.domain}?`),
  );
  on('oh-discard', () =>
    act(
      { action: 'discard' },
      `Delete all ${st.count} kept message(s) of ${a.domain}, and its mail left on hold in the mail queue? This cannot be undone.`,
    ),
  );
  if (document.getElementById('oh-box')) {
    selectSearch('oh-box-q', 'oh-box', (v) => (document.getElementById('oh-box').value = v));
    on('oh-box-hold', () => act({ action: 'holdMailbox', mailbox: document.getElementById('oh-box').value }));
  }
  document
    .querySelectorAll('[data-oh-unhold]')
    .forEach((b) => (b.onclick = () => act({ action: 'unholdMailbox', mailbox: b.dataset.ohUnhold })));
}

// Hosting account actions menu: [value, label]. The value is the acts key in renderAccounts.
const ACCOUNT_ACTIONS = [
  ['suspend', 'Suspend'],
  ['unsuspend', 'Unsuspend'],
  ['package', 'Change package'],
  ['quota', 'Change quota'],
  ['logdays', 'Web log retention'],
  ['ip', 'Change IP'],
  ['transfer', 'Move to another server'],
  ['features', 'Feature list'],
  ['cache', 'Page cache'],
  ['outmail', 'Outgoing mail'],
  ['edit', 'Edit notes'],
  ['forcepw', 'Force password change'],
  ['terminate', 'Terminate'],
];

// Opens the account panel (port 2083) in a new tab with a one-time sign-in link; this tab stays the admin panel.
async function loginAsAccount(a) {
  const tab = window.open('', '_blank'); // opened on the click itself, so popup blockers allow it
  try {
    const r = await api(`/api/accounts/${a.id}/login`, { method: 'POST' });
    if (tab) {
      // The account panel is a less trusted page: it must not reach this admin tab through
      // window.opener.
      tab.opener = null;
      tab.location.href = r.url;
    } else {
      location.href = r.url;
    }
  } catch (e) {
    if (tab) tab.close();
    toast(e.message);
  }
}

// Interactive root shell: xterm.js in the page, a WebSocket to otonod, a PTY in the agent.
let adminTerm = null; // { ws, term, onResize } of the open terminal, closed when the page changes
function closeAdminTerminal() {
  if (!adminTerm) return;
  const t = adminTerm;
  adminTerm = null;
  try {
    t.ws.close();
  } catch {}
  window.removeEventListener('resize', t.onResize);
  t.term.dispose();
}

// Closes the shell when the user leaves the Terminal page. The address names the page being opened;
// state.route still names the one being left, until renderPage.
// routeChanged runs on every page change (link, quick-jump, back and forward).
function routeChanged() {
  if (location.pathname !== '/terminal') closeAdminTerminal();
  if (!state.setup) renderPage(); // the setup wizard has no pages of its own
}

// navigate opens a panel page by path (/dns?zone=1) without reloading the app.
function navigate(path) {
  if (location.pathname + location.search !== path) history.pushState(null, '', path);
  routeChanged();
}

// Links to panel pages are plain <a href="/route">: a click opens the page in place, while
// middle-click, Ctrl-click and "open in new tab" load the same address from the server, which
// serves the app for every path outside /api/ and /assets/.
document.addEventListener('click', (e) => {
  const a = e.target.closest?.('a[href^="/"]');
  if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  const href = a.getAttribute('href');
  if (a.target || a.hasAttribute('download') || /^\/(\/|api\/|assets\/|webmail)/.test(href)) return;
  e.preventDefault();
  navigate(href);
});

// rootTerminalCard: the root terminal's on/off switch for the selected server, placed above the
// shell. On needs the administrator's password and a code from the root terminal
// authenticator, which root sets up over SSH; off needs nothing.
async function rootTerminalCard(content) {
  content
    .querySelector('.card')
    .insertAdjacentHTML('beforebegin', '<div class="card" id="rt-card" style="margin-bottom:14px"></div>');
  const card = document.getElementById('rt-card');
  const nodeId = () => Number(document.getElementById('term-node')?.value || 0);
  const draw = async () => {
    let st;
    try {
      st = await api(`/api/server/root-terminal?nodeId=${nodeId()}`);
    } catch (e) {
      card.innerHTML = `<h2>Root terminal</h2><p class="small" style="color:var(--danger)">${esc(e.message)}</p>`;
      return;
    }
    let state;
    if (st.enabled)
      state = st.permanent
        ? 'on (turned on over SSH, until the file is removed)'
        : `on until ${new Date(st.expiresAt * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
    else state = st.setUp ? 'off' : 'off, not set up';
    const locked = st.lockedUntil
      ? `<p class="small" style="color:var(--danger)">Locked after wrong codes until ${esc(new Date(st.lockedUntil * 1000).toLocaleTimeString())}.</p>`
      : '';
    const setup = st.setUp
      ? ''
      : `<p class="small">To allow turning it on here, run on the server as root over SSH: <span class="mono">${esc(st.setupCommand)}</span>, and add the code it prints to an authenticator app.</p>`;
    card.innerHTML = `<h2>Root terminal</h2><p class="small muted">Off unless turned on. Turning it on needs your password and a code from the root terminal authenticator (separate from your sign-in 2FA). Every administrator is e-mailed. A shell already open keeps running when it turns off.</p><p class="small">State: <strong>${esc(state)}</strong></p>${locked}${setup}<div style="display:flex;gap:8px;flex-wrap:wrap">${st.enabled ? '<button class="btn" id="rt-off">Turn off</button>' : ''}${st.setUp ? `<button class="btn${st.enabled ? '' : ' primary'}" id="rt-on">${st.enabled ? 'Extend' : 'Turn on'}</button>` : ''}</div>`;
    const off = document.getElementById('rt-off');
    if (off)
      off.onclick = async () => {
        off.disabled = true;
        try {
          await api('/api/server/root-terminal', {
            method: 'POST',
            body: JSON.stringify({ nodeId: nodeId(), action: 'disable' }),
          });
          toast('Root terminal off');
        } catch (e) {
          toast(e.message);
        }
        draw();
      };
    const on = document.getElementById('rt-on');
    if (on)
      on.onclick = () =>
        openModal(
          'Turn on the root terminal',
          'Code from the root terminal authenticator, not your sign-in 2FA.',
          field('password', 'Your password', '', 'password') +
            field('code', 'Root terminal code') +
            field('minutes', 'Minutes (1 to 60)', '30', 'number'),
          async (v) => {
            await api('/api/server/root-terminal', {
              method: 'POST',
              body: JSON.stringify({
                nodeId: nodeId(),
                action: 'enable',
                password: v.password,
                code: v.code,
                minutes: Number(v.minutes),
              }),
            });
            toast('Root terminal on');
            draw();
          },
        );
  };
  const select = document.getElementById('term-node');
  if (select) select.addEventListener('change', draw);
  draw();
}

// forAccount: the account owner's own shell (normal or jailed, chosen by the administrator).
async function renderAdminTerminal(content, forAccount = false) {
  closeAdminTerminal();
  const nodes = forAccount ? [] : (await api('/api/nodes?ready=1')).items || [];
  content.innerHTML = forAccount
    ? head('Terminal', 'An interactive shell in your account, starting in your home directory.')
    : head(
        'Terminal',
        'An interactive root shell on the selected server. Opening and closing a session is written to the audit log.',
      );
  content.innerHTML += `<div class="card"><div class="alert">${forAccount ? 'The shell closes after 15 minutes without input, after 8 hours, or when you sign out. Programs you started in it stop when it closes.' : 'This is a root shell. It closes after 15 minutes without input, after 8 hours, or when you sign out.'}</div>
    <div style="display:flex;gap:8px;margin:10px 0;flex-wrap:wrap;align-items:center">${forAccount ? '' : `<select id="term-node" aria-label="Server">${nodes.map((n) => `<option value="${n.id}">${esc(n.name)}</option>`).join('')}</select>`}<button class="btn primary" id="term-connect">Connect</button><button class="btn" id="term-close" disabled>Disconnect</button><span class="small muted" id="term-state">Not connected</span></div>
    <div id="term-box" style="height:65vh;min-height:300px;background:var(--term-bg);border-radius:8px;padding:6px"></div></div>`;
  if (!forAccount) rootTerminalCard(content);
  if (!document.getElementById('xterm-css'))
    document.head.insertAdjacentHTML(
      'beforeend',
      '<link id="xterm-css" rel="stylesheet" href="/assets/vendor/xterm.css">',
    );
  const [{ Terminal }, { FitAddon }] = await Promise.all([
    import('./vendor/xterm.js'),
    import('./vendor/addon-fit.js'),
  ]);
  const stateEl = document.getElementById('term-state');
  const btnClose = document.getElementById('term-close');
  const connect = () => {
    closeAdminTerminal();
    const box = document.getElementById('term-box');
    box.innerHTML = '';
    const term = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      theme: termTheme(),
      scrollback: 5000,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(box);
    fit.fit();
    // The WebSocket goes to the same host and sends the session cookie; otonod refuses it from any
    // other origin. No token goes in the URL.
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsPath = forAccount
      ? `/api/account/terminal/ws?cols=${term.cols}&rows=${term.rows}`
      : `/api/server/terminal/ws?nodeId=${encodeURIComponent(document.getElementById('term-node').value || 0)}&cols=${term.cols}&rows=${term.rows}`;
    const ws = new WebSocket(`${proto}//${location.host}${wsPath}`);
    ws.binaryType = 'arraybuffer';
    const onResize = () => {
      fit.fit();
    };
    const mine = { ws, term, onResize };
    adminTerm = mine;
    window.addEventListener('resize', onResize);
    ws.onopen = () => {
      stateEl.textContent = 'Connected';
      btnClose.disabled = false;
      term.focus();
    };
    ws.onmessage = (e) => term.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data));
    ws.onclose = () => {
      // A newer connection took over: leave its status line alone.
      if (adminTerm !== mine) return;
      stateEl.textContent = 'Disconnected';
      btnClose.disabled = true;
      term.write('\r\n[session closed]\r\n');
    };
    ws.onerror = () => {
      stateEl.textContent = 'Connection failed';
    };
    term.onData((d) => {
      // Wire format: 'd' + typed data, and 'r' + cols,rows when the window size changes.
      if (ws.readyState === 1) ws.send('d' + d);
    });
    term.onResize(({ cols, rows }) => {
      if (ws.readyState === 1) ws.send(`r${cols},${rows}`);
    });
  };
  document.getElementById('term-connect').onclick = connect;
  btnClose.onclick = () => {
    if (adminTerm) adminTerm.ws.close();
  };
  connect();
}

// ---- Reseller pages: accounts, packages, resources and the dashboard ------------------------
async function renderResellerPage(route, content) {
  if (route === 'security') return renderAccountPage('security', content);
  if (route === 'accounts') {
    const data = await api('/api/reseller/accounts');
    const { bulkAccounts } = await import('./bulk-accounts.js');
    content.innerHTML = head(
      'My accounts',
      'Accounts owned by your reseller profile.',
      `<button class="btn primary" id="reseller-add-account">Create account</button>`,
    );
    content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Domain</th><th>User</th><th>Package</th><th>IP</th><th>Status</th><th></th></tr></thead><tbody>${data.items.map((a) => `<tr><td><strong>${esc(a.domain)}</strong></td><td>${esc(a.username)}</td><td>${esc(a.package)}</td><td class="mono">${esc(a.ipAddress)}</td><td>${badge(a.status)}</td><td><button class="btn sm" data-reseller-account="${a.id}">Manage</button></td></tr>`).join('') || '<tr><td colspan="6" class="muted">No accounts.</td></tr>'}</tbody></table></div>`;
    bulkAccounts(content, data.items, extraUI(), data.reseller);
    document.getElementById('reseller-add-account').onclick = async () => {
      const [packages, nodes, overview] = await Promise.all([
        api('/api/reseller/packages'),
        api('/api/reseller/nodes'),
        api('/api/reseller/overview'),
      ]);
      if (!nodes.items.length) {
        toast('No server takes new accounts now: ask the administrator');
        return;
      }
      openModal(
        'Create reseller account',
        `${overview.accountCount} / ${overview.maxAccounts || '∞'} accounts used.`,
        field('domain', 'Primary domain') +
          field('email', 'Owner email', '', 'email') +
          field('username', 'Linux username (blank = from domain)', '', 'text', false) +
          field('password', 'Initial password', '', 'password') +
          field(
            'packageId',
            'Package',
            packages.items[0]?.id,
            'text',
            true,
            packages.items.map((p) => ({ value: p.id, label: p.name })),
          ) +
          field(
            'nodeId',
            'Server',
            nodes.items[0]?.id,
            'text',
            true,
            nodes.items.map((n) => ({ value: n.id, label: n.name })),
          ) +
          field(
            'ipAddress',
            'Delegated IP',
            overview.ips[0] || '',
            'text',
            true,
            overview.ips.map((ip) => ({ value: ip, label: ip })),
          ),
        async (v) => {
          await api('/api/reseller/accounts', {
            method: 'POST',
            body: JSON.stringify({ ...v, packageId: Number(v.packageId), nodeId: Number(v.nodeId) }),
          });
          toast('Account queued');
          renderPage();
        },
      );
    };
    content.querySelectorAll('[data-reseller-account]').forEach(
      (b) =>
        (b.onclick = () => {
          const a = data.items.find((x) => String(x.id) === b.dataset.resellerAccount);
          openModal(
            `Manage ${a.domain}`,
            'Reseller-scoped lifecycle.',
            `<div class="grid cols-2"><button class="btn" id="ra-suspend">Suspend</button><button class="btn" id="ra-unsuspend">Unsuspend</button><button class="btn" id="ra-package">Change package</button><button class="btn" id="ra-forcepw">Force password change</button><button class="btn danger" id="ra-terminate">Terminate</button></div>`,
            async () => {},
          );
          document.getElementById('ra-forcepw').onclick = () => forcePassword(a);
          document.getElementById('ra-package').onclick = async () => {
            const packages = await api('/api/reseller/packages');
            openModal(
              'Change package',
              a.domain,
              field(
                'packageId',
                'Package',
                packages.items[0]?.id,
                'text',
                true,
                packages.items.map((p) => ({ value: p.id, label: p.name })),
              ),
              async (v) => {
                await api(`/api/accounts/${a.id}/action`, {
                  method: 'POST',
                  body: JSON.stringify({ action: 'change_package', packageId: Number(v.packageId) }),
                });
                toast('Package change queued');
                renderPage();
              },
            );
          };
          document.getElementById('ra-suspend').onclick = async () => {
            await api(`/api/accounts/${a.id}/action`, {
              method: 'POST',
              body: JSON.stringify({ action: 'suspend', reason: 'Reseller action' }),
            });
            modalClose();
            toast('Suspend queued');
            renderPage();
          };
          document.getElementById('ra-unsuspend').onclick = async () => {
            try {
              await api(`/api/accounts/${a.id}/action`, {
                method: 'POST',
                body: JSON.stringify({ action: 'unsuspend' }),
              });
              modalClose();
              toast('Unsuspend queued');
              renderPage();
            } catch (e) {
              toast(e.message);
            }
          };
          document.getElementById('ra-terminate').onclick = () => terminateModal(a, 'Reseller action');
        }),
    );
    return;
  }
  if (route === 'rpackages') return renderResellerPackages(content);
  if (resellerNavGate[route]) return renderResellerCustomer(route, content);
  const data = await api('/api/reseller/overview');
  if (route === 'resources') {
    content.innerHTML = head('IPs & nameservers', 'Resources delegated to your reseller profile.');
    content.innerHTML += `<div class="grid cols-2"><div class="card"><h2>Nameservers</h2><p class="mono">${esc(data.nameserver1 || '—')}</p><p class="mono">${esc(data.nameserver2 || '—')}</p></div><div class="card"><h2>Delegated IPs</h2>${data.ips.map((ip) => `<p class="mono">${esc(ip)}</p>`).join('') || '<p class="muted small">No IPs delegated.</p>'}</div></div>`;
    return;
  }
  content.innerHTML =
    head(
      `Welcome back, ${state.user.username}`,
      data.company || 'Reseller overview',
      `<a class="btn primary" href="/accounts?do=reseller-add-account">${svg('plus')}Create account</a>`,
    ) +
    `<div class="grid cols-3">${statCard('Accounts', `${data.accountCount} / ${data.maxAccounts || '∞'}`, 'Used of your limit', '/accounts')}${statCard('Disk used', `${fmt(data.diskUsedMb)} MB`, `limit ${data.maxDiskMb ? fmt(data.maxDiskMb) + ' MB' : 'unlimited'}`)}${statCard('IPs', data.ips.length, `NS ${esc(data.nameserver1 || '—')} · ${esc(data.nameserver2 || '—')}`, '/resources')}</div>` +
    `<h2 class="section-title">Common tasks</h2>${quickActions()}<h2 class="section-title">All tools</h2>${toolDirectory()}`;
}

// renderResellerCustomer: the DNS, SSL or backup page of one customer's account, with a picker.
async function renderResellerCustomer(route, content) {
  const accounts = (await api('/api/reseller/accounts')).items.filter((a) =>
    ['active', 'suspended'].includes(a.status),
  );
  if (!accounts.length) {
    content.innerHTML = head('No accounts', 'Create an account first; its DNS, SSL and backups are managed here.');
    return;
  }
  state.resellerAccount =
    accounts.find((a) => String(a.id) === sessionStorage.getItem('otono-reseller-account')) || accounts[0];
  if (route === 'dns') await renderDNS(content);
  else if (route === 'ssl') await renderCertificates(content);
  else await renderAccountPage('backups', content);
  // Uploading a backup needs the customer's File Manager.
  document.getElementById('account-backup-upload')?.remove();
  content.insertAdjacentHTML(
    'afterbegin',
    `<label class="small" style="display:block;margin-bottom:14px">Customer account <input id="reseller-customer-q" type="search" placeholder="Search" style="max-width:180px"> <select id="reseller-customer" style="max-width:260px">${accounts.map((a) => `<option value="${esc(a.id)}" ${a === state.resellerAccount ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`,
  );
  const pick = (id) => {
    sessionStorage.setItem('otono-reseller-account', id); // a reload keeps the customer
    history.replaceState(null, '', `/${route}`); // an open zone belongs to the account before
    renderPage();
  };
  document.getElementById('reseller-customer').onchange = (e) => pick(e.target.value);
  selectSearch('reseller-customer-q', 'reseller-customer', pick);
}

// ---- Admin: resellers (/resellers) ---------------------------------------------------------
async function renderResellers(content) {
  const data = await api('/api/resellers');
  content.innerHTML = head(
    'Resellers',
    'Delegated account ownership, limits, nameservers and IP pools.',
    `<button class="btn primary" id="add-reseller">New reseller</button>`,
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Company</th><th>Login</th><th>Accounts</th><th>Disk limit</th><th>Nameservers</th><th>IPs</th><th>Status</th><th></th></tr></thead><tbody>${data.items.map((r) => `<tr><td><strong>${esc(r.company || r.username)}</strong></td><td>${esc(r.username)}<div class="small muted">${esc(r.email)}</div></td><td>${r.accountCount} / ${r.maxAccounts || '∞'}</td><td>${fmt(r.diskUsedMb)} / ${r.maxDiskMb ? fmt(r.maxDiskMb) : '∞'} MB</td><td class="small">${esc(r.nameserver1 || '—')}<br>${esc(r.nameserver2 || '—')}</td><td class="mono small">${r.ips.map(esc).join('<br>') || '<span class="muted" data-i18n>none</span>'}</td><td>${badge(r.status)}</td><td><button class="btn sm" data-add-ip="${r.id}">Add IP</button> <button class="btn sm" data-edit-reseller="${r.id}">Edit</button></td></tr>`).join('') || '<tr><td colspan="8" class="muted">No resellers.</td></tr>'}</tbody></table></div>`;
  document.getElementById('add-reseller').onclick = () =>
    openModal(
      'New reseller',
      'Creates a reseller login, limits, nameservers and IP pool.',
      field('username', 'Login username') +
        field('email', 'Email', '', 'email') +
        field('password', 'Password', '', 'password') +
        field('company', 'Company', '', 'text', false) +
        field('maxAccounts', 'Max accounts', '10', 'number') +
        field('maxDiskMb', 'Max disk MB', '102400', 'number') +
        field('maxBandwidthMb', 'Max bandwidth MB (0 = unlimited)', '0', 'number') +
        field('nameserver1', 'Nameserver 1', 'ns1.example.net') +
        field('nameserver2', 'Nameserver 2', 'ns2.example.net') +
        field('ips', 'IP pool (comma-separated)', '127.0.0.2') +
        `<div class="field"><label>Privileges (least privilege by default)</label>${data.privileges
          .map(
            (p) =>
              `<label class="small" style="display:flex;gap:6px;align-items:center"><input type="checkbox" name="privileges" value="${esc(p)}" ${p === 'create_accounts' || p === 'suspend_accounts' ? 'checked' : ''}> ${esc(p)}</label>`,
          )
          .join('')}</div>`,
      async (v) => {
        const privileges = [...document.querySelectorAll('input[name=privileges]:checked')].map((x) => x.value);
        await api('/api/resellers', {
          method: 'POST',
          body: JSON.stringify({
            ...v,
            privileges,
            maxAccounts: Number(v.maxAccounts),
            maxDiskMb: Number(v.maxDiskMb),
            maxBandwidthMb: Number(v.maxBandwidthMb),
            ips: v.ips
              .split(',')
              .map((x) => x.trim())
              .filter(Boolean),
          }),
        });
        toast('Reseller created');
        renderPage();
      },
    );
  content.querySelectorAll('[data-add-ip]').forEach(
    (b) =>
      (b.onclick = () =>
        openModal(
          'Delegate IP',
          'Add an IP the reseller may assign to accounts.',
          field('ipAddress', 'IP address', '127.0.0.2') + field('note', 'Note', '', 'text', false),
          async (v) => {
            await api(`/api/resellers/${b.dataset.addIp}/ips`, { method: 'POST', body: JSON.stringify(v) });
            toast('IP delegated');
            renderPage();
          },
        )),
  );
  content.querySelectorAll('[data-edit-reseller]').forEach(
    (b) =>
      (b.onclick = () => {
        const reseller = data.items.find((x) => String(x.id) === b.dataset.editReseller);
        const privilegeChecks = data.privileges
          .map(
            (p) =>
              `<label class="small" style="display:flex;gap:6px;align-items:center"><input type="checkbox" name="privileges" value="${esc(p)}" ${reseller.privileges.includes(p) ? 'checked' : ''}> ${esc(p)}</label>`,
          )
          .join('');
        openModal(
          `Edit ${reseller.username}`,
          reseller.company || 'Reseller limits, nameservers and privileges.',
          field('company', 'Company', reseller.company || '') +
            field('maxAccounts', 'Max accounts', reseller.maxAccounts, 'number') +
            field('maxDiskMb', 'Max disk MB', reseller.maxDiskMb, 'number') +
            field('maxBandwidthMb', 'Max bandwidth MB', reseller.maxBandwidthMb, 'number') +
            field('nameserver1', 'Nameserver 1', reseller.nameserver1 || '') +
            field('nameserver2', 'Nameserver 2', reseller.nameserver2 || '') +
            `<div class="field"><label>Privileges</label><div class="grid cols-2">${privilegeChecks}</div></div>`,
          async (v) => {
            const privileges = [...document.querySelectorAll('input[name=privileges]:checked')].map((x) => x.value);
            await api(`/api/resellers/${reseller.id}`, {
              method: 'PATCH',
              body: JSON.stringify({
                ...v,
                maxAccounts: Number(v.maxAccounts),
                maxDiskMb: Number(v.maxDiskMb),
                maxBandwidthMb: Number(v.maxBandwidthMb),
                privileges,
              }),
            });
            toast('Reseller updated');
            renderPage();
          },
        );
      }),
  );
}

// ---- Admin: packages (/packages) -----------------------------------------------------------
const mailLimitText = (n) => (n === null ? 'server-wide limit' : n ? `${fmt(n)} an hour` : 'no limit');
// mailLimitField: empty is the server-wide number, which the API takes as -1.
const mailLimitField = (value) =>
  field(
    'mailPerHour',
    'Mail per hour from scripts and programs (0 = no limit, empty = server-wide limit)',
    value,
    'number',
    false,
  );
const mailLimitValue = (text) => (String(text ?? '').trim() === '' ? -1 : Number(text));
async function renderPackages(content) {
  const [data, features] = await Promise.all([api('/api/packages'), api('/api/feature-lists')]);
  const featureOptions = features.items.map((f) => ({ value: f.id, label: f.name }));
  content.innerHTML = head(
    'Packages',
    'Resource limits and default feature lists.',
    `<button class="btn primary" id="add-package">New package</button>`,
  );
  content.innerHTML += `<div class="grid cols-2">${data.items.map((p) => `<div class="card"><div style="display:flex;justify-content:space-between"><h2>${esc(p.name)}</h2>${p.isDefault ? '<span class="badge ok">default</span>' : ''}</div><p class="small muted">${esc(p.description)}</p><div class="small">${fmt(p.diskMb)} MB disk · ${fmt(p.bandwidthMb)} MB bandwidth · ${p.maxDomains} domains · ${p.maxDatabases} DB · ${p.maxInodes ? fmt(p.maxInodes) + ' inodes' : 'unlimited inodes'}${p.resellerId ? ' · reseller package' : ''}</div><div class="small">Mail from scripts: <strong>${mailLimitText(p.mailPerHour)}</strong></div><div class="small">Feature list: <strong>${esc(p.featureList || 'none')}</strong></div><div style="margin-top:10px"><button class="btn sm" data-package-features="${p.id}">Features</button> <button class="btn sm" data-package-mail="${p.id}">Mail limit</button> <button class="btn sm" data-delete-package="${p.id}">Delete</button></div></div>`).join('')}</div>`;
  const make = () =>
    openModal(
      'New package',
      'Resource, LVE limits and default feature list.',
      field('name', 'Name') +
        field('description', 'Description', '', 'text', false) +
        field('diskMb', 'Disk MB', String(tweak('packages.default_disk_mb', 10240)), 'number') +
        field('bandwidthMb', 'Bandwidth MB', String(tweak('packages.default_bandwidth_mb', 102400)), 'number') +
        field('maxDomains', 'Domains', '5', 'number') +
        field('maxDatabases', 'Databases', '5', 'number') +
        field('maxInodes', 'Max inodes (files; 0 = unlimited)', '0', 'number') +
        mailLimitField('') +
        field('featureListId', 'Feature list', featureOptions[0]?.value || '', 'text', true, featureOptions),
      async (v) => {
        await api('/api/packages', {
          method: 'POST',
          body: JSON.stringify({
            ...v,
            diskMb: Number(v.diskMb),
            bandwidthMb: Number(v.bandwidthMb),
            maxDomains: Number(v.maxDomains),
            maxDatabases: Number(v.maxDatabases),
            maxInodes: Number(v.maxInodes),
            mailPerHour: mailLimitValue(v.mailPerHour),
            featureListId: Number(v.featureListId),
          }),
        });
        toast('Package created');
        renderPage();
      },
    );
  document.getElementById('add-package').onclick = make;
  content.querySelectorAll('[data-package-features]').forEach(
    (b) =>
      (b.onclick = () => {
        const pkg = data.items.find((x) => String(x.id) === b.dataset.packageFeatures);
        openModal(
          `Feature list: ${pkg.name}`,
          'Package default feature list.',
          field(
            'featureListId',
            'Feature list',
            pkg.featureListId || featureOptions[0]?.value || '',
            'text',
            true,
            featureOptions,
          ),
          async (v) => {
            await api(`/api/packages/${pkg.id}/features`, {
              method: 'POST',
              body: JSON.stringify({ featureListId: Number(v.featureListId) }),
            });
            toast('Package feature list updated');
            renderPage();
          },
        );
      }),
  );
  content.querySelectorAll('[data-package-mail]').forEach(
    (b) =>
      (b.onclick = () => {
        const pkg = data.items.find((x) => String(x.id) === b.dataset.packageMail);
        openModal(
          `Mail limit: ${pkg.name}`,
          'Mail that scripts (PHP mail(), sendmail) and programs on the server send without signing in, per account. An account can have its own limit under Isolation.',
          mailLimitField(pkg.mailPerHour ?? ''),
          async (v) => {
            await api(`/api/packages/${pkg.id}`, {
              method: 'PATCH',
              body: JSON.stringify({ ...pkg, mailPerHour: mailLimitValue(v.mailPerHour) }),
            });
            toast('Mail limit saved; it is being applied');
            renderPage();
          },
        );
      }),
  );
  content.querySelectorAll('[data-delete-package]').forEach(
    (b) =>
      (b.onclick = async () => {
        try {
          if (!confirm('Delete this package?')) return;
          await api(`/api/packages/${b.dataset.deletePackage}`, { method: 'DELETE' });
          toast('Deleted');
          renderPage();
        } catch (e) {
          toast(e.message);
        }
      }),
  );
}

// ---- File manager (/files) -----------------------------------------------------------------
let fileState = { accountId: null, path: '.' };

// fileBreadcrumb: the path as links, one per folder, each part escaped. fileState above keeps the
// folder (and, for an administrator, the account) between renders.
function fileBreadcrumb(accountId, path) {
  const parts = String(path || '.')
    .split('/')
    .filter((x) => x && x !== '.');
  let acc = '';
  const base = `<a href="#" data-fm-path=".">home</a>`;
  return (
    base +
    parts
      .map((p) => {
        acc = acc ? acc + '/' + p : p;
        return ` / <a href="#" data-fm-path="${esc(acc)}">${esc(p)}</a>`;
      })
      .join('')
  );
}

// fmFormatHtml: lays out HTML one block tag per line, indented by two spaces per level. Inline
// tags (a, b, span, img, ...) stay in the line with their text, so the page renders the same;
// the contents of script, style, pre and textarea, comments and <?php ?> blocks are kept as they are.
// shortcut: a layout aid, not a validator; unbalanced or odd markup is laid out as it comes.
const fmInlineTags = new Set(
  'a abbr b bdi bdo br cite code data dfn em i img input kbd label mark q s samp small span strong sub sup time u var wbr button select'.split(
    ' ',
  ),
);
const fmVoidTags = new Set('area base br col embed hr img input link meta param source track wbr'.split(' '));
const fmRawTags = new Set(['script', 'style', 'pre', 'textarea']);
function fmFormatHtml(source) {
  const out = [];
  let depth = 0;
  let line = '';
  let open = -1; // out index of the last open tag, while nothing followed it on its own line
  const pad = () => '  '.repeat(Math.max(0, depth));
  const flush = () => {
    if (line.trim()) out.push(pad() + line.trim());
    line = '';
  };
  // Comments, <?php ?> and <!DOCTYPE>, then tags (quoted attributes may hold '>'), then text.
  const tokenRE = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<![^>]*>|<\/?[a-zA-Z][\w:-]*(?:"[^"]*"|'[^']*'|[^'">])*>|[^<]+|</g;
  let m;
  while ((m = tokenRE.exec(source))) {
    const tok = m[0];
    const tag = /^<(\/?)([a-zA-Z][\w:-]*)/.exec(tok);
    if (!tag) {
      if (tok.startsWith('<!') || tok.startsWith('<?')) {
        flush();
        out.push(pad() + tok.trim());
        open = -1;
      } else line += tok.replace(/\s+/g, ' ');
      continue;
    }
    const name = tag[2].toLowerCase();
    const closing = tag[1] === '/';
    if (fmInlineTags.has(name)) {
      line += tok;
      continue;
    }
    if (!closing && fmRawTags.has(name)) {
      // Everything up to the matching end tag stays exactly as it is.
      const end = source.toLowerCase().indexOf(`</${name}`, tokenRE.lastIndex);
      const stop = end < 0 ? source.length : source.indexOf('>', end) + 1 || source.length;
      flush();
      out.push(pad() + source.slice(m.index, stop));
      open = -1;
      tokenRE.lastIndex = stop;
      continue;
    }
    if (closing && open === out.length - 1) {
      // <li>One</li>, <title>T</title>: short content stays on the line of its tags.
      out[open] += line.trim() + tok;
      line = '';
      depth--;
      open = -1;
      continue;
    }
    flush();
    open = -1;
    if (closing) {
      depth--;
      out.push(pad() + tok);
    } else {
      out.push(pad() + tok);
      if (!fmVoidTags.has(name) && !tok.endsWith('/>')) {
        depth++;
        open = out.length - 1;
      }
    }
  }
  flush();
  return out.join('\n') + '\n';
}

// renderFiles: the File Manager. A click selects a row, Ctrl+click adds or removes one, Shift+click
// selects a range; the toolbar and the right-click menu act on the selection. An account works in
// its own home (/api/account/files); the branch that passes an accountId (/api/files) is for
// administrators.
//
// File and folder names come from the account. They are escaped in the list and are sent to the API
// only inside JSON bodies or through encodeURIComponent. Viewing never renders a file as a page on
// the panel's origin: text goes into a read-only editor, pictures into an <img> that loads the download address.
const fmArchiveRE = /\.(zip|tar|tar\.gz|tgz|tar\.bz2|tbz2?|gz|bz2)$/i;
// View shows these in the browser's own player; everything else as read-only text (at most 2 MB).
// SVG is shown as text: as a picture it would need its own type, and its code is what one edits.
const fmMediaKinds = {
  img: ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'avif'],
  video: ['mp4', 'm4v', 'webm', 'ogv', 'mov'],
  audio: ['mp3', 'wav', 'ogg', 'oga', 'm4a', 'aac', 'flac', 'opus'],
};
const fmMediaKind = (name) => {
  const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
  return Object.keys(fmMediaKinds).find((k) => fmMediaKinds[k].includes(ext)) || '';
};
async function renderFiles(content) {
  const imageUI = await import('./web-pages.js');
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  if (isAccount) {
    const overview = await api('/api/account/overview');
    accountId = overview.accountId;
  } else {
    accounts = await api('/api/accounts');
    if (!fileState.accountId && accounts.items.length) fileState.accountId = accounts.items[0].id;
    accountId = Number(fileState.accountId || 0);
  }
  const base = isAccount ? '/api/account/files' : '/api/files';
  const acct = isAccount ? '?' : `?accountId=${accountId}&`;
  const listing = await api(`${base}${acct}path=${encodeURIComponent(fileState.path || '.')}`);
  const items = listing.items;
  const here = listing.path || '.';
  const join = (dir, name) => (dir && dir !== '.' ? dir + '/' : '') + name;
  const crumb = fileBreadcrumb(accountId, listing.path);
  const post = (suffix, payload) =>
    api(`${base}/${suffix}`, { method: 'POST', body: JSON.stringify(isAccount ? payload : { accountId, ...payload }) });
  const downloadHref = (filePath) => `${base}/download${acct}path=${encodeURIComponent(filePath)}`;
  // Within one render the selection is a set of indexes into items. Between renders it is kept
  // by path, and only while the folder stays the same: a new or removed file shifts the indexes.
  if (fileState.selDir !== here) {
    fileState.selDir = here;
    fileState.selPaths = [];
    fileState.anchorPath = '';
  }
  const sel = new Set(items.map((f, i) => (fileState.selPaths.includes(f.path) ? i : -1)).filter((i) => i >= 0));
  fileState.anchor = items.findIndex((f) => f.path === fileState.anchorPath);
  const chosen = () => [...sel].sort((a, b) => a - b).map((i) => items[i]);

  content.innerHTML = head(
    'File Manager',
    isAccount
      ? 'Browse, edit and upload files under your hosting account. Click to select, Ctrl+click or Shift+click for more, right-click for actions.'
      : 'Browse, edit, upload and manage files under account homes.',
    `<button class="btn" id="fm-new">New</button> <button class="btn primary" id="fm-upload">Upload</button> <button class="btn" id="fm-download">Download</button> <button class="btn" id="fm-compress">Compress</button> <button class="btn" id="fm-extract">Extract</button> <button class="btn" id="fm-images">Pictures</button> <button class="btn danger" id="fm-delete">Delete</button>`,
  );
  const accountPicker = isAccount
    ? ''
    : `<label class="small">Account <select id="fm-account">${accounts.items.map((a) => `<option value="${a.id}" ${Number(a.id) === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`;
  const icon = (f) => (f.type === 'dir' ? '📁' : f.type === 'symlink' ? '🔗' : '📄');
  content.innerHTML += `<div class="card"><div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">${accountPicker}<span class="mono small">${crumb}</span><span class="small muted" id="fm-count"></span></div><div class="table-wrap" style="margin-top:10px"><table class="fm-table"><thead><tr><th style="width:28px"><input type="checkbox" id="fm-all" aria-label="Select all"></th><th>Name</th><th>Type</th><th>Size</th><th>Mode</th><th>Modified</th><th></th></tr></thead><tbody>${
    items
      .map(
        (f, i) =>
          `<tr data-fm-row="${i}"><td><input type="checkbox" data-fm-check="${i}" aria-label="Select ${esc(f.name)}"></td><td>${f.type === 'dir' ? `<a href="#" data-fm-dir="${esc(f.path)}">${icon(f)} ${esc(f.name)}</a>` : `${icon(f)} ${esc(f.name)}`}</td><td>${esc(f.type)}</td><td>${f.size}</td><td class="mono small"><a href="#" data-fm-chmod="${i}" title="Change permissions">${esc(f.mode)}</a></td><td class="small">${new Date(f.modified).toLocaleString()}</td><td style="white-space:nowrap">${f.type === 'dir' ? `<button class="btn sm" data-fm-privacy="${esc(f.path)}">Privacy</button> ` : ''}<button class="btn sm" data-fm-more="${i}" aria-label="Actions for ${esc(f.name)}">⋯</button></td></tr>`,
      )
      .join('') || '<tr><td colspan="7" class="muted">Empty directory.</td></tr>'
  }</tbody></table></div></div>`;

  // ---- selection ----
  const paint = () => {
    content.querySelectorAll('[data-fm-row]').forEach((tr) => {
      const on = sel.has(Number(tr.dataset.fmRow));
      tr.classList.toggle('selected', on);
      tr.querySelector('[data-fm-check]').checked = on;
    });
    const list = chosen();
    fileState.selPaths = list.map((f) => f.path);
    fileState.anchorPath = items[fileState.anchor]?.path || '';
    const all = document.getElementById('fm-all');
    all.checked = items.length > 0 && sel.size === items.length;
    document.getElementById('fm-count').textContent = list.length ? `${list.length} selected` : '';
    for (const id of ['fm-download', 'fm-compress', 'fm-delete']) document.getElementById(id).disabled = !list.length;
    document.getElementById('fm-images').disabled = !imageUI.canEditImages(list);
    document.getElementById('fm-extract').disabled = !(
      list.length === 1 &&
      list[0].type === 'file' &&
      fmArchiveRE.test(list[0].name)
    );
  };
  const pick = (i, e) => {
    if (e.shiftKey && fileState.anchor >= 0) {
      if (!(e.ctrlKey || e.metaKey)) sel.clear();
      const [a, b] = [Math.min(fileState.anchor, i), Math.max(fileState.anchor, i)];
      for (let k = a; k <= b; k++) sel.add(k);
    } else if (e.ctrlKey || e.metaKey) {
      sel.has(i) ? sel.delete(i) : sel.add(i);
      fileState.anchor = i;
    } else {
      sel.clear();
      sel.add(i);
      fileState.anchor = i;
    }
    paint();
  };
  content.querySelectorAll('[data-fm-row]').forEach((tr) => {
    const i = Number(tr.dataset.fmRow);
    tr.onclick = (e) => {
      if (e.target.closest('a,button,input')) return;
      pick(i, e);
    };
    tr.ondblclick = (e) => {
      if (e.target.closest('a,button,input')) return;
      const f = items[i];
      if (f.type === 'dir') {
        fileState.path = f.path;
        renderPage();
      } else viewFile(f).catch((error) => toast(error.message));
    };
    tr.oncontextmenu = (e) => {
      e.preventDefault();
      // A right-click on a selected row keeps the selection; on another row it selects that row.
      if (!sel.has(i)) {
        sel.clear();
        sel.add(i);
        fileState.anchor = i;
        paint();
      }
      openMenu(e.clientX, e.clientY);
    };
  });
  content.querySelectorAll('[data-fm-check]').forEach(
    (box) =>
      (box.onclick = (e) => {
        const i = Number(box.dataset.fmCheck);
        if (e.shiftKey) return pick(i, { shiftKey: true, ctrlKey: true });
        box.checked ? sel.add(i) : sel.delete(i);
        fileState.anchor = i;
        paint();
      }),
  );
  document.getElementById('fm-all').onclick = (e) => {
    sel.clear();
    if (e.target.checked) items.forEach((_, i) => sel.add(i));
    paint();
  };
  content.querySelectorAll('[data-fm-more]').forEach(
    (b) =>
      (b.onclick = (e) => {
        e.stopPropagation();
        const i = Number(b.dataset.fmMore);
        if (!sel.has(i)) {
          sel.clear();
          sel.add(i);
          fileState.anchor = i;
          paint();
        }
        const r = b.getBoundingClientRect();
        openMenu(r.left, r.bottom);
      }),
  );

  // ---- navigation ----
  if (!isAccount)
    document.getElementById('fm-account').onchange = (e) => {
      fileState.accountId = Number(e.target.value);
      fileState.path = '.';
      renderPage();
    };
  content.querySelectorAll('[data-fm-path],[data-fm-dir]').forEach(
    (a) =>
      (a.onclick = (e) => {
        e.preventDefault();
        fileState.path = a.dataset.fmPath || a.dataset.fmDir;
        renderPage();
      }),
  );

  // ---- right-click menu ----
  function openMenu(x, y) {
    closeMenu();
    const list = chosen();
    const one = list.length === 1 ? list[0] : null;
    const entries = [
      ['download', 'Download', true],
      ['view', 'View', one && one.type === 'file'],
      ['edit', 'Edit', one && one.type === 'file'],
      ['move', 'Move', true],
      ['copy', 'Copy', true],
      ['rename', 'Rename', !!one],
      ['chmod', 'Change permissions', true],
      ['compress', 'Compress', true],
      ['images', 'Picture tools', imageUI.canEditImages(list)],
      ['extract', 'Extract', one && one.type === 'file' && fmArchiveRE.test(one.name)],
      ['delete', 'Delete', true],
    ].filter((e) => e[2]);
    const menu = document.createElement('div');
    menu.className = 'fm-menu';
    menu.id = 'fm-menu';
    menu.setAttribute('role', 'menu');
    menu.innerHTML = entries
      .map(
        ([key, label]) =>
          `<button type="button" role="menuitem" data-fm-act="${key}" class="${key === 'delete' ? 'danger' : ''}">${esc(label)}${list.length > 1 && !['view', 'edit', 'rename', 'extract'].includes(key) ? ` (${list.length})` : ''}</button>`,
      )
      .join('');
    document.body.appendChild(menu);
    // Keep the menu inside the window.
    const w = menu.offsetWidth;
    const h = menu.offsetHeight;
    menu.style.left = Math.max(4, Math.min(x, innerWidth - w - 4)) + 'px';
    menu.style.top = Math.max(4, Math.min(y, innerHeight - h - 4)) + 'px';
    menu.querySelectorAll('[data-fm-act]').forEach(
      (b) =>
        (b.onclick = () => {
          closeMenu();
          Promise.resolve(actions[b.dataset.fmAct](chosen())).catch((error) => toast(error.message));
        }),
    );
    menu.querySelector('button')?.focus();
    setTimeout(() => {
      document.addEventListener('click', closeMenu, { once: true });
      document.addEventListener('keydown', menuKey);
      addEventListener('scroll', closeMenu, { once: true, capture: true });
    });
  }
  function menuKey(e) {
    if (e.key === 'Escape') closeMenu();
  }
  function closeMenu() {
    document.getElementById('fm-menu')?.remove();
    document.removeEventListener('keydown', menuKey);
  }

  // ---- actions ----
  // shortcut: several items are moved, copied, changed or deleted one request each; add a batch
  // agent operation if selections of thousands of files become common.
  async function each(list, fn, done) {
    let failed = 0;
    let last = '';
    for (const f of list) {
      try {
        await fn(f);
      } catch (error) {
        failed++;
        last = `${f.name}: ${error.message}`;
      }
    }
    toast(failed ? `${list.length - failed} done, ${failed} failed. ${last}` : done);
    renderPage();
  }
  function downloadItems(list) {
    const a = document.createElement('a');
    if (list.length === 1 && list[0].type === 'file') a.href = downloadHref(list[0].path);
    else {
      a.href = `${base}/download-archive${acct}format=zip&${list.map((f) => `path=${encodeURIComponent(f.path)}`).join('&')}`;
      // shortcut: the paths travel in the address, which proxies cut at a few KB; send them in a
      // POST body if downloading very large selections matters.
      if (a.href.length > 6000)
        return toast('Too many items for one download: compress them, then download the archive');
      toast('Packing a zip; the download starts when it is ready');
    }
    a.download = '';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }
  // readText returns a file's text and whether it is raw: not UTF-8 text (a binary such as a
  // Dovecot index, or another encoding), shown byte by byte. Saving writes UTF-8, so saving a raw
  // file changes its bytes: the editor warns and asks first.
  async function readText(f) {
    const r = await api(`${base}/read${acct}path=${encodeURIComponent(f.path)}`);
    // The API sends the file as base64 of its bytes. atob gives one character per byte; escape
    // + decodeURIComponent reads those bytes as UTF-8. The save path below does the reverse.
    const bytes = atob(r.content);
    try {
      return { text: decodeURIComponent(escape(bytes)), raw: bytes.includes('\u0000') };
    } catch {
      return { text: bytes, raw: true };
    }
  }
  function hideSubmit() {
    document.getElementById('modal-form').querySelector('button[type=submit]').style.display = 'none';
    document.getElementById('cancel').textContent = 'Close';
  }
  const fmSize = (n) =>
    n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(0)} KB` : `${n} bytes`;
  async function viewFile(f) {
    const kind = fmMediaKind(f.name);
    if (kind) {
      // The panel's own download address: the CSP allows 'self' pictures and media, and
      // <img>, <video> and <audio> never run script. Opened as a page the download is an
      // attachment, so it is never rendered on the panel's origin.
      // shortcut: the download answers no Range requests, so a video plays but cannot jump
      // ahead before it has loaded; add Range support if long videos are viewed here.
      const src = esc(downloadHref(f.path));
      const style = 'max-width:100%;max-height:72vh';
      const tag =
        kind === 'img'
          ? `<img id="fm-media" alt="${esc(f.name)}" src="${src}" style="${style}">`
          : `<${kind} id="fm-media" src="${src}" controls preload="metadata" style="${style}"></${kind}>`;
      openModal(
        `View: ${f.path}`,
        `${fmSize(f.size)}`,
        `<div style="text-align:center">${tag}</div><p class="small muted" id="fm-media-note" hidden>This browser cannot show this file; download it instead.</p>`,
        async () => {},
      );
      hideSubmit();
      const media = document.getElementById('fm-media');
      media.onerror = () => {
        media.remove();
        document.getElementById('fm-media-note').hidden = false;
      };
      return;
    }
    if (f.size > 2 * 1024 * 1024) throw new Error('Too large to view here (2 MB at most); download it instead');
    const { text, raw } = await readText(f);
    openModal(
      `View: ${f.path}`,
      raw ? 'Read only. This file is not text; it is shown byte by byte.' : 'Read only.',
      `<div class="field"><textarea rows="20" class="mono" id="fm-editor" readonly>${esc(text)}</textarea></div>`,
      async () => {},
    );
    hideSubmit();
    const editor = await codeEditor(document.getElementById('fm-editor'), f.path);
    editor?.setOption('readOnly', true);
  }
  async function editFile(f) {
    const { text, raw } = await readText(f);
    let editor = null;
    openModal(
      `Edit: ${f.path}`,
      raw
        ? 'This file is not text (binary or not UTF-8): saving it here will damage it.'
        : 'Saving overwrites the file. Ctrl+F searches, Alt+G jumps to a line.',
      `<div class="field"><textarea name="content" rows="20" class="mono" id="fm-editor">${esc(text)}</textarea></div>`,
      async (v) => {
        if (
          raw &&
          !confirm(`${f.name} is not text. Saving it from the editor changes its bytes and can damage it. Save anyway?`)
        )
          throw new Error('Not saved');
        const value = editor ? editor.getValue() : v.content;
        const encoded = btoa(unescape(encodeURIComponent(value)));
        await post('write', { path: f.path, content: encoded });
        toast('Saved');
        renderPage();
      },
    );
    editor = await codeEditor(document.getElementById('fm-editor'), f.path);
    // Format lays out HTML or JSON in the editor only; nothing changes on disk until Save.
    const kind = /\.html?$/i.test(f.name) ? 'html' : /\.json$/i.test(f.name) ? 'json' : '';
    if (kind) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn';
      button.textContent = 'Format';
      button.title = 'One tag per line, indented; review, then Save';
      button.onclick = () => {
        const value = editor ? editor.getValue() : document.getElementById('fm-editor').value;
        let formatted;
        try {
          formatted = kind === 'json' ? JSON.stringify(JSON.parse(value), null, 2) + '\n' : fmFormatHtml(value);
        } catch (error) {
          return toast(`Not valid JSON: ${error.message}`);
        }
        if (editor) editor.setValue(formatted);
        else document.getElementById('fm-editor').value = formatted;
        toast('Formatted in the editor; Save to keep it');
      };
      document.getElementById('modal-form').querySelector('.actions').prepend(button);
    }
  }
  function moveOrCopy(list, op) {
    const verb = op === 'rename' ? 'Move' : 'Copy';
    openModal(
      `${verb} ${list.length === 1 ? list[0].name : `${list.length} items`}`,
      'Destination folder, relative to the home (. is the home itself). It is created when missing. An item of the same name there is not replaced.',
      field('destination', 'Destination folder', here),
      async (v) => {
        const dest = v.destination.trim().replace(/^\/+|\/+$/g, '') || '.';
        modalClose();
        await each(
          list,
          (f) => post(op, { path: f.path, destination: join(dest, f.name) }),
          `${verb === 'Move' ? 'Moved' : 'Copied'} ${list.length}`,
        );
      },
      verb,
    );
  }
  function chmodItems(list) {
    const bits = [
      ['Owner', 6],
      ['Group', 3],
      ['Others', 0],
    ];
    const rwx = [
      ['Read', 4],
      ['Write', 2],
      ['Execute', 1],
    ];
    const mode = parseInt(list[0].mode, 8) || 0;
    openModal(
      `Permissions: ${list.length === 1 ? list[0].path : `${list.length} items`}`,
      'Folders need Execute to be opened. Files are changed as the account user; folders are not changed recursively.',
      `<table class="small"><thead><tr><th></th>${rwx.map(([l]) => `<th>${l}</th>`).join('')}</tr></thead><tbody>${bits
        .map(
          ([who, shift]) =>
            `<tr><td>${who}</td>${rwx.map(([, bit]) => `<td style="text-align:center"><input type="checkbox" data-bit="${bit << shift}" ${mode & (bit << shift) ? 'checked' : ''}></td>`).join('')}</tr>`,
        )
        .join('')}</tbody></table>${field('mode', 'Mode (octal)', (mode & 0o777).toString(8).padStart(4, '0'))}`,
      async (v) => {
        if (!/^0?[0-7]{3}$/.test(v.mode)) throw new Error('Mode must be three octal digits, like 0755');
        modalClose();
        await each(list, (f) => post('chmod', { path: f.path, mode: v.mode.padStart(4, '0') }), 'Permissions changed');
      },
      'Change',
    );
    // The boxes and the octal field follow each other.
    const form = document.getElementById('modal-form');
    const boxes = [...form.querySelectorAll('[data-bit]')];
    boxes.forEach(
      (x) =>
        (x.onchange = () => {
          const m = boxes.reduce((n, y) => n | (y.checked ? Number(y.dataset.bit) : 0), 0);
          form.mode.value = m.toString(8).padStart(4, '0');
        }),
    );
    form.mode.oninput = () => {
      if (!/^0?[0-7]{3}$/.test(form.mode.value)) return;
      const m = parseInt(form.mode.value, 8);
      boxes.forEach((y) => (y.checked = !!(m & Number(y.dataset.bit))));
    };
  }
  const actions = {
    download: downloadItems,
    view: (list) => viewFile(list[0]),
    edit: (list) => editFile(list[0]),
    move: (list) => moveOrCopy(list, 'rename'),
    copy: (list) => moveOrCopy(list, 'copy'),
    rename: ([f]) =>
      openModal(`Rename: ${f.name}`, 'New name in the same folder.', field('name', 'New name', f.name), async (v) => {
        const name = v.name.trim();
        if (!name || name.includes('/') || name === '.' || name === '..') throw new Error('Enter a name without /');
        await post('rename', { path: f.path, destination: join(here, name) });
        toast('Renamed');
        renderPage();
      }),
    chmod: chmodItems,
    delete: async (list) => {
      // The dash: a file called "Backups" is a name, not a text of the panel to translate.
      const names = list.slice(0, 10).map((f) => `- ${f.name}`);
      const more = list.length > 10 ? `\n\nand ${list.length - 10} more` : '';
      const question = list.length === 1 ? 'Delete this item?' : `Delete these ${list.length} items?`;
      if (!confirm(`${question}\n\n${names.join('\n')}${more}`)) return;
      await each(list, (f) => post('delete', { path: f.path }), `Deleted ${list.length}`);
    },
    images: (list) => imageUI.imageTools(list, post, extraUI()),
    compress: (list) =>
      openModal(
        `Compress ${list.length === 1 ? list[0].name : `${list.length} items`}`,
        `The archive is made in ${here === '.' ? 'the home folder' : here}. Symlinks are left out.`,
        field('format', 'Format', 'zip', 'select', true, [
          { value: 'zip', label: 'zip' },
          { value: 'tar.gz', label: 'tar.gz' },
        ]) + field('name', 'Archive name (without extension)', list.length === 1 ? list[0].name : 'archive'),
        async (v) => {
          const name = v.name.trim().replace(/\.(zip|tar\.gz)$/i, '');
          if (!name || name.includes('/')) throw new Error('Enter a name without /');
          const r = await post('archive', {
            path: list[0].path,
            paths: list.map((f) => f.path),
            format: v.format,
            name: `${name}.${v.format}`,
            destination: here,
          });
          toast(`Created ${r.path}`);
          renderPage();
        },
        'Compress',
      ),
    extract: ([f]) =>
      openModal(
        `Extract: ${f.name}`,
        'Files of the same name in the folder are replaced. Archives with links, or with entries that leave the folder, are refused.',
        field('destination', 'Into folder', here),
        async (v) => {
          const r = await post('extract', { path: f.path, destination: v.destination.trim() || here });
          toast(`Extracted into ${r.path || 'the home folder'}`);
          renderPage();
        },
        'Extract',
      ),
  };

  // ---- toolbar ----
  document.getElementById('fm-new').onclick = () =>
    openModal(
      'New file or folder',
      `Inside ${here === '.' ? 'the home folder' : here}`,
      field('kind', 'Type', 'file', 'select', true, [
        { value: 'file', label: 'File' },
        { value: 'dir', label: 'Folder' },
      ]) + field('name', 'Name'),
      async (v) => {
        const name = v.name.trim();
        if (!name || name.includes('/') || name === '.' || name === '..') throw new Error('Enter a name without /');
        if (v.kind === 'dir') await post('mkdir', { path: join(here, name) });
        else await post('write', { path: join(here, name), content: '', create: true });
        toast(v.kind === 'dir' ? 'Folder created' : 'File created');
        renderPage();
      },
      'Create',
    );
  document.getElementById('fm-upload').onclick = () => {
    openModal(
      'Upload files',
      `Into ${here === '.' ? 'the home folder' : here}. Streamed, no fixed size limit; a file of the same name is replaced.`,
      `<div class="field"><label>Files</label><input type="file" name="file" multiple></div>`,
      async () => {
        const files = document.getElementById('modal-form').file.files;
        if (!files.length) throw new Error('Choose a file');
        const fd = new FormData();
        for (const file of files) fd.append('file', file);
        // Plain fetch, not api(): the browser must set the multipart Content-Type with its
        // boundary. The CSRF header is added by hand.
        const res = await fetch(`${base}/upload${acct}path=${encodeURIComponent(here)}`, {
          method: 'POST',
          headers: { 'X-CSRF-Token': state.csrf },
          body: fd,
        });
        let data = null;
        try {
          data = await res.json();
        } catch {}
        if (!res.ok) throw new Error(data?.error?.message || 'Upload failed');
        toast(files.length === 1 ? 'Uploaded' : `Uploaded ${files.length} files`);
        renderPage();
      },
      'Upload',
    );
  };
  document.getElementById('fm-download').onclick = () => sel.size && actions.download(chosen());
  document.getElementById('fm-compress').onclick = () => sel.size && actions.compress(chosen());
  document.getElementById('fm-extract').onclick = () => sel.size === 1 && actions.extract(chosen());
  document.getElementById('fm-images').onclick = () => sel.size && actions.images(chosen());
  document.getElementById('fm-delete').onclick = () => sel.size && actions.delete(chosen());
  paint();
  content.querySelectorAll('[data-fm-chmod]').forEach(
    (a) =>
      (a.onclick = (e) => {
        e.preventDefault();
        chmodItems([items[Number(a.dataset.fmChmod)]]);
      }),
  );
  content.querySelectorAll('[data-fm-privacy]').forEach(
    (b) =>
      (b.onclick = async () => {
        const target = b.dataset.fmPrivacy;
        const privacyBase = isAccount ? '/api/account/files/privacy' : '/api/files/privacy';
        const q = isAccount
          ? `?path=${encodeURIComponent(target)}`
          : `?accountId=${accountId}&path=${encodeURIComponent(target)}`;
        const status = await api(`${privacyBase}${q}`);
        const users = (status.users || []).join(', ') || 'none'; // openModal escapes it
        openModal(
          `Directory privacy: ${target}`,
          status.enabled ? `Enabled. Users: ${users}` : 'Protect this directory with HTTP Basic authentication.',
          status.enabled
            ? '<p class="muted">Remove protection below.</p>'
            : field('username', 'Username') + field('password', 'Password', '', 'password'),
          async (v) => {
            if (status.enabled) return;
            await api(privacyBase, {
              method: 'POST',
              body: JSON.stringify(isAccount ? { path: target, ...v } : { accountId, path: target, ...v }),
            });
            toast('Directory protected');
            renderPage();
          },
        );
        if (status.enabled)
          document.getElementById('modal-form').querySelector('button[type=submit]').style.display = 'none';
        if (status.enabled) {
          const button = document.createElement('button');
          button.type = 'button';
          button.className = 'btn danger';
          button.textContent = 'Remove protection';
          button.onclick = async () => {
            await api(privacyBase, {
              method: 'DELETE',
              body: JSON.stringify(isAccount ? { path: target } : { accountId, path: target }),
            });
            toast('Directory protection removed');
            renderPage();
          };
          document.getElementById('modal-form').querySelector('.actions').prepend(button);
        }
      }),
  );
}

// ---- Admin: PHP versions and php.ini (/php) ------------------------------------------------
async function renderPHP(content) {
  const [versions, sites] = await Promise.all([api('/api/php/versions'), api('/api/sites')]);
  content.innerHTML = head(
    'PHP versions & INI',
    'The PHP version of each site, and php.ini settings and extensions per version. PHP-FPM serves Apache and NGINX sites; lsphp serves OpenLiteSpeed sites. Install more versions under PHP stacks.',
  );
  // One version at a time: pick it first, then its settings and extensions.
  const keyOf = (v) => `${v.version}/${v.handler}`;
  const chosen =
    versions.items.find((v) => keyOf(v) === state.phpAdminVersion) ||
    versions.items.find((v) => v.default) ||
    versions.items[0];
  // Redirects and aliases run no PHP of their own; a suspended site is applied again when it comes back.
  const phpSites = sites.items.filter(
    (x) =>
      (!state.server || x.nodeId === state.server) &&
      !['redirect', 'alias'].includes(x.type) &&
      !['suspended', 'terminated'].includes(x.status),
  );
  // Every site in one table, so that the old versions among hundreds are found at a glance.
  const defaultVersion = (versions.items.find((v) => v.default) || {}).version || '';
  const installed = new Set(versions.items.map((v) => v.version));
  const older = (v) => phpVersionBelow(v, defaultVersion);
  const view = (state.phpSites ||= { filter: '', q: '', picked: new Set() });
  const counts = {};
  phpSites.forEach((x) => (counts[x.phpVersion] = (counts[x.phpVersion] || 0) + 1));
  const filters = [
    ['', `All · ${phpSites.length}`],
    ['older', `Older than PHP ${defaultVersion} · ${phpSites.filter((x) => older(x.phpVersion)).length}`],
    ...Object.keys(counts)
      .sort((a, b) => (phpVersionBelow(a, b) ? -1 : 1))
      .map((v) => [v, `PHP ${v} · ${counts[v]}`]),
  ];
  if (!filters.some(([key]) => key === view.filter)) view.filter = '';
  if (phpSites.length) {
    content.innerHTML += `<div class="card" style="margin-bottom:14px"><h2>PHP version of each site</h2><div id="php-sites-filters" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">${filters.map(([key, label]) => `<button class="btn" data-php-filter="${esc(key)}">${esc(label)}</button>`).join('')}</div><input id="php-sites-q" aria-label="Search sites" placeholder="Search domain or account" value="${esc(view.q)}" style="width:260px;margin-bottom:10px"><div class="table-wrap" style="max-height:420px"><table><thead><tr><th style="width:32px"><input type="checkbox" id="php-sites-all" aria-label="Select all sites shown"></th><th>Site</th><th>Account</th><th>PHP version</th></tr></thead><tbody id="php-sites-rows"></tbody></table></div><p class="small muted" id="php-sites-note"></p><div style="display:flex;gap:12px;flex-wrap:wrap;align-items:center"><span class="small" id="php-sites-count"></span><label class="small">Change to <select id="php-sites-version">${versions.items
      .map((v) => v.version)
      .filter((v, i, all) => all.indexOf(v) === i)
      .map((v) => `<option value="${esc(v)}" ${v === defaultVersion ? 'selected' : ''}>PHP ${esc(v)}</option>`)
      .join(
        '',
      )}</select></label><button class="btn primary" id="php-sites-save">Change version</button></div><p class="small muted">Tick sites, then change them together. A site keeps its version when the chosen one is not installed for its web server. Install more under PHP stacks.</p></div>`;
  }
  content.innerHTML += `<div class="card" style="margin-bottom:14px"><label class="small">Settings of PHP version <select id="php-admin-version">${versions.items.map((v) => `<option value="${esc(keyOf(v))}" ${v === chosen ? 'selected' : ''}>PHP ${esc(v.version)} · ${esc(phpHandlerLabel(v.handler))}${v.default ? ' (default)' : ''}</option>`).join('')}</select></label></div>`;
  for (const version of chosen ? [chosen] : []) {
    const key = `${version.version}/${version.handler}`;
    const ext = await api(
      `/api/php/extensions?version=${encodeURIComponent(version.version)}&handler=${encodeURIComponent(version.handler)}`,
    ).catch(() => ({ modules: [], installed: [] }));
    const fields = ['memory_limit', 'upload_max_filesize', 'post_max_size', 'max_execution_time', 'display_errors'];
    content.innerHTML += `<div class="card" style="margin-bottom:14px"><h2>PHP ${esc(version.version)} <span class="badge">${esc(phpHandlerLabel(version.handler))}</span> ${version.default ? '<span class="badge ok">default</span>' : ''}</h2><div class="small muted mono">${esc(version.binary)} · ${esc(version.iniPath)}</div><div class="grid cols-3" style="margin-top:12px">${fields.map((k) => `<div class="field"><label>${esc(k)}</label><input data-php-key="${esc(k)}" data-php-version="${esc(key)}" value="${esc(version.ini?.[k] ?? '')}"></div>`).join('')}</div><button class="btn primary" data-save-php="${esc(key)}">Save and apply php.ini</button><h2 style="margin-top:18px">Extensions</h2><div class="grid cols-3">${ext.modules.map((m) => `<div class="small" style="display:flex;gap:10px;align-items:center"><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" data-ext="${esc(m.name)}" data-version="${esc(key)}" ${m.enabled ? 'checked' : ''}> ${esc(m.name)}</label></div>`).join('') || '<span class="muted small">No extension ini files found.</span>'}</div><p class="small muted">Loaded modules: ${esc(ext.installed.join(', '))}</p></div>`;
  }
  if (phpSites.length) {
    const shownMax = 300; // rows drawn at once; the search and the filters narrow the rest
    const matching = () => {
      const q = view.q.trim().toLowerCase();
      return phpSites.filter(
        (x) =>
          (!view.filter || (view.filter === 'older' ? older(x.phpVersion) : x.phpVersion === view.filter)) &&
          (!q ||
            x.domain.toLowerCase().includes(q) ||
            String(x.account || '')
              .toLowerCase()
              .includes(q)),
      );
    };
    const draw = () => {
      const rows = matching();
      const shown = rows.slice(0, shownMax);
      document.getElementById('php-sites-rows').innerHTML =
        shown
          .map((x) => {
            const state = !installed.has(x.phpVersion)
              ? '<span class="badge danger" data-i18n>not installed</span>'
              : older(x.phpVersion)
                ? '<span class="badge warn">older</span>'
                : '';
            return `<tr><td><input type="checkbox" data-php-site="${Number(x.id)}" aria-label="Select ${esc(x.domain)}" ${view.picked.has(x.id) ? 'checked' : ''}></td><td>${esc(x.domain)}</td><td class="small muted">${esc(x.account || '')}</td><td>PHP ${esc(x.phpVersion)} ${state}</td></tr>`;
          })
          .join('') || '<tr><td colspan="4" class="muted small">No site matches.</td></tr>';
      document.getElementById('php-sites-note').textContent =
        rows.length > shown.length
          ? `${shown.length} of ${rows.length} sites shown: narrow the search to see the rest.`
          : '';
      document.getElementById('php-sites-all').checked = shown.length > 0 && shown.every((x) => view.picked.has(x.id));
      document.getElementById('php-sites-count').textContent = `${view.picked.size} selected`;
      document
        .querySelectorAll('[data-php-filter]')
        .forEach((b) => b.classList.toggle('primary', b.dataset.phpFilter === view.filter));
      document.querySelectorAll('[data-php-site]').forEach(
        (box) =>
          (box.onchange = () => {
            view.picked[box.checked ? 'add' : 'delete'](Number(box.dataset.phpSite));
            draw();
          }),
      );
    };
    document.querySelectorAll('[data-php-filter]').forEach(
      (b) =>
        (b.onclick = () => {
          view.filter = b.dataset.phpFilter;
          view.picked.clear(); // a tick on a row no longer shown would be changed unseen
          draw();
        }),
    );
    document.getElementById('php-sites-q').oninput = (e) => {
      view.q = e.target.value;
      view.picked.clear();
      draw();
    };
    document.getElementById('php-sites-all').onchange = (e) => {
      matching()
        .slice(0, shownMax)
        .forEach((x) => view.picked[e.target.checked ? 'add' : 'delete'](x.id));
      draw();
    };
    document.getElementById('php-sites-save').onclick = async () => {
      const phpVersion = document.getElementById('php-sites-version').value;
      const picked = phpSites.filter((x) => view.picked.has(x.id) && x.phpVersion !== phpVersion);
      if (!picked.length)
        return toast(view.picked.size ? `Already on PHP ${phpVersion}` : 'Tick the sites to change first');
      const fits = picked.filter((x) => versions.items.some((v) => v.version === phpVersion && phpRunsOn(v, x.engine)));
      const left = picked.length - fits.length;
      if (!fits.length) return toast(`PHP ${phpVersion} is not installed for the web server of these sites`);
      if (
        !confirm(
          `Change ${fits.length} site(s) to PHP ${phpVersion}?${left ? ` ${left} keep their version: PHP ${phpVersion} is not installed for their web server.` : ''}`,
        )
      )
        return;
      let failed = 0;
      for (const x of fits) {
        await api(`/api/sites/${x.id}`, { method: 'PATCH', body: JSON.stringify({ phpVersion }) }).catch(
          () => failed++,
        );
      }
      view.picked.clear();
      toast(`${fits.length - failed} site(s): change to PHP ${phpVersion} queued${failed ? `, ${failed} failed` : ''}`);
      renderPage();
    };
    draw();
  }
  document.getElementById('php-admin-version').onchange = (e) => {
    state.phpAdminVersion = e.target.value;
    renderPage();
  };
  content.querySelectorAll('[data-save-php]').forEach(
    (b) =>
      (b.onclick = async () => {
        const [version, handler] = b.dataset.savePhp.split('/');
        const ini = {};
        content.querySelectorAll(`[data-php-key][data-php-version="${b.dataset.savePhp}"]`).forEach((input) => {
          ini[input.dataset.phpKey] = input.value;
        });
        await api(`/api/php/versions/${encodeURIComponent(version)}?handler=${encodeURIComponent(handler)}`, {
          method: 'PATCH',
          body: JSON.stringify({ ini, extensions: [] }),
        });
        toast('PHP settings queued');
        renderSoon(4000); // a server's own values are kept once it took them
      }),
  );
  content.querySelectorAll('[data-ext]').forEach(
    (input) =>
      (input.onchange = async () => {
        const [version, handler] = input.dataset.version.split('/');
        await api('/api/php/extensions', {
          method: 'POST',
          body: JSON.stringify({ version, handler, extension: input.dataset.ext, enabled: input.checked }),
        });
        toast('Extension change queued');
      }),
  );
}

// A site's engine decides which PHP stack serves it.
// OpenLiteSpeed runs a version LiteSpeed does not build on PHP-FPM: the server says which (openlitespeed).
function phpRunsOn(item, engine) {
  if (engine === 'lsws') return item.handler === 'lsphp'; // LiteSpeed Enterprise runs no PHP-FPM
  return engine === 'openlitespeed' || engine === 'litespeed' ? item.openlitespeed : item.handler === 'fpm';
}

// phpVersionBelow: whether PHP version a ("8.1") is lower than b.
function phpVersionBelow(a, b) {
  const [x, y] = [a, b].map((v) => String(v).split('.').map(Number));
  return x[0] < y[0] || (x[0] === y[0] && (x[1] || 0) < (y[1] || 0));
}

// phpHandlerLabel: the name shown for a PHP handler.
function phpHandlerLabel(handler) {
  return handler === 'lsphp' ? 'lsphp · OpenLiteSpeed' : 'PHP-FPM · Apache/NGINX';
}

// ---- Admin: PHP stacks (/phpstack) ---------------------------------------------------------
async function renderPHPStack(content) {
  content.innerHTML =
    head('PHP stacks', 'Repositories, OpenLiteSpeed and additional PHP versions.') +
    '<p class="muted small">Checking the server…</p>';
  const st = await api('/api/php/stack?available=1');
  const installed = st.installed || [];
  const has = (v, h) => installed.some((r) => r.version === v && r.handler === h);
  const runtimeRows = installed
    .map(
      (r) =>
        `<tr><td>PHP ${esc(r.version)}</td><td>${esc(phpHandlerLabel(r.handler))}</td><td class="mono small">${esc(r.binary)}</td><td>${r.system ? '<span class="small muted" data-i18n>system</span>' : `<button class="btn sm danger" data-stack="remove" data-v="${esc(r.version)}" data-h="${esc(r.handler)}">Remove</button>`}</td></tr>`,
    )
    .join('');
  // A dropdown, not one button per version: the Remi/LiteSpeed lists can be long.
  const avail = (h) => {
    const vs = ((st.available || {})[h] || []).filter((v) => !has(v, h));
    return vs.length
      ? `<select id="stack-pick-${esc(h)}">${vs.map((v) => `<option value="${esc(v)}">PHP ${esc(v)}</option>`).join('')}</select> <button class="btn sm" data-stack="install" data-pick="${esc(h)}" data-h="${esc(h)}">Install</button>`
      : '<span class="small muted" data-i18n>none</span>';
  };
  content.innerHTML =
    head(
      'PHP stacks',
      'Apache and NGINX sites run PHP-FPM (system PHP 8.3 plus Remi versions). OpenLiteSpeed sites run LiteSpeed lsphp as the account user.',
    ) +
    `<div class="card"><h2>Repositories</h2>
      <p>Remi (remi-safe): ${st.remi ? badge('active') : `<button class="btn sm" data-stack="enable-remi">Enable</button>`}</p>
      <p>LiteSpeed (OpenLiteSpeed, lsphp): ${st.litespeed ? badge('active') : `<button class="btn sm" data-stack="enable-litespeed">Enable</button>`}</p>
      <p class="small muted">Remi adds only parallel phpXY collections; the LiteSpeed repository is limited to openlitespeed and lsphp packages and pinned to LiteSpeed's signing key. OpenLiteSpeed itself is installed by the web server switch (Server configuration).</p></div>
    <div class="card" style="margin-top:14px"><h2>Installed PHP</h2><div class="table-wrap"><table><thead><tr><th>Version</th><th>Stack</th><th>Binary</th><th></th></tr></thead><tbody>${runtimeRows}</tbody></table></div>
      <p style="margin-top:12px">Install PHP-FPM: ${st.remi ? avail('fpm') : '<span class="small muted">enable Remi first</span>'}</p>
      <p>Install lsphp: ${st.litespeed ? avail('lsphp') : '<span class="small muted">enable LiteSpeed first</span>'}</p></div>
    ${
      (st.task?.log || []).length
        ? `<div class="card" style="margin-top:14px"><h2>${st.task.busy ? 'Progress' : 'Log of the last change'}: ${esc(st.task.title || '')}</h2>${st.task.error ? `<p class="small" style="color:var(--danger)">Failed: ${esc(st.task.error)}</p>` : ''}<pre id="php-log" class="mono small" style="max-height:300px;overflow:auto;white-space:pre-wrap">${esc(st.task.log.join('\n'))}</pre></div>`
        : '<pre id="php-log" class="mono small" style="display:none;max-height:300px;overflow:auto;white-space:pre-wrap;margin-top:14px"></pre>'
    }`;
  // Follows the agent's progress log while a change runs (the POST waits for the whole change).
  const followLog = (reloadAtEnd) => {
    let on = true;
    const tick = async () => {
      if (!on) return;
      const box = content.querySelector('#php-log');
      if (!box || !box.isConnected) return;
      const now = await api('/api/php/stack').catch(() => null);
      if (reloadAtEnd && now?.task && !now.task.busy) return renderPage();
      if (now?.task?.log) {
        box.style.display = '';
        const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 4;
        box.textContent = now.task.log.join('\n');
        if (atEnd) box.scrollTop = box.scrollHeight;
      }
      setTimeout(tick, 2000);
    };
    setTimeout(tick, 1000);
    return () => (on = false);
  };
  if (st.task?.busy) followLog(true); // a change started elsewhere or before a reload
  content.querySelectorAll('[data-stack]').forEach(
    (b) =>
      (b.onclick = async () => {
        const { stack, h } = b.dataset;
        const v = b.dataset.pick ? document.getElementById(`stack-pick-${b.dataset.pick}`).value : b.dataset.v;
        const what = {
          'enable-remi': 'Enable the Remi repository?',
          'enable-litespeed': 'Enable the LiteSpeed repository?',
          install: `Install PHP ${v} (${h})?`,
          remove: `Remove PHP ${v} (${h})?`,
        }[stack];
        if (!confirm(`${what}\n\nThis changes server packages and can take a few minutes.`)) return;
        b.disabled = true;
        b.textContent = 'Working…';
        const stop = followLog();
        try {
          await api('/api/php/stack', {
            method: 'POST',
            body: JSON.stringify({ action: stack, version: v || '', handler: h || '', confirm: true }),
          });
          toast('Done');
        } catch (e) {
          toast(e.message);
        }
        stop();
        renderPage();
      }),
  );
}

// chooseMigrationAccounts: the second step of a cPanel transfer through port 2087.
function chooseMigrationAccounts(login, accounts, packages, nodes, ssh) {
  // A direct copy signs in over SSH as root: the administrator compares the key first.
  const direct = login.whmUser === 'root' && login.password && !login.token;
  const sshKey = (ssh.keys || [])[0];
  const sshStep =
    !direct || login.insecure
      ? ''
      : sshKey
        ? `<div class="alert small"><strong>SSH key of the cPanel server</strong> <span>${esc(login.host)}</span><br><code>${esc(sshKey.sha256)}</code> <span>(${esc(sshKey.type)})</span><br>On that server, this command prints the fingerprint of its key:<br><code>ssh-keygen -lf /etc/ssh/ssh_host_${sshKey.type.includes('ed25519') ? 'ed25519' : sshKey.type.includes('ecdsa') ? 'ecdsa' : 'rsa'}_key.pub</code><br>Compare the two. Root's password is sent only to this key.<br><label><input type="checkbox" name="sshOk"> The fingerprint is the same</label></div>`
        : `<div class="alert small">The server's SSH key could not be read. Without it, tick “Use the newest backup already in each home”.<br><span>${esc(ssh.error || '')}</span></div>`;
  openModal(
    `Accounts on ${login.host}`,
    (direct
      ? 'The files and databases of each chosen account are copied straight into a new account here over SSH. Nothing is backed up on the old server first.'
      : 'Each chosen account is backed up in its home on the old server, downloaded, and restored into a new account here. Both servers need free disk space for that. Sign in as root with the password, without a token, to copy directly instead.') +
      ' Owners get a new panel password: set one under Accounts.',
    `<div class="field"><label>Search</label><input id="mig-q" placeholder="User or domain"></div><label class="small"><input type="checkbox" id="mig-all"> All shown</label>
      <div class="table-wrap" style="max-height:320px;overflow:auto"><table><thead><tr><th></th><th>User</th><th>Domain</th><th>Disk</th><th>Plan</th></tr></thead><tbody>${
        accounts
          .map(
            (a) =>
              `<tr data-mig="${esc(`${a.user} ${a.domain}`.toLowerCase())}"><td><input type="checkbox" class="mig-pick" value="${esc(a.user)}" aria-label="${esc(a.user)}" ${a.exists || a.suspended ? 'disabled' : ''}></td><td>${esc(a.user)}</td><td>${esc(a.domain)}${a.exists ? '<div class="small muted" data-i18n>name or domain in use here</div>' : a.suspended ? '<div class="small muted" data-i18n>suspended there</div>' : ''}</td><td class="small">${esc(a.diskUsed)}</td><td class="small">${esc(a.plan)}</td></tr>`,
          )
          .join('') || '<tr><td colspan="5" class="muted">No accounts.</td></tr>'
      }</tbody></table></div>` +
      field(
        'packageId',
        'Package for the new accounts',
        packages[0]?.id,
        'text',
        true,
        packages.map((p) => ({ value: p.id, label: p.name })),
      ) +
      importServer(nodes) +
      '<label class="small"><input type="checkbox" name="useExisting"> Use the newest backup already in each home instead of making a new one</label>' +
      sshStep,
    async (v) => {
      const chosen = [...document.querySelectorAll('.mig-pick:checked')].map((x) => x.value);
      if (!chosen.length) throw new Error('Choose at least one account');
      if (sshStep && !v.useExisting) {
        if (!sshKey || !v.sshOk) throw new Error('Compare the SSH key fingerprint and tick the box first');
        login.sshSha256 = sshKey.sha256;
      }
      await api('/api/migrations/batch', {
        method: 'POST',
        body: JSON.stringify({
          ...login,
          accounts: chosen,
          packageId: Number(v.packageId),
          nodeId: Number(v.nodeId || 0),
          useExisting: Boolean(v.useExisting),
        }),
      });
      toast(`${chosen.length} transfers queued`);
      renderPage();
    },
  );
  const rows = [...document.querySelectorAll('[data-mig]')];
  document.getElementById('mig-q').oninput = (e) => {
    const text = e.target.value.trim().toLowerCase();
    rows.forEach((row) => (row.hidden = !!text && !row.dataset.mig.includes(text)));
  };
  document.getElementById('mig-all').onchange = (e) =>
    rows.forEach((row) => {
      const box = row.querySelector('.mig-pick');
      if (!row.hidden && !box.disabled) box.checked = e.target.checked;
    });
}

const migrationRows = (items) =>
  items
    .map(
      (j) =>
        `<tr><td>${esc(j.kind)}</td><td class="small">${esc(j.sourceHost || '—')} ${esc(j.sourceAccount || '')}</td><td>${esc(j.domain || j.username)}</td><td class="small">${esc(j.server || '—')}</td><td>${badge(j.status === 'tight' ? 'space is tight' : j.status)}</td><td>${j.progress}%</td><td class="small" data-i18n>${esc(j.message)}${j.status === 'tight' ? `<br /><button class="btn" data-restore="${Number(j.id)}" data-how="pieces">Restore in pieces</button> <button class="btn" data-restore="${Number(j.id)}" data-how="exact">Check exactly</button>` : ''}</td><td class="small">${new Date(j.createdAt).toLocaleString()}</td></tr>`,
    )
    .join('') || '<tr><td colspan="8" class="muted">No migrations.</td></tr>';

// ---- Admin: transfers and migration (/migrations) ------------------------------------------
async function renderMigrations(content) {
  const [jobs, accounts, packages, nodes] = await Promise.all([
    api('/api/migrations'),
    api('/api/accounts'),
    api('/api/packages'),
    api('/api/nodes?ready=1'),
  ]);
  content.innerHTML = head(
    'Migration',
    'Move an account from a cPanel server, or restore an account archive copied to /home/backups.',
    `<button class="btn primary" id="mig-transfer">cPanel transfer</button> ${jobs.items.some((j) => j.kind === 'transfer' && j.status === 'queued') ? '<button class="btn" id="mig-cancel">Cancel waiting transfers</button>' : ''} <button class="btn" id="mig-restore">Restore archive</button>`,
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Source</th><th>Account</th><th>Server</th><th>Status</th><th>Progress</th><th>Message</th><th>Created</th></tr></thead><tbody id="mig-rows">${migrationRows(jobs.items)}</tbody></table></div>`;
  document.getElementById('mig-rows').onclick = async (e) => {
    const button = e.target.closest('[data-restore]');
    if (!button) return;
    const { restore, how } = button.dataset;
    const ask =
      how === 'pieces'
        ? 'Restore this account in pieces? The files go straight from the archive into the account, without a complete unpacked copy first. Files and databases that the account has already are replaced by those of the archive. If it stops halfway, the account is left incomplete.'
        : 'Read the whole archive to see how much space it needs? This takes minutes for a large one. If it fits, the restore goes on the normal way: files and databases that the account has already are replaced by those of the archive.';
    if (!confirm(ask)) return;
    await api(`/api/migrations/${restore}/continue`, { method: 'POST', body: JSON.stringify({ how }) });
    toast('Restore queued');
    renderPage();
  };
  // Live while something runs, until the page is left.
  const follow = async (items) => {
    const body = document.getElementById('mig-rows');
    if (!body || !items.some((j) => j.status === 'queued' || j.status === 'running')) return;
    await new Promise((done) => setTimeout(done, 5000));
    if (!body.isConnected) return;
    const next = await api('/api/migrations').catch(() => ({ items })); // a short break in the connection
    body.innerHTML = migrationRows(next.items);
    follow(next.items);
  };
  follow(jobs.items);
  const cancel = document.getElementById('mig-cancel');
  if (cancel)
    cancel.onclick = async () => {
      if (!confirm('Cancel every transfer that has not started?')) return;
      const r = await api('/api/migrations/cancel', { method: 'POST', body: '{}' });
      toast(`${r.cancelled} cancelled`);
      renderPage();
    };
  // One window for both ways in: port 2087 (WHM) lists the server's accounts to choose from, port
  // 2083 (cPanel) transfers the one account that signs in.
  document.getElementById('mig-transfer').onclick = () => {
    openModal(
      'cPanel transfer',
      '',
      field('host', 'cPanel server (host name or IP)') +
        field('port', 'Port', '2087', 'text', true, [
          { value: '2087', label: '2087: WHM, choose from the list of accounts' },
          { value: '2083', label: '2083: cPanel, one account' },
        ]) +
        field('user', 'WHM user', 'root') +
        field('password', 'Password', '', 'password', false) +
        field('token', 'Or an API token instead of the password', '', 'password', false) +
        `<div data-port="2087">${field('sshPort', 'SSH port (root with the password: files and databases are copied directly)', '22', 'number', false)}</div>` +
        '<label class="small"><input type="checkbox" name="insecure"> Accept an untrusted certificate (self-signed, expired or for another name). Someone between the two servers could then read the password.</label>' +
        field('certSha256', 'Or only this certificate: its SHA-256 fingerprint', '', 'text', false) +
        '<div data-port="2083"><label class="small"><input type="checkbox" name="useExisting"> Use the newest backup already in the account\'s home instead of making a new one</label>' +
        importServer(nodes, 'Server for the account') +
        '</div>',
      async (v) => {
        const login = {
          host: v.host,
          password: v.password,
          token: v.token,
          certSha256: v.certSha256,
          insecure: Boolean(v.insecure),
        };
        if (v.port === '2087') {
          Object.assign(login, { whmUser: v.user, sshPort: v.sshPort });
          const found = await api('/api/migrations/accounts', { method: 'POST', body: JSON.stringify(login) });
          setTimeout(
            () =>
              chooseMigrationAccounts(login, found.items || [], packages.items, nodes, {
                keys: found.sshKeys,
                error: found.sshError,
              }),
            0,
          );
          return;
        }
        await api('/api/migrations/transfer', {
          method: 'POST',
          body: JSON.stringify({
            ...login,
            port: v.port,
            cpanelUser: v.user,
            nodeId: Number(v.nodeId || 0),
            useExisting: Boolean(v.useExisting),
          }),
        });
        toast('Transfer queued');
        renderPage();
      },
    );
    const form = document.getElementById('modal-form');
    const port = form.elements.port;
    const user = form.elements.user;
    port.onchange = () => {
      const whm = port.value === '2087';
      modalEl.querySelector('.sub').textContent = whm
        ? 'Sign in to WHM as root, or as a reseller for their own accounts, then choose the accounts. With two-factor authentication only a token works; it needs the list-accts and cpanel-api privileges.'
        : 'Signs in to the account, makes a full backup there and downloads it. Then restore it with Restore archive.';
      user.previousElementSibling.textContent = whm ? 'WHM user' : 'Account user name on the cPanel server';
      if (whm && !user.value) user.value = 'root';
      if (!whm && user.value === 'root') user.value = '';
      form.querySelector('button[type=submit]').textContent = whm ? 'Show accounts' : 'Transfer';
      form.querySelectorAll('[data-port]').forEach((part) => (part.hidden = part.dataset.port !== port.value));
    };
    port.onchange();
  };
  document.getElementById('mig-restore').onclick = async () => {
    const found = await api('/api/migrations/archives');
    const archives = found.items || [];
    const notes = (found.problems || []).map((p) => `<div class="small muted">${esc(p)}</div>`).join('');
    openModal(
      'Restore archive',
      'Copy a full account backup (cpmove-<user>.tar.gz, backup-<date>_<user>.tar.gz, or the file a backup’s Archive button made) to /home/backups as root, then pick it here. An archive on a backup disk or share mounted below /backup is listed too and needs no copy. Leave the target account blank to create a new account.',
      (archives.length
        ? field(
            'archivePath',
            'Archive',
            Math.max(
              0,
              archives.findIndex((x) => x.recognized),
            ),
            'text',
            true,
            archives.map((x, i) => ({
              value: i, // two servers can hold the same path
              label: `${x.name} · ${nodes.items.length > 1 ? `on ${x.server} · ` : ''}${x.recognized ? 'account ' + x.username : 'account not known yet'} · ${Number(x.sizeMb).toFixed(1)} MB`,
            })),
          )
        : '<p class="small">No archive found in /home/backups, /var/backups/otono/migrations or below /backup.</p>') +
        notes +
        field('accountId', 'Existing target account (optional)', '', 'text', false, [
          { value: '', label: 'Create new account' },
          ...accounts.items.map((a) => ({ value: a.id, label: a.domain })),
        ]) +
        field('domain', "New account domain (blank = the archive's main domain)", '', 'text', false) +
        field('email', "New owner email (blank = the archive's contact email)", '', 'email', false) +
        field('username', 'New username (blank = archive user)', '', 'text', false) +
        field('password', 'New password (blank = generated)', '', 'password', false) +
        field(
          'packageId',
          'Package',
          packages.items[0]?.id,
          'text',
          false,
          packages.items.map((p) => ({ value: p.id, label: p.name })),
        ) +
        importServer(nodes),
      async (v) => {
        const r = await api('/api/migrations/restore', {
          method: 'POST',
          body: JSON.stringify({
            archivePath: archives[Number(v.archivePath)]?.path || '',
            archiveNodeId: archives[Number(v.archivePath)]?.nodeId || 0,
            accountId: v.accountId ? Number(v.accountId) : 0,
            domain: v.domain,
            email: v.email,
            username: v.username,
            password: v.password,
            packageId: v.packageId ? Number(v.packageId) : 0,
            nodeId: v.nodeId ? Number(v.nodeId) : 0,
          }),
        });
        if (r.password) alert('Account created. One-time password:\n\n' + r.password);
        toast('Restore queued');
        renderPage();
      },
    );
  };
}

// ---- Admin: firewall (/firewall) -----------------------------------------------------------
async function renderFirewall(content) {
  const fw = await api('/api/firewall');
  const csf = await api('/api/firewall/csf').catch(() => null);
  content.innerHTML = head(
    'Firewall',
    'firewalld / CSF status, open ports, IP allow and deny rules.',
    `<button class="btn" id="fw-reload">Reload</button>`,
  );
  content.innerHTML += `<div class="grid cols-3"><div class="card"><div class="stat-label">Backend</div><div class="stat">${esc(fw.backend)}</div><p>${badge(fw.active ? 'active' : 'inactive')}</p></div><div class="card"><h2>Ports</h2>${(fw.ports || []).map((p) => `<div class="mono small">${esc(p)}</div>`).join('') || '<p class="muted small">No open ports.</p>'}<div class="small muted" style="margin-top:8px">Services: ${esc((fw.services || []).join(', ') || 'none')}</div></div><div class="card"><h2>Rich rules</h2>${(fw.richRules || []).map((r) => `<div class="mono small">${esc(r)}</div>`).join('') || '<p class="muted small">No rich rules.</p>'}</div></div>`;
  content.innerHTML += `<div class="card" style="margin-top:14px"><h2>Change firewall</h2><div class="grid cols-2">${field('port', 'Port (e.g. 8080/tcp)', '', 'text', false)}${field('ip', 'IP address', '', 'text', false)}</div><div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" id="fw-open">Open port</button><button class="btn" id="fw-close">Close port</button><button class="btn" id="fw-allow">Allow IP</button><button class="btn danger" id="fw-deny">Deny IP</button></div><p class="small muted" style="margin-top:10px">This changes the firewall that is in use. With CSF, ports go into TCP_IN and UDP_IN; its other settings are on the CSF page.</p></div>`;
  if (csf) {
    const t = csf.task || {};
    const mode =
      { firewalld: 'firewalld (default)', csf: 'CSF', 'csf-pending': 'CSF, waiting for confirmation' }[csf.mode] ||
      csf.mode;
    let actions = '';
    if (t.busy) actions = '';
    else if (!csf.installed) actions = `<button class="btn primary" data-csf="install">Install CSF</button>`;
    else if (csf.mode === 'csf-pending')
      actions = `<button class="btn primary" data-csf="confirm">Keep CSF</button> <button class="btn" data-csf="disable">Back to firewalld</button>`;
    else if (csf.mode === 'csf') actions = `<button class="btn" data-csf="disable">Back to firewalld</button>`;
    else actions = `<button class="btn primary" data-csf="enable">Switch to CSF</button>`;
    if (!t.busy && csf.installed) {
      if (csf.updateAvailable)
        actions += ` <button class="btn primary" data-csf="update">Update CSF to ${esc(csf.latest)}</button>`;
      actions += ` <button class="btn" data-csf="check">Check for updates</button> <a class="btn" href="/csf">Open the CSF page</a>`;
    }
    const pending =
      csf.mode === 'csf-pending'
        ? `<p class="small" style="color:var(--danger)"><strong>Check that you can still reach the server (this panel, SSH), then click Keep CSF.</strong> Without it, firewalld comes back by itself${csf.rollbackAt ? ` at ${esc(csf.rollbackAt)}` : ''}.</p>`
        : '';
    content.innerHTML += `<div class="card" style="margin-top:14px"><h2>CSF firewall (optional)</h2><p class="small muted">ConfigServer Security &amp; Firewall${csf.version ? ` ${esc(csf.version)}` : ''} (csf-firewall project, GPLv3) with lfd login-failure blocking. The newest version is installed${csf.latest ? ` (now ${esc(csf.latest)})` : ''}, after its signature was checked. firewalld is the default. Switching moves the open ports and simple IP rules over; outgoing traffic stays open. The SSH port is always kept open. Going back to firewalld opens the CSF ports in firewalld again.</p><p class="small">Firewall now: <strong>${esc(mode)}</strong>${csf.installed ? ` · CSF installed${csf.lfdRunning ? ' · lfd running' : ''}` : ''}</p>${csf.kernelReady ? '' : '<p class="small" style="color:var(--danger)">The running kernel lacks the iptables compatibility modules CSF needs (kernel-modules-extra). Install fails until the server runs a kernel that has them.</p>'}${pending}${(csf.warnings || []).map((w) => `<p class="small" style="color:var(--danger)">${esc(w)}</p>`).join('')}${t.busy ? `<p class="small"><strong>Running: ${esc(t.action)}.</strong> Reload this page to see when it ends.</p>` : ''}${t.error ? `<p class="small" style="color:var(--danger)">Last change failed: ${esc(t.error)}</p>` : ''}${(t.notes || []).length ? `<ul class="small">${t.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}${csf.installed && csf.tcp_in ? `<p class="small muted mono">CSF TCP in: ${esc(csf.tcp_in)}<br>CSF UDP in: ${esc(csf.udp_in || '')}</p>` : ''}<div style="display:flex;gap:8px;flex-wrap:wrap">${actions}</div></div>`;
    const ask = {
      update: `Update CSF to ${csf.latest}? Settings and lists are kept. If the new version loads no rules, ${csf.version} comes back by itself.`,
      install:
        'Install CSF? It downloads CSF from GitHub (the newest version, signature checked) and installs Perl packages. firewalld stays the firewall.',
      enable:
        'Switch the firewall to CSF? Open ports move over. You then have 5 minutes to confirm; otherwise firewalld comes back by itself.',
      disable: 'Go back to firewalld? CSF stays installed but off.',
    };
    content.querySelectorAll('[data-csf]').forEach((el) => {
      el.onclick = async () => {
        const action = el.dataset.csf;
        if (ask[action] && !confirm(ask[action])) return;
        el.disabled = true;
        try {
          await api('/api/firewall/csf', { method: 'POST', body: JSON.stringify({ action }) });
          toast({ confirm: 'CSF kept', check: 'Checked' }[action] || 'Started');
          // Install and switch run in the background on the server; wait a moment before reading
          // the state again.
          renderSoon(['confirm', 'check'].includes(action) ? 0 : 3000);
        } catch (e) {
          toast(e.message);
          el.disabled = false;
        }
      };
    });
  }
  const f2b = await api('/api/firewall/fail2ban').catch(() => null);
  if (f2b) {
    let state = 'off';
    if (f2b.csf) state = 'not used: CSF lfd blocks login failures';
    else if (f2b.running) state = 'running';
    else if (f2b.installed) state = 'installed, stopped';
    const jails = (f2b.jails || [])
      .map(
        (j) =>
          `<tr><td>${esc(j.name)}</td><td>${fmt(j.failed)}</td><td>${fmt(j.banned)}</td><td>${(j.ips || []).map((ip) => `<span class="mono small">${esc(ip)}</span> <button class="btn sm" data-unban="${esc(ip)}">Unban</button>`).join('<br>') || '<span class="muted small" data-i18n>none</span>'}</td></tr>`,
      )
      .join('');
    const notes = `${f2b.busy ? '<p class="small"><strong>Turning on (installing if needed).</strong> Reload this page to see when it ends.</p>' : ''}${f2b.error ? `<p class="small" style="color:var(--danger)">Last turn-on failed: ${esc(f2b.error)}</p>` : ''}${(f2b.missing || []).length ? `<p class="small" style="color:var(--danger)">Not watching: ${esc(f2b.missing.join(', '))} (jail did not load; see journalctl -u fail2ban).</p>` : ''}`;
    const button =
      f2b.csf || f2b.busy
        ? ''
        : f2b.running
          ? `<button class="btn" data-f2b="disable">Turn off</button>`
          : `<button class="btn primary" data-f2b="enable">${f2b.installed ? 'Turn on' : 'Install and turn on'}</button>`;
    // insertAdjacentHTML, not innerHTML +=: that would drop the CSF card's click handlers.
    content.insertAdjacentHTML(
      'beforeend',
      `<div class="card" style="margin-top:14px"><h2>Login-failure blocking (fail2ban)</h2><p class="small muted">Under firewalld, fail2ban (from EPEL) bans an address in firewalld for 1 hour after 5 failed logins within 10 minutes on SSH, FTP (Pure-FTPd), IMAP/POP3 (Dovecot) or SMTP AUTH (Postfix). The ban closes that service's ports to the address. Only the address you turn it on from is never banned.</p><p class="small">State: <strong>${esc(state)}</strong></p>${notes}${jails ? `<div class="table-wrap"><table><thead><tr><th>Service</th><th>Failing now</th><th>Banned</th><th>Addresses</th></tr></thead><tbody>${jails}</tbody></table></div>` : ''}<div style="display:flex;gap:8px;flex-wrap:wrap">${button}</div></div>`,
    );
    const f2bPost = async (body, el) => {
      el.disabled = true;
      try {
        await api('/api/firewall/fail2ban', { method: 'POST', body: JSON.stringify(body) });
        toast(body.action === 'enable' ? 'Started' : 'Done');
        // Turning on runs in the background on the server; read the state again a moment later.
        renderSoon(body.action === 'enable' ? 3000 : 0);
      } catch (e) {
        toast(e.message);
        el.disabled = false;
      }
    };
    content.querySelectorAll('[data-f2b]').forEach((el) => {
      el.onclick = () => {
        const ask =
          el.dataset.f2b === 'enable'
            ? `Turn on fail2ban?${f2b.installed ? '' : ' It installs fail2ban-server and fail2ban-firewalld from EPEL.'}`
            : 'Turn off fail2ban? Current bans are lifted.';
        if (confirm(ask)) f2bPost({ action: el.dataset.f2b }, el);
      };
    });
    content.querySelectorAll('[data-unban]').forEach((el) => {
      el.onclick = () => f2bPost({ action: 'unban', ip: el.dataset.unban }, el);
    });
  }
  const act = async (body) => {
    await api('/api/firewall/action', { method: 'POST', body: JSON.stringify(body) });
    toast('Firewall updated');
    renderPage();
  };
  document.getElementById('fw-reload').onclick = () => act({ action: 'reload' });
  document.getElementById('fw-open').onclick = () =>
    act({ port: content.querySelector('[name="port"]').value, action: 'open' });
  document.getElementById('fw-close').onclick = () =>
    act({ port: content.querySelector('[name="port"]').value, action: 'close' });
  document.getElementById('fw-allow').onclick = () =>
    act({ ip: content.querySelector('[name="ip"]').value, action: 'allow' });
  document.getElementById('fw-deny').onclick = () =>
    act({ ip: content.querySelector('[name="ip"]').value, action: 'deny' });
}

// ---- Two-factor sign-in for the current user (/2fa) ----------------------------------------
async function renderTwoFactor(content) {
  const status = await api('/api/2fa');
  content.innerHTML = head('Two-factor authentication', 'TOTP authenticator plus one-time recovery codes.');
  if (status.enabled) {
    content.innerHTML += `<div class="card"><p>${badge('enabled')} ${status.recoveryCodes} recovery codes remaining.</p><p class="small muted">Disabling requires your password.</p><button class="btn danger" id="2fa-disable">Disable 2FA</button></div>`;
    document.getElementById('2fa-disable').onclick = () =>
      openModal('Disable 2FA', 'Enter your password.', field('password', 'Password', '', 'password'), async (v) => {
        await api('/api/2fa/disable', { method: 'POST', body: JSON.stringify(v) });
        toast('2FA disabled');
        renderPage();
      });
    return;
  }
  content.innerHTML += `<div class="card"><p>${badge('disabled')}</p><p class="small muted">Scan a QR code with your authenticator app, then confirm with a code from it.</p><button class="btn primary" id="2fa-setup">Set up 2FA</button></div>`;
  document.getElementById('2fa-setup').onclick = () =>
    openModal('Set up 2FA', 'Enter your password.', field('password', 'Password', '', 'password'), async (v) => {
      const setup = await api('/api/2fa/setup', { method: 'POST', body: JSON.stringify(v) });
      let code = ''; // a very long user name does not fit: the secret is there to type
      try {
        code = (await import('./qr.js')).qrSVG(setup.uri, 'QR code for the authenticator app');
      } catch {}
      openModal(
        'Set up 2FA',
        'Scan the code with your authenticator app, then enter the 6 digits it shows.',
        `<div class="field">${code}</div><div class="field"><label>Or type this secret into the app</label><div class="mono" style="word-break:break-all">${esc(setup.secret)}</div></div>${field('code', 'Authenticator code')}`,
        async (v) => {
          const r = await api('/api/2fa/enable', { method: 'POST', body: JSON.stringify({ code: v.code }) });
          openModal(
            'Recovery codes',
            'Store these one-time codes now.',
            `<div class="mono" data-shown-once style="white-space:pre-wrap">${esc(r.recoveryCodes.join('\n'))}</div>`,
            async () => {},
          );
          renderPage();
        },
      );
    });
}

// ---- Account: resource usage (/metrics) ----------------------------------------------------
async function renderAccountMetrics(content) {
  const data = await api('/api/account/metrics?hours=24');
  const latest = data.items && data.items.length ? data.items[0] : null;
  content.innerHTML = head(
    'My metrics',
    'Memory, CPU, processes and disk I/O of your hosting account, one sample a minute over the last 24 hours.',
  );
  content.innerHTML += `<div class="grid cols-2" id="account-charts"></div>`;
  content.innerHTML += `<div class="card"><h2>Latest sample</h2>${latest ? `<p>${latest.memoryMb} MB memory · limit ${latest.memoryLimitMb ? `${latest.memoryLimitMb} MB` : 'none'} · ${Number(latest.cpuPct).toFixed(1)}% CPU · ${latest.ep} entry processes · ${latest.nproc} processes (limit ${latest.nprocMax || 'none'}) · I/O ${Number(latest.ioReadKBs).toFixed(1)} KB/s read, ${Number(latest.ioWriteKBs).toFixed(1)} KB/s write · ${Number(latest.iops).toFixed(1)} IOPS</p>` : '<p class="muted">No samples yet.</p>'}<p class="small muted">Entry processes are the PHP workers running for your sites; a worker stays up to 10 seconds after its request. Processes count every process and thread of the account.</p></div>`;
  const { sampleCharts } = await import('./metrics.js');
  const unit = (suffix) => (v) => `${fmt(Math.round(v * 10) / 10)}${suffix}`;
  sampleCharts(content.querySelector('#account-charts'), data.items || [], [
    ['memoryMb', 'Memory', unit(' MB')],
    ['cpuPct', 'CPU', unit('%')],
    ['ep', 'Entry processes (PHP requests at once)'],
    ['nproc', 'Processes (NPROC)'],
    ['ioKBs', 'Disk I/O (read + write)', unit(' KB/s')],
    ['iops', 'IOPS'],
  ]);
}

// ---- Databases (/databases, administrators and accounts) -----------------------------------
async function renderDatabases(content) {
  const [data, accounts, stats, pma] = await Promise.all([
    api('/api/databases'),
    accountsList(),
    // Sizes are an administrator call. Other roles, and a failed call, get an empty map and the
    // table shows a dash.
    (isAdmin() ? api('/api/databases/stats') : Promise.reject()).catch(() => ({ sizes: {} })),
    api('/api/databases/phpmyadmin'),
  ]);
  // Each server for accounts has a MariaDB of its own; the external database servers are shared.
  const others = (pma.nodes || []).filter((n) => !n.isLocal);
  const listed = data.servers.length ? data.servers : [{ id: 0, host: 'localhost' }];
  const pmaServers = others.length
    ? [
        ...pma.nodes.map((n) => ({ id: 0, node: n.isLocal ? '' : n.id, name: n.name })),
        ...listed.filter((s) => Number(s.id) !== 0),
      ]
    : listed;
  // One button; with several servers a list next to it, with a search box when the list is long.
  const pmaPicker = `${pmaServers.length > 8 ? '<input id="pma-q" placeholder="Search server" aria-label="Search server" style="max-width:150px"> ' : ''}${
    pmaServers.length > 1
      ? `<select id="pma-server" aria-label="phpMyAdmin server" style="width:auto;max-width:220px">${pmaServers.map((s, i) => `<option value="${i}">${esc(s.name || s.host)}</option>`).join('')}</select> `
      : ''
  }<button class="btn" id="pma-open">phpMyAdmin</button>`;
  content.innerHTML = head(
    'Databases',
    'MariaDB/MySQL databases, remote grants.',
    `${isAdmin() ? '<button class="btn" id="remote-mysql">Remote MySQL</button> ' : ''}<button class="btn primary" id="add-db">Create database</button> ${pma.installed ? pmaPicker : ''}`,
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Database</th><th>User</th><th>Account</th><th>Engine</th><th>Host for your app</th><th>Charset</th><th>Size</th><th>Remote</th><th>Status</th><th></th></tr></thead><tbody>${data.items.map((d) => `<tr><td class="mono">${esc(d.name)}</td><td class="mono">${esc(d.username)}</td><td>${esc(d.account)}</td><td>${esc(d.engine)}</td><td class="mono small">${esc(d.host)}${d.tls ? '<div class="muted">with TLS</div>' : ''}</td><td>${esc(d.charset || 'utf8mb4')}</td><td>${stats.sizes?.[d.name] !== undefined ? stats.sizes[d.name] + ' MB' : '—'}</td><td class="small">${esc((d.remoteHosts || []).join(', ') || 'local')}</td><td>${badge(d.status)}</td><td><button class="btn sm" data-db-pass="${d.id}">Password</button> <button class="btn sm" data-db-remote="${d.id}">Remote</button> ${d.status === 'active' ? `<button class="btn sm" data-db-rename="${d.id}">Rename</button>` : ''} ${d.status === 'active' && d.engine !== 'postgres' ? `<button class="btn sm" data-db-repair="${d.id}">Check</button>` : ''} <button class="btn sm danger" data-delete-db="${d.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="10" class="muted">No databases.</td></tr>'}</tbody></table></div><div id="db-users" style="margin-top:20px"></div>`;
  databaseUsersCard(document.getElementById('db-users'), isAdmin() ? accounts.items : []);
  if (isAdmin())
    document.getElementById('remote-mysql').onclick = async () => {
      const current = await api('/api/databases/remote-service');
      openModal(
        'Remote MySQL',
        'Binding 0.0.0.0 and opening 3306 is a security-sensitive operation.',
        `<div class="field"><label><input type="checkbox" name="remoteEnabled" ${current.enabled ? 'checked' : ''}> Allow remote MySQL connections</label></div>`,
        async () => {
          await api('/api/databases/remote-service', {
            method: 'PATCH',
            body: JSON.stringify({ enabled: document.getElementById('modal-form').remoteEnabled.checked }),
          });
          toast('Remote MySQL change queued');
          renderPage();
        },
      );
    };
  // phpMyAdmin single sign-on: the tab opens at once (a popup blocker allows it during the
  // click) and is sent to the one-time URL once the panel has made it.
  const pmaSelect = document.getElementById('pma-server');
  if (document.getElementById('pma-q')) {
    selectSearch('pma-q', 'pma-server', () => {});
    // Never a server that the search hides: the button would open it.
    document.getElementById('pma-q').addEventListener('input', () => {
      const first = [...pmaSelect.options].find((o) => !o.hidden);
      if (first && pmaSelect.selectedOptions[0]?.hidden) pmaSelect.value = first.value;
      document.getElementById('pma-open').disabled = !first;
    });
  }
  if (pma.installed)
    document.getElementById('pma-open').onclick = async () => {
      const chosen = pmaServers[Number(pmaSelect?.value || 0)];
      const tab = window.open('about:blank', '_blank');
      try {
        const { url } = await api(
          `/api/databases/phpmyadmin/sso?server=${encodeURIComponent(chosen.id)}${chosen.node ? `&node=${encodeURIComponent(chosen.node)}` : ''}`,
          {
            method: 'POST',
          },
        );
        if (tab) {
          tab.opener = null;
          tab.location = url;
        } else location.href = url;
      } catch (error) {
        if (tab) tab.close();
        toast(error.message);
      }
    };
  document.getElementById('add-db').onclick = () =>
    openModal(
      'Create database',
      'MariaDB. Remote hosts accept CIDR-free hostnames, IPs or %.',
      field(
        'accountId',
        'Account',
        accounts.items[0]?.id,
        'text',
        true,
        accounts.items.map((a) => ({ value: a.id, label: a.domain })),
      ) +
        field('name', 'Suffix', 'app') +
        field('charset', 'Charset', 'utf8mb4', 'text', true, [
          { value: 'utf8mb4', label: 'utf8mb4' },
          { value: 'utf8', label: 'utf8' },
          { value: 'latin1', label: 'latin1' },
        ]) +
        (isAdmin() && data.servers.length > 1
          ? field(
              'serverId',
              'Server (MariaDB)',
              data.servers.find((s) => s.default)?.id ?? 0,
              'text',
              true,
              data.servers.map((s) => ({ value: s.id, label: s.name || "The panel's own server" })),
            )
          : '') +
        field('remoteHosts', 'Remote hosts (comma separated)', '', 'text', false),
      async (v) => {
        const r = await api('/api/databases', {
          method: 'POST',
          body: JSON.stringify({
            ...v,
            accountId: Number(v.accountId),
            serverId: v.serverId === undefined ? undefined : Number(v.serverId),
            remoteHosts: v.remoteHosts
              .split(',')
              .map((x) => x.trim())
              .filter(Boolean),
          }),
        });
        openModal(
          'Database password',
          'Store this password now; it is shown once.',
          `<p class="mono">${esc(r.username)}</p><p class="mono">${esc(r.password)}</p>`,
          async () => {},
        );
      },
    );
  content.querySelectorAll('[data-db-pass]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (
          !confirm(
            'Set a new random password? Sites and apps that use the old one stop working until you change it there.',
          )
        )
          return;
        const r = await api(`/api/databases/${b.dataset.dbPass}/password`, { method: 'POST' });
        openModal(
          'New database password',
          'Store this password now.',
          `<p class="mono">${esc(r.password)}</p>`,
          async () => {},
        );
      }),
  );
  content.querySelectorAll('[data-db-remote]').forEach(
    (b) =>
      (b.onclick = async () => {
        const db = data.items.find((x) => String(x.id) === b.dataset.dbRemote);
        openModal(
          `Remote access: ${db.name}`,
          'Comma-separated hosts. % allows any host; firewall/bind-address must also permit it.',
          field('remoteHosts', 'Remote hosts', (db.remoteHosts || []).join(', '), 'text', false),
          async (v) => {
            const r = await api(`/api/databases/${db.id}/remote`, {
              method: 'PATCH',
              body: JSON.stringify({
                remoteHosts: v.remoteHosts
                  .split(',')
                  .map((x) => x.trim())
                  .filter(Boolean),
              }),
            });
            openModal(
              'Remote grant password',
              'The database password was rotated; store it now.',
              `<p class="mono">${esc(r.password)}</p>`,
              async () => {},
            );
          },
        );
      }),
  );
  content.querySelectorAll('[data-db-rename]').forEach(
    (b) =>
      (b.onclick = () => {
        const db = data.items.find((x) => String(x.id) === b.dataset.dbRename);
        openModal(
          `Rename ${db.name}`,
          'The database is unavailable for a moment, and the sites and apps that use it stop working until you enter the new name in their settings (for WordPress: DB_NAME in wp-config.php). Users keep their names, passwords and rights.',
          field('name', 'New suffix (after the account name)', ''),
          async (v) => {
            const r = await api(`/api/databases/${db.id}/rename`, { method: 'POST', body: JSON.stringify(v) });
            toast(`Renaming to ${r.name}`);
            renderPage();
          },
          'Rename',
        );
      }),
  );
  content.querySelectorAll('[data-db-repair]').forEach(
    (b) =>
      (b.onclick = () => {
        const db = data.items.find((x) => String(x.id) === b.dataset.dbRepair);
        openModal(
          `Check ${db.name}`,
          'Checks every table. Repair also rebuilds the tables, which blocks writing to a large table for a while: make a backup first.',
          '<label class="small"><input type="checkbox" name="repair"> Repair too</label>',
          async (v) => {
            const r = await api(`/api/databases/${db.id}/repair`, {
              method: 'POST',
              body: JSON.stringify({ repair: v.repair === 'on' }),
            });
            openModal(
              r.problems.length ? 'Problems found' : 'No problems found',
              `${r.tables} tables checked.`,
              r.problems.map((p) => `<p class="mono small">${esc(p)}</p>`).join(''),
              async () => {},
              'Close',
            );
          },
          'Start',
        );
      }),
  );
  content.querySelectorAll('[data-delete-db]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Drop this database and its user?')) return;
        await api(`/api/databases/${b.dataset.deleteDb}`, { method: 'DELETE' });
        toast('Database deletion queued');
        renderPage();
      }),
  );
}

// databaseUsersCard lists an account's MariaDB users with their rights on each database. An
// administrator chooses the account first.
async function databaseUsersCard(box, accounts) {
  const picked = accounts.some((a) => a.id === state.dbUsersAccount) ? state.dbUsersAccount : accounts[0]?.id;
  const query = picked ? `?accountId=${picked}` : '';
  if (isAdmin() && !picked) return;
  let data;
  let problem = '';
  try {
    data = await api(`/api/databases/users${query}`);
  } catch (error) {
    data = { items: [], databases: [] };
    problem = error.message;
  }
  const rights = (u, db) => u.grants?.[db] || [];
  const label = (list) => (list.length >= data.allPrivileges?.length ? 'all rights' : `${list.length} rights`);
  box.innerHTML = `<div class="card"><h3>Database users</h3><p class="sub">MariaDB. A user can have rights on several databases, and a database can have several users.</p>
    ${accounts.length ? `<div class="field"><label>Account</label><input id="db-users-q" placeholder="Search" aria-label="Search account" style="width:110px"> <select id="db-users-account" aria-label="Account">${accounts.map((a) => `<option value="${a.id}" ${a.id === picked ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></div>` : ''}
    <div class="table-wrap"><table><thead><tr><th>User</th><th>Rights</th><th></th></tr></thead><tbody>${
      data.items
        .map((u) => {
          const on = data.databases.filter((db) => rights(u, db).length);
          return `<tr><td class="mono">${esc(u.username)}</td><td class="small">${on.map((db) => `<span class="mono">${esc(db)}</span>: ${label(rights(u, db))}`).join('<br>') || 'none'}</td><td><button class="btn sm" data-dbu-grant="${esc(u.username)}">Rights</button> <button class="btn sm" data-dbu-pass="${esc(u.username)}">Password</button> ${u.main ? '' : `<button class="btn sm danger" data-dbu-del="${esc(u.username)}">Delete</button>`}</td></tr>`;
        })
        .join('') || `<tr><td colspan="3" class="muted">${esc(problem || 'No database users.')}</td></tr>`
    }</tbody></table></div><button class="btn" id="dbu-add">Add user</button></div>`;
  const reload = () => databaseUsersCard(box, accounts);
  const showPassword = (r) =>
    openModal(
      'Database password',
      'Store this password now; it is shown once.',
      `<p class="mono">${esc(r.username)}</p><p class="mono">${esc(r.password)}</p>`,
      async () => {},
      'Close',
    );
  const select = document.getElementById('db-users-account');
  if (select) {
    const pick = (id) => {
      state.dbUsersAccount = Number(id);
      reload();
    };
    select.onchange = () => pick(select.value);
    selectSearch('db-users-q', 'db-users-account', pick);
  }
  box.querySelector('#dbu-add').onclick = () =>
    openModal(
      'Add database user',
      'The user starts without rights: give them with Rights.',
      field('name', 'Suffix (after the account name)', ''),
      async (v) => {
        const r = await api(`/api/databases/users${query}`, { method: 'POST', body: JSON.stringify(v) });
        reload();
        showPassword(r);
      },
      'Add',
    );
  box.querySelectorAll('[data-dbu-pass]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (
          !confirm(
            'Set a new random password? Sites and apps that use the old one stop working until you change it there.',
          )
        )
          return;
        try {
          showPassword(
            await api(`/api/databases/users/${encodeURIComponent(b.dataset.dbuPass)}/password${query}`, {
              method: 'POST',
            }),
          );
        } catch (error) {
          toast(error.message);
        }
      }),
  );
  box.querySelectorAll('[data-dbu-del]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm(`Delete the database user ${b.dataset.dbuDel}? Its databases stay.`)) return;
        try {
          await api(`/api/databases/users/${encodeURIComponent(b.dataset.dbuDel)}${query}`, { method: 'DELETE' });
          toast('Deleted');
        } catch (error) {
          toast(error.message);
        }
        reload();
      }),
  );
  box.querySelectorAll('[data-dbu-grant]').forEach(
    (b) =>
      (b.onclick = () => {
        const user = data.items.find((u) => u.username === b.dataset.dbuGrant);
        if (!data.databases.length) return toast('Create a database first');
        const boxes = (db) =>
          data.allPrivileges
            .map(
              (p) =>
                `<label class="small" style="display:inline-block;width:48%"><input type="checkbox" data-priv="${esc(p)}" ${rights(user, db).includes(p) ? 'checked' : ''}> ${esc(p)}</label>`,
            )
            .join('');
        openModal(
          `Rights of ${user.username}`,
          'No box ticked takes the access to this database away.',
          field(
            'database',
            'Database',
            data.databases[0],
            'text',
            true,
            data.databases.map((db) => ({ value: db, label: db })),
          ) +
            `<p><button type="button" class="btn sm" id="priv-all">All</button> <button type="button" class="btn sm" id="priv-none">None</button></p><div id="priv-list">${boxes(data.databases[0])}</div>`,
          async (v) => {
            const privileges = [...document.querySelectorAll('[data-priv]:checked')].map((x) => x.dataset.priv);
            await api(`/api/databases/grants${query}`, {
              method: 'PUT',
              body: JSON.stringify({ username: user.username, database: v.database, privileges }),
            });
            toast('Rights saved');
            reload();
          },
        );
        const list = document.getElementById('priv-list');
        document.getElementById('modal-form').database.onchange = (e) => (list.innerHTML = boxes(e.target.value));
        const all = (on) => list.querySelectorAll('input').forEach((x) => (x.checked = on));
        document.getElementById('priv-all').onclick = () => all(true);
        document.getElementById('priv-none').onclick = () => all(false);
      }),
  );
}

// ---- WAF (/waf) ---------------------------------------------------------------------------
async function renderWAF(content) {
  if (state.user.role === 'admin') return (await import('./waf.js')).modSecurity(content, extraUI(), accountWAF);
  content.innerHTML = head('WAF', 'ModSecurity rules for the sites of the account.');
  return accountWAF(content);
}
// accountWAF: the switch of one account, below what content already shows.
async function accountWAF(content) {
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  if (isAccount) accountId = (await api('/api/account/overview')).accountId;
  else {
    accounts = await api('/api/accounts');
    if (!accounts.items.length) {
      content.innerHTML += '<p class="muted">No accounts.</p>';
      return;
    }
    accountId = Number(state.wafAccount || accounts.items[0].id);
  }
  const base = isAccount ? '/api/account' : `/api/accounts/${accountId}`;
  const waf = await api(`${base}/waf`);
  const chosen = waf.automatic ? 'auto' : waf.enabled ? waf.mode : 'off';
  content.innerHTML += `<div class="card">${isAccount ? '' : `<label class="small">Account <select id="waf-account">${accounts.items.map((a) => `<option value="${a.id}" ${a.id === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`}${waf.unavailable ? `<div class="alert">${esc(waf.unavailable)}</div>` : ''}<div style="margin:8px 0"><label class="small">ModSecurity <select id="waf-mode" ${waf.unavailable ? 'disabled' : ''}>${[
    ['auto', 'Automatic: blocking while the OWASP rules are on'],
    ['on', 'Blocking'],
    ['detection', 'Detection only'],
    ['off', 'Off'],
  ]
    .map(([v, l]) => `<option value="${v}" ${v === chosen ? 'selected' : ''}>${l}</option>`)
    .join(
      '',
    )}</select></label></div><button class="btn primary" id="save-waf" ${waf.unavailable ? 'disabled' : ''}>Save WAF</button><p class="small muted">The sites are written again in the background.</p></div>`;
  if (!isAccount)
    document.getElementById('waf-account').onchange = (e) => {
      state.wafAccount = Number(e.target.value);
      renderPage();
    };
  document.getElementById('save-waf').onclick = async () => {
    const mode = document.getElementById('waf-mode').value;
    const r = await api(`${base}/waf`, {
      method: 'PATCH',
      body: JSON.stringify({
        automatic: mode === 'auto',
        enabled: mode !== 'off',
        mode: mode === 'detection' ? 'detection' : 'on',
      }),
    });
    toast(`ModSecurity saved for ${r.sites} site(s)`);
    renderPage();
  };
}

// ---- Delivery tracking (/mailtracking) -----------------------------------------------------
// One row per message and recipient, read from the Postfix log by the agent (mail.tracking):
// when, from whom, to whom, and what happened. Accounts see only their own domains.
const trackStatusClass = {
  sent: 'ok',
  deferred: 'warn',
  accepted: 'warn',
  discarded: 'danger',
  bounced: 'danger',
  expired: 'danger',
  rejected: 'danger',
};
const trackStatusHelp = {
  sent: 'Delivered',
  deferred: 'Temporary failure; Postfix keeps retrying',
  accepted: 'Accepted, not delivered yet',
  filter: "Kept by this server's own mail filter; the result says why",
  discarded: 'Thrown away by this server, not delivered',
  bounced: 'Permanent failure; a bounce went back to the sender',
  expired: 'Gave up after retrying; returned to the sender',
  rejected: 'Refused while the sending server was connected',
};
async function renderMailTracking(content) {
  const isAccount = state.user.role === 'account';
  const q = state.trackQuery || '';
  const only = state.trackStatus || '';
  // The days as the reader's clock has them: from the start of the first to the end of the last.
  const [first, last] = [state.trackFrom || '', state.trackTo || ''];
  const params = new URLSearchParams({ q, status: only, page: state.trackPage || 1 });
  if (first) params.set('from', new Date(`${first}T00:00:00`).toISOString());
  if (last) {
    const end = new Date(`${last}T00:00:00`);
    end.setDate(end.getDate() + 1);
    params.set('to', end.toISOString());
    if (!first) params.set('from', new Date(0).toISOString());
  }
  const data = await api(`${isAccount ? '/api/account/mail/tracking' : '/api/mail/tracking'}?${params}`);
  const rows = data.entries || [];
  const everywhere = !isAccount && state.server === ALL_SERVERS;
  const counts = data.counts || {};
  const statusPill = (st) =>
    `<span class="badge ${trackStatusClass[st] || 'warn'}" title="${esc(trackStatusHelp[st] || '')}">${esc(st)}</span>`;
  const chips = Object.keys(trackStatusHelp)
    .filter((st) => counts[st])
    .map(
      (st) =>
        `<button class="btn sm ${only === st ? 'primary' : ''}" data-track-status="${st}">${esc(st)} ${fmt(counts[st])}</button>`,
    )
    .join(' ');
  content.innerHTML = head(
    'Delivery Tracking',
    isAccount
      ? 'Mail sent from or to your domains, and mail your scripts and cron jobs sent, newest first.'
      : 'Every message Postfix handled, newest first. One row per recipient.',
  );
  content.innerHTML += `<div class="card">
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <input id="track-q" type="search" aria-label="Search" placeholder="Address, domain, queue ID or message ID" value="${esc(q)}" style="flex:1;min-width:220px">
      <label class="small">From <input id="track-from" type="date" value="${esc(first)}" style="width:auto"></label>
      <label class="small">To <input id="track-to" type="date" value="${esc(last)}" style="width:auto"></label>
      <button class="btn" id="track-run">Search</button>
    </div>
    <p class="small muted">${first || last ? '' : '<span>The last 7 days.</span> '}${data.oldest ? `<span>The mail log goes back to</span> ${esc(new Date(data.oldest).toLocaleDateString())}.` : ''}</p>
    ${data.cut ? '<p class="small">The log of this time is very large: only its newest part is searched. Choose fewer days to see the rest.</p>' : ''}
    ${data.problems?.length ? `<p class="small">Not shown, no answer: ${esc(data.problems.join('; '))}</p>` : ''}
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px">${data.total ? `<button class="btn sm ${only ? '' : 'primary'}" data-track-status="">all ${fmt(data.total)}</button> ${chips}` : ''}</div>
    <div class="table-wrap" style="margin-top:10px"><table>
      <thead><tr><th>Time</th>${everywhere ? '<th>Server</th>' : ''}<th>Status</th>${isAccount ? '' : '<th>Account</th>'}<th>From</th><th>To</th><th>Result</th><th>${isAccount ? 'Server' : 'Relay / client'}</th></tr></thead>
      <tbody>${
        rows
          .map(
            (
              e,
            ) => `<tr title="Queue ID ${esc(e.queueId || '—')}${e.messageId ? ` · Message-ID ${esc(e.messageId)}` : ''}">
        <td class="small" style="white-space:nowrap">${new Date(e.time).toLocaleString()}</td>
        ${everywhere ? `<td class="small">${esc(e.server)}</td>` : ''}
        <td>${statusPill(e.status)}</td>
        ${isAccount ? '' : `<td class="small">${esc(e.account || '—')}</td>`}
        <td class="mono small">${esc(e.from || '<>')}${e.login && e.login !== e.from ? `<br><span class="muted">${esc(e.login)}</span>` : ''}</td>
        <td class="mono small">${esc(e.to || '—')}</td>
        <td class="small">${e.dsn ? `<span class="mono">${esc(e.dsn)}</span> ` : ''}${esc(e.reason || '')}${e.delay ? ` <span class="muted">(${esc(e.delay)} s)</span>` : ''}</td>
        <td class="mono small">${esc(e.relay || e.client || '')}</td></tr>`,
          )
          .join('') || '<tr><td colspan="8" class="muted">No deliveries found.</td></tr>'
      }</tbody></table></div>
    ${
      data.pages > 1
        ? `<div style="display:flex;gap:8px;align-items:center;margin-top:10px">
      <button class="btn sm" data-track-page="${data.page - 1}" ${data.page > 1 ? '' : 'disabled'}>Newer</button>
      <span class="small">Page ${fmt(data.page)} of ${fmt(data.pages)}</span>
      <button class="btn sm" data-track-page="${data.page + 1}" ${data.page < data.pages ? '' : 'disabled'}>Older</button></div>`
        : ''
    }</div>`;
  const run = () => {
    state.trackQuery = document.getElementById('track-q').value.trim();
    state.trackFrom = document.getElementById('track-from').value;
    state.trackTo = document.getElementById('track-to').value;
    state.trackPage = 1;
    renderPage();
  };
  document.getElementById('track-run').onclick = run;
  document.getElementById('track-q').onkeydown = (ev) => {
    if (ev.key === 'Enter') run();
  };
  content.querySelectorAll('[data-track-status]').forEach((b) => {
    b.onclick = () => {
      state.trackStatus = b.dataset.trackStatus;
      state.trackPage = 1;
      renderPage();
    };
  });
  content.querySelectorAll('[data-track-page]').forEach((b) => {
    b.onclick = () => {
      state.trackPage = Number(b.dataset.trackPage);
      renderPage();
    };
  });
}

// ---- Account: e-mail accounts (/mail) ------------------------------------------------------
async function renderMail(content) {
  const [domains, boxes, accounts, forwarders, autores, filters, security] = await Promise.all([
    api('/api/mail/domains'),
    api('/api/mail/mailboxes'),
    accountsList(),
    api('/api/mail/forwarders'),
    api('/api/mail/autoresponders'),
    api('/api/mail/filters'),
    api('/api/mail/security'),
  ]);
  content.innerHTML = head(
    'Mail',
    'Every domain of the account receives mail; create mailboxes on any of them. Forwarders, Sieve filters, autoresponders and BoxTrapper.',
    `<button class="btn primary" id="add-mailbox">Add mailbox</button>`,
  );
  content.innerHTML += `<div class="grid cols-2"><div class="card"><h2>Mail domains</h2>${domains.items.map((d) => `<div class="small" style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--line)"><span class="mono">${esc(d.domain)}</span><span>${badge(d.status)} <span class="muted">${d.mailboxes} boxes</span></span></div>`).join('') || '<p class="muted small">No mail domains.</p>'}</div>
    <div class="card"><h2>Mailboxes</h2><div class="table-wrap"><table><thead><tr><th>Email</th><th>Domain</th><th>Quota</th><th>Status</th><th></th></tr></thead><tbody>${boxes.items.map((b) => `<tr><td class="mono small">${esc(b.email)}</td><td>${esc(b.domain)}</td><td data-i18n>${b.quotaMb ? b.quotaMb + ' MB' : 'unlimited'}</td><td>${badge(b.status)}</td><td>${b.status === 'active' ? `<button class="btn sm primary" data-webmail-mailbox="${b.id}">Webmail</button> ` : ''}<button class="btn sm" data-quota-mailbox="${b.id}">Quota</button> <button class="btn sm" data-pw-mailbox="${b.id}" data-email="${esc(b.email)}">Password</button> <button class="btn sm danger" data-del-mailbox="${b.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="5" class="muted">No mailboxes.</td></tr>'}</tbody></table></div></div></div>
    <div class="grid cols-2" style="margin-top:14px"><div class="card"><div style="display:flex;justify-content:space-between"><h2>Forwarders</h2><button class="btn sm" id="add-forwarder">Add</button></div>${forwarders.items.map((f) => `<div class="small" style="display:flex;justify-content:space-between;border-bottom:1px solid var(--line);padding:5px 0"><span class="mono">${esc(f.source)} → ${esc(f.destination)}${f.status !== 'active' ? ` <span class="muted">(${esc(f.status)})</span>` : ''}</span><button class="btn sm danger" data-del-forwarder="${f.id}">Delete</button></div>`).join('') || '<p class="muted small">No forwarders.</p>'}</div>
    <div class="card"><div style="display:flex;justify-content:space-between"><h2>Autoresponders</h2><button class="btn sm" id="add-autoresponder">Add</button></div>${autores.items.map((a) => `<div class="small" style="border-bottom:1px solid var(--line);padding:5px 0"><span class="mono">${esc(a.email)}</span> <span class="muted">${esc(a.subject)}</span> ${badge(a.status)}</div>`).join('') || '<p class="muted small">No autoresponders.</p>'}</div></div>
    <div class="grid cols-2" style="margin-top:14px"><div class="card"><div style="display:flex;justify-content:space-between"><h2>Sieve filters</h2><button class="btn sm" id="add-filter">Add</button></div>${filters.items.map((f) => `<div class="small" style="display:flex;justify-content:space-between;border-bottom:1px solid var(--line);padding:5px 0"><span class="mono">${esc(f.email)}: ${esc(f.field)} ${esc(f.operator)} ${esc(f.value)} → ${esc(f.action)} ${esc(f.actionValue)}</span><button class="btn sm danger" data-del-filter="${f.id}">Delete</button></div>`).join('') || '<p class="muted small">No filters.</p>'}</div>
    <div class="card"><div style="display:flex;justify-content:space-between"><h2>BoxTrapper</h2></div><p class="small muted">Unknown senders must answer a confirmation email before their mail is delivered.</p>${security.items.map((s) => `<div class="small" style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding:5px 0"><strong>${esc(s.domain)}</strong><span>${s.boxtrapper ? badge('active') : badge('disabled')} <button class="btn sm" data-boxtrapper="${s.domainId}" data-on="${s.boxtrapper ? '' : '1'}">${s.boxtrapper ? 'Turn off' : 'Turn on'}</button></span></div>`).join('') || '<p class="muted small">No mail domains.</p>'}</div></div>`;
  // The catch-all card needs one more request per domain. It is added with insertAdjacentHTML,
  // which keeps the handlers attached above; innerHTML += would drop them.
  const catchalls = await Promise.all(
    domains.items.map((d) => api(`/api/mail/catchall?domainId=${d.id}`).catch(() => null)),
  );
  if (catchalls.some(Boolean)) {
    content.insertAdjacentHTML(
      'beforeend',
      `<div class="card" style="margin-top:14px"><h2>Default address (catch-all)</h2><p class="small muted">Mail to unknown addresses on the domain is forwarded here. Empty = reject unknown addresses.</p>${domains.items.map((d, i) => (catchalls[i] ? `<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:6px"><span class="mono small" style="min-width:180px">@${esc(d.domain)}</span><input data-catchall-input="${d.id}" value="${esc(catchalls[i].destination || '')}" placeholder="user@example.com" aria-label="Catch-all address for ${esc(d.domain)}" style="flex:1 1 160px;min-width:0"><button class="btn sm" data-catchall="${d.id}">Save</button></div>` : '')).join('')}</div>`,
    );
    content.querySelectorAll('[data-catchall]').forEach(
      (b) =>
        (b.onclick = async () => {
          const destination = content.querySelector(`[data-catchall-input="${b.dataset.catchall}"]`).value;
          await api(`/api/mail/catchall?domainId=${b.dataset.catchall}`, {
            method: 'PUT',
            body: JSON.stringify({ destination }),
          });
          toast(destination ? 'Default address set' : 'Default address removed');
          renderPage();
        }),
    );
  }
  content.querySelectorAll('[data-del-mailbox]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Delete this mailbox and its Maildir?')) return;
        await api(`/api/mail/mailboxes/${b.dataset.delMailbox}`, { method: 'DELETE' });
        toast('Mailbox deletion queued');
        renderPage();
      }),
  );
  content.querySelectorAll('[data-webmail-mailbox]').forEach(
    (b) =>
      (b.onclick = async () => {
        const tab = window.open('', '_blank'); // on the click itself, so popup blockers allow it
        try {
          const r = await api(`/api/mail/mailboxes/${b.dataset.webmailMailbox}/webmail`, { method: 'POST' });
          if (tab) {
            tab.opener = null;
            tab.location.href = r.url;
          } else location.href = r.url;
        } catch (e) {
          if (tab) tab.close();
          toast(e.message);
        }
      }),
  );
  content.querySelectorAll('[data-pw-mailbox]').forEach(
    (b) =>
      (b.onclick = () =>
        openModal(
          `Change password: ${b.dataset.email}`,
          'At least 8 characters. Mail clients need the new password too.',
          field('password', 'New password', '', 'password'),
          async (v) => {
            await api(`/api/mail/mailboxes/${b.dataset.pwMailbox}/password`, {
              method: 'POST',
              body: JSON.stringify({ password: v.password }),
            });
            toast('Password changed');
          },
        )),
  );
  content.querySelectorAll('[data-quota-mailbox]').forEach(
    (b) =>
      (b.onclick = () =>
        openModal(
          'Mailbox quota',
          '0 = unlimited.',
          field(
            'quotaMb',
            'Quota MB',
            boxes.items.find((x) => String(x.id) === b.dataset.quotaMailbox)?.quotaMb ?? 0,
            'number',
          ),
          async (v) => {
            await api(`/api/mail/mailboxes/${b.dataset.quotaMailbox}`, {
              method: 'PATCH',
              body: JSON.stringify({ quotaMb: Number(v.quotaMb) }),
            });
            toast('Quota queued');
            renderPage();
          },
        )),
  );
  document.getElementById('add-mailbox').onclick = () =>
    openModal(
      'Create mailbox',
      'Password is sent to the agent and hashed with SHA512-CRYPT.',
      field(
        'domainId',
        'Mail domain',
        domains.items[0]?.id,
        'text',
        true,
        domains.items.map((d) => ({ value: d.id, label: d.domain })),
      ) +
        field('localPart', 'Local part', 'info') +
        field('password', 'Password (empty: generate one)', '', 'password', false) +
        field(
          'quotaMb',
          'Quota MB (counts toward the account disk space)',
          String(tweak('mail.mailbox_default_quota_mb', 0) || 1024),
          'number',
        ),
      async (v) => {
        const r = await api('/api/mail/mailboxes', {
          method: 'POST',
          body: JSON.stringify({
            domainId: Number(v.domainId),
            localPart: v.localPart,
            password: v.password,
            quotaMb: Number(v.quotaMb),
          }),
        });
        renderPage();
        if (r.password)
          openModal(
            'Mailbox password',
            'Store this password now; it is shown once.',
            `<p class="mono">${esc(r.email)}</p><p class="mono">${esc(r.password)}</p>`,
            async () => {},
          );
        else toast('Mailbox queued');
      },
    );
  document.getElementById('add-forwarder').onclick = () =>
    openModal(
      'Add forwarder',
      'Postfix virtual alias. To pipe mail to a program, enter |/home/<user>/bin/script: it runs as the account user with the message on stdin (60 s limit).',
      field(
        'domainId',
        'Mail domain',
        domains.items[0]?.id,
        'text',
        true,
        domains.items.map((d) => ({ value: d.id, label: d.domain })),
      ) +
        field('source', 'Source (local or full email)', 'sales') +
        field('destination', 'Destination email or |/home/<user>/bin/script'),
      async (v) => {
        await api('/api/mail/forwarders', {
          method: 'POST',
          body: JSON.stringify({ domainId: Number(v.domainId), source: v.source, destination: v.destination }),
        });
        toast('Forwarder queued');
        renderPage();
      },
    );
  content.querySelectorAll('[data-del-forwarder]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this forwarder?')) return;
        await api(`/api/mail/forwarders/${b.dataset.delForwarder}`, { method: 'DELETE' });
        toast('Removed');
        renderPage();
      }),
  );
  document.getElementById('add-autoresponder').onclick = () =>
    openModal(
      'Add autoresponder',
      'Dovecot Sieve vacation rule.',
      field(
        'mailboxId',
        'Mailbox',
        boxes.items[0]?.id,
        'text',
        true,
        boxes.items.map((b) => ({ value: b.id, label: b.email })),
      ) +
        field('subject', 'Subject', 'Out of office') +
        field('body', 'Body', '', 'textarea'),
      async (v) => {
        await api('/api/mail/autoresponders', {
          method: 'POST',
          body: JSON.stringify({ mailboxId: Number(v.mailboxId), subject: v.subject, body: v.body }),
        });
        toast('Autoresponder queued');
        renderPage();
      },
    );
  document.getElementById('add-filter').onclick = () =>
    openModal(
      'Add Sieve filter',
      'Header condition and action.',
      field(
        'mailboxId',
        'Mailbox',
        boxes.items[0]?.id,
        'text',
        true,
        boxes.items.map((b) => ({ value: b.id, label: b.email })),
      ) +
        field('name', 'Name', '', 'text', false) +
        field('field', 'Field', 'subject', 'text', true, [
          { value: 'from', label: 'From' },
          { value: 'to', label: 'To' },
          { value: 'subject', label: 'Subject' },
          { value: 'any', label: 'Any' },
        ]) +
        field('operator', 'Operator', 'contains', 'text', true, [
          { value: 'contains', label: 'Contains' },
          { value: 'is', label: 'Is' },
        ]) +
        field('value', 'Value') +
        field('action', 'Action', 'fileinto', 'text', true, [
          { value: 'fileinto', label: 'File into' },
          { value: 'redirect', label: 'Redirect' },
          { value: 'discard', label: 'Discard' },
        ]) +
        field('actionValue', 'Action value (folder/email)', '', 'text', false),
      async (v) => {
        await api('/api/mail/filters', {
          method: 'POST',
          body: JSON.stringify({ ...v, mailboxId: Number(v.mailboxId) }),
        });
        toast('Filter queued');
        renderPage();
      },
    );
  content.querySelectorAll('[data-del-filter]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this mail filter?')) return;
        await api(`/api/mail/filters/${b.dataset.delFilter}`, { method: 'DELETE' });
        toast('Removed');
        renderPage();
      }),
  );
  content.querySelectorAll('[data-boxtrapper]').forEach(
    (b) =>
      (b.onclick = async () => {
        await api('/api/mail/security', {
          method: 'PATCH',
          body: JSON.stringify({ domainId: Number(b.dataset.boxtrapper), boxtrapper: !!b.dataset.on }),
        });
        toast('BoxTrapper change queued');
        renderPage();
      }),
  );
}

// ---- DNS zones (/dns) ----------------------------------------------------------------------
async function renderDNS(content) {
  const [data, accounts] = await Promise.all([api('/api/dns/zones'), accountsList()]);
  content.innerHTML = head(
    'DNS zones',
    'Authoritative BIND zones with records.',
    `${isAdmin() ? '<a class="btn" href="/dnstemplate">Zone template</a> ' : ''}<a class="btn" href="/dnsttl">Change TTL</a> <button class="btn primary" id="add-zone">Create zone</button>`,
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Account</th><th>Primary NS</th><th>Serial</th><th>Status</th><th>Records</th><th></th></tr></thead><tbody>${data.items.map((z) => `<tr><td><strong>${esc(z.domain)}</strong></td><td>${esc(z.account)}</td><td>${esc(z.primaryNs)}</td><td>${z.serial}</td><td>${badge(z.status)}</td><td>${z.records}</td><td><a class="btn sm" href="/dns?zone=${z.id}">Open</a> <button class="btn sm" data-dnssec="${z.id}" data-enabled="${z.dnssec}">DNSSEC ${z.dnssec ? 'on' : 'off'}</button> <button class="btn sm" data-ddns="${z.id}" data-enabled="${z.ddns}">DDNS ${z.ddns ? 'on' : 'off'}</button> <button class="btn sm" data-export-zone="${z.id}">Raw</button>${z.accountId ? '' : ` <button class="btn sm danger" data-del-zone="${z.id}" data-name="${esc(z.domain)}">Delete</button>`}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No zones.</td></tr>'}</tbody></table></div><div id="dns-detail" style="margin-top:14px"></div>`;
  document.getElementById('add-zone').onclick = () =>
    openModal(
      'Create DNS zone',
      'The zone starts with the records of the zone template.',
      field(
        'accountId',
        'Account',
        accounts.items[0]?.id,
        'text',
        true,
        accounts.items.map((a) => ({ value: a.id, label: a.domain })),
      ),
      async (v) => {
        await api('/api/dns/zones', { method: 'POST', body: JSON.stringify({ accountId: Number(v.accountId) }) });
        toast('Zone queued');
        renderPage();
      },
    );
  // A zone opens on its own address (/dns?zone=<id>): it survives reloads and record changes.
  const openZone = async (zoneId) => {
    const zone = await api(`/api/dns/zones/${zoneId}`);
    const detail = document.getElementById('dns-detail');
    detail.innerHTML = `<div class="card"><h2>${esc(zone.zone.domain)} records</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Content</th><th>TTL</th><th></th></tr></thead><tbody>${zone.records.map((r) => `<tr><td>${esc(r.name)}</td><td>${esc(r.type)}</td><td class="mono small">${esc(r.content)}</td><td>${r.ttl}</td><td><button class="btn sm" data-edit-record="${r.id}">Edit</button> <button class="btn sm danger" data-del-record="${r.id}">Delete</button></td></tr>`).join('')}</tbody></table></div><div style="margin-top:10px"><button class="btn" id="add-record">Add record</button></div></div>`;
    document.getElementById('add-record').onclick = () =>
      openModal(
        'Add DNS record',
        zone.zone.domain,
        field('name', 'Name', '@') +
          field(
            'type',
            'Type',
            'A',
            'text',
            true,
            ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA'].map((t) => ({ value: t, label: t })),
          ) +
          field('content', 'Content') +
          field('ttl', 'TTL', '14400', 'number') +
          field('priority', 'Priority (MX)', '0', 'number'),
        async (v) => {
          await api(`/api/dns/zones/${zone.zone.id}/records`, {
            method: 'POST',
            body: JSON.stringify({ ...v, ttl: Number(v.ttl), priority: Number(v.priority) }),
          });
          toast('Record added');
          renderPage();
        },
      );
    detail.querySelectorAll('[data-del-record]').forEach(
      (d) =>
        (d.onclick = async () => {
          if (!confirm('Delete this DNS record?')) return;
          await api(`/api/dns/records/${d.dataset.delRecord}`, { method: 'DELETE' });
          toast('Record deleted');
          renderPage();
        }),
    );
    detail.querySelectorAll('[data-edit-record]').forEach(
      (d) =>
        (d.onclick = () => {
          const rec = zone.records.find((x) => String(x.id) === d.dataset.editRecord);
          openModal(
            'Edit DNS record',
            zone.zone.domain,
            field('name', 'Name', rec.name) +
              field(
                'type',
                'Type',
                rec.type,
                'text',
                true,
                ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA'].map((t) => ({ value: t, label: t })),
              ) +
              field('content', 'Content', rec.content) +
              field('ttl', 'TTL', rec.ttl, 'number') +
              field('priority', 'Priority (MX)', rec.priority, 'number'),
            async (v) => {
              await api(`/api/dns/records/${rec.id}`, {
                method: 'PATCH',
                body: JSON.stringify({ ...v, ttl: Number(v.ttl), priority: Number(v.priority) }),
              });
              toast('Record updated');
              renderPage();
            },
          );
        }),
    );
  };
  const zoneId = (new URLSearchParams(location.search).get('zone') || '').match(/^\d+$/)?.[0];
  if (zoneId) {
    content.innerHTML =
      head('DNS zone', 'Records of one zone.', `<a class="btn" href="/dns">All zones</a>`) +
      '<div id="dns-detail"></div>';
    return openZone(zoneId);
  }
  content.querySelectorAll('[data-dnssec]').forEach(
    (b) =>
      (b.onclick = async () => {
        const enabled = b.dataset.enabled !== 'true';
        await api(`/api/dns/zones/${b.dataset.dnssec}/dnssec`, { method: 'POST', body: JSON.stringify({ enabled }) });
        toast(`DNSSEC ${enabled ? 'enabled' : 'disabled'}`);
        renderPage();
      }),
  );
  content.querySelectorAll('[data-ddns]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (b.dataset.enabled === 'true') {
          await api(`/api/dns/zones/${b.dataset.ddns}/ddns`, { method: 'DELETE' });
          toast('Dynamic DNS disabled');
          renderPage();
          return;
        }
        const r = await api(`/api/dns/zones/${b.dataset.ddns}/ddns`, { method: 'POST' });
        openModal(
          'Dynamic DNS key',
          `Zone ${r.keyName}`,
          `<p class="small">Store this TSIG secret now; it is shown once.</p><p class="mono" style="word-break:break-all">${esc(r.keyName)}</p><p class="mono" style="word-break:break-all">${esc(r.secret)}</p><p class="small">algorithm: ${esc(r.algorithm)}</p>`,
          async () => {},
        );
        renderPage();
      }),
  );
  // Only a zone kept after its account was terminated has the button.
  content.querySelectorAll('[data-del-zone]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm(`Delete the DNS zone ${b.dataset.name} and its records? This cannot be undone.`)) return;
        await api(`/api/dns/zones/${b.dataset.delZone}`, { method: 'DELETE' });
        toast('Zone deleted');
        renderPage();
      }),
  );
  content.querySelectorAll('[data-export-zone]').forEach(
    (b) =>
      (b.onclick = async () => {
        const z = await api(`/api/dns/zones/${b.dataset.exportZone}/export`);
        openModal(
          `Raw zone: ${z.domain}`,
          `Serial ${z.serial} — edit and save to import as advanced zone edit.`,
          `<div class="field"><label>Zone file</label><textarea name="zoneFile" rows="22" class="mono">${esc(z.zoneFile)}</textarea></div>`,
          async (v) => {
            await api(`/api/dns/zones/${b.dataset.exportZone}/import`, {
              method: 'POST',
              body: JSON.stringify({ zoneFile: v.zoneFile }),
            });
            toast('Zone import queued');
            renderPage();
          },
        );
      }),
  );
}

// ---- Account: FTP accounts (/ftp) ----------------------------------------------------------
async function renderFTP(content) {
  const [data, accounts, settings] = await Promise.all([
    api('/api/ftp'),
    accountsList(),
    isAdmin() ? api('/api/ftp/settings') : null,
  ]);
  content.innerHTML = head(
    'FTP accounts',
    'Pure-FTPd virtual accounts, jailed to the account home.',
    `<button class="btn primary" id="add-ftp">Create FTP account</button>`,
  );
  content.innerHTML += `<div class="grid cols-2">${settings ? `<div class="card"><h2>Pure-FTPd settings</h2><div class="grid cols-2">${field('maxClients', 'Max clients', settings.maxClients, 'number')}${field('maxPerIP', 'Max per IP', settings.maxPerIP, 'number')}${field('passiveMin', 'Passive min port', settings.passiveMin, 'number')}${field('passiveMax', 'Passive max port', settings.passiveMax, 'number')}</div>${field('banner', 'Banner', settings.banner, 'text', false)}<label class="small" style="display:block;margin-bottom:12px"><input type="checkbox" id="ftp-require-tls" ${settings.requireTls ? 'checked' : ''}> Require encryption (FTP over TLS). Without it, a program that does not ask for encryption sends its password in the clear.</label><button class="btn primary" id="save-ftp-settings">Save settings</button></div>` : ''}
    <div class="card"><h2>Accounts</h2><div class="table-wrap"><table><thead><tr><th>Account</th><th>Username</th><th>Home</th><th>Status</th><th></th></tr></thead><tbody>${data.items.map((f) => `<tr><td>${esc(f.domain)}</td><td class="mono">${esc(f.username)}</td><td class="mono small">${esc(f.homeDir)}</td><td>${badge(f.status)}</td><td><button class="btn sm danger" data-del-ftp="${f.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="5" class="muted">No FTP accounts.</td></tr>'}</tbody></table></div></div></div>`;
  document.getElementById('add-ftp').onclick = () =>
    openModal(
      'Create FTP account',
      'Leave login empty to (re)set the main FTP user. A login creates login@domain jailed to the directory.',
      field(
        'accountId',
        'Account',
        accounts.items[0]?.id,
        'text',
        true,
        accounts.items.map((a) => ({ value: a.id, label: a.domain })),
      ) +
        field('login', 'Login (optional)', '', 'text', false) +
        field('directory', 'Directory under home (optional)', '', 'text', false) +
        field('password', 'Password (empty = random)', '', 'password', false),
      async (v) => {
        const r = await api('/api/ftp', {
          method: 'POST',
          body: JSON.stringify({
            accountId: Number(v.accountId),
            login: v.login,
            directory: v.directory,
            password: v.password,
          }),
        });
        openModal(
          'FTP account created',
          'Copy the password now.',
          `<p class="mono">${esc(r.username)}</p><p class="mono" style="word-break:break-all">${esc(r.password)}</p>`,
          async () => {},
        );
        renderPage();
      },
    );
  if (settings)
    document.getElementById('save-ftp-settings').onclick = async () => {
      const values = {};
      content.querySelectorAll('[name]').forEach((input) => {
        values[input.name] = input.value;
      });
      await api('/api/ftp/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          ...values,
          maxClients: Number(values.maxClients),
          maxPerIP: Number(values.maxPerIP),
          passiveMin: Number(values.passiveMin),
          passiveMax: Number(values.passiveMax),
          requireTls: document.getElementById('ftp-require-tls').checked,
        }),
      });
      toast('FTP settings queued');
      renderSoon(4000); // a server's own values are kept once it took them
    };
  content.querySelectorAll('[data-del-ftp]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Delete FTP account?')) return;
        await api(`/api/ftp/${b.dataset.delFtp}`, { method: 'DELETE' });
        toast('Deleted');
        renderPage();
      }),
  );
}

// ---- SSL/TLS certificates (/certificates for administrators, /ssl for accounts) -----------
async function renderCertificates(content) {
  const [data, accounts, auto, authorities] = await Promise.all([
    api('/api/certificates'),
    accountsList(),
    isAdmin() ? api('/api/ssl/autossl') : null,
    isAdmin() ? api('/api/ssl/authorities') : null,
  ]);
  const caOptions = [{ value: 0, label: 'Let’s Encrypt' }].concat(
    (authorities?.items || []).map((a) => ({ value: a.id, label: a.name })),
  );
  content.innerHTML = head(
    'SSL/TLS',
    'Let’s Encrypt is the default certificate authority. You can also buy a certificate, or import one from any authority.',
    `${auto ? '<button class="btn primary" id="run-autossl">Run AutoSSL</button> ' : ''}<button class="btn" id="issue-cert">Issue certificate</button> <button class="btn" id="import-cert">Import</button>`,
  );
  content.innerHTML += `<div class="grid cols-2">${
    auto
      ? `<div class="card"><h2>AutoSSL</h2><div class="grid cols-2"><label class="small"><input type="checkbox" id="auto-enabled" ${auto.enabled ? 'checked' : ''}> Enabled</label><label class="small"><input type="checkbox" id="auto-staging" ${auto.staging ? 'checked' : ''}> Let’s Encrypt staging</label></div>${field('auto-email', 'ACME account email', auto.email || '', 'email', false)}${field('auto-renew', 'Renew before expiry (days)', auto.renewDays, 'number')}${field(
          'auto-challenge',
          'Challenge',
          auto.challenge || 'http-01',
          'text',
          true,
          [
            { value: 'http-01', label: 'HTTP-01' },
            { value: 'dns-01', label: 'DNS-01 (local BIND)' },
          ],
        )}${field('auto-ca', 'Certificate authority', auto.authorityId, 'text', true, auto.legacyDirectory ? [{ value: -1, label: `The one set before (${auto.legacyDirectory})` }, ...caOptions] : caOptions)}${auto.legacyDirectory ? '<p class="small">AutoSSL still uses the authority you set before. It could not be moved to the list of certificate authorities yet; the panel tries again at its next start. Saving keeps it, unless you choose another one here.</p>' : ''}<p class="small muted">Add others under Certificate authorities. The staging option applies to Let’s Encrypt only.</p><button class="btn primary" id="save-autossl">Save SSL settings</button><p class="small muted" style="margin-top:10px">active ${auto.active} · pending ${auto.pending} · expiring ${auto.expiring}<br>last run: ${auto.lastRun && auto.lastRun !== '0001-01-01T00:00:00Z' ? new Date(auto.lastRun).toLocaleString() : 'never'}<br>${esc(auto.lastResult || '')}</p></div>`
      : ''
  }
    <div class="card"><h2>Certificate inventory</h2><p class="small muted">Every domain and subdomain, with its certificate. Issue picks them all; a domain must point to this server first.</p><div class="table-wrap"><table><thead><tr><th>Domain</th><th>Status</th><th>Expires</th><th></th></tr></thead><tbody>${
      data.items
        .map((c) => {
          const status =
            c.status === 'none'
              ? '<span class="small muted">No certificate</span>'
              : c.status === 'pending'
                ? badge('pending')
                : badge(c.status);
          const expires =
            c.notAfter && !c.notAfter.startsWith('0001') ? new Date(c.notAfter).toLocaleDateString() : '—';
          const issuer = c.status === 'active' && c.issuer ? `<div class="small muted">${esc(c.issuer)}</div>` : '';
          const problem = c.error ? `<div class="small" style="color:var(--danger)">${esc(c.error)}</div>` : '';
          const again =
            c.status !== 'pending' && c.status !== 'active'
              ? `<button class="btn sm" data-issue-one="${esc(c.accountId)}|${esc(c.domain)}">Issue</button>`
              : '';
          return `<tr><td><strong>${esc(c.domain)}</strong>${c.account !== c.domain ? `<div class="small muted">${esc(c.account)}</div>` : ''}</td><td>${status}${issuer}${problem}</td><td class="small">${expires}</td><td>${again}</td></tr>`;
        })
        .join('') || '<tr><td colspan="4" class="muted">No domains.</td></tr>'
    }</tbody></table></div></div></div>`;
  const accountOptions = accounts.items.map((a) => ({ value: a.id, label: a.domain }));
  if (auto)
    document.getElementById('save-autossl').onclick = async () => {
      await api('/api/ssl/autossl', {
        method: 'PATCH',
        body: JSON.stringify({
          enabled: document.getElementById('auto-enabled').checked,
          staging: document.getElementById('auto-staging').checked,
          email: content.querySelector('[name="auto-email"]').value,
          renewDays: Number(content.querySelector('[name="auto-renew"]').value),
          challenge: content.querySelector('[name="auto-challenge"]').value,
          authorityId: Number(content.querySelector('[name="auto-ca"]').value),
        }),
      });
      toast('AutoSSL settings saved');
      renderPage();
    };
  if (auto)
    document.getElementById('run-autossl').onclick = async () => {
      const r = await api('/api/ssl/autossl/run', { method: 'POST' });
      toast(r.queued ? 'AutoSSL scan queued' : r.message);
      renderPage();
    };
  const issue = async (accountId, domains, authorityId) => {
    const r = await api('/api/certificates/issue', {
      method: 'POST',
      body: JSON.stringify({ accountId: Number(accountId), domains, authorityId }),
    });
    toast(r.domains.length ? `Issuing for ${r.domains.join(', ')}` : 'Already on its way');
    renderPage();
  };
  content.querySelectorAll('[data-issue-one]').forEach((b) => {
    b.onclick = async () => {
      const [accountId, domain] = b.dataset.issueOne.split('|');
      try {
        await issue(accountId, [domain]);
      } catch (error) {
        toast(error.message);
      }
    };
  });
  // Pick the account, tick its domains (all by default), Issue. The email and the way the
  // domain is checked come from the SSL settings: nobody is asked for them here.
  document.getElementById('issue-cert').onclick = () => {
    const boxes = (accountId) =>
      data.items
        .filter((c) => String(c.accountId) === String(accountId))
        .map(
          (c) =>
            `<label class="small" style="display:block"><input type="checkbox" name="issue-domain" value="${esc(c.domain)}" ${c.status === 'pending' ? 'disabled' : 'checked'}> ${esc(c.domain)}${c.status === 'active' ? ' <span class="muted">(has one, renews it)</span>' : ''}${c.status === 'pending' ? ' <span class="muted">(on its way)</span>' : ''}</label>`,
        )
        .join('') || '<p class="small muted">This account has no domains.</p>';
    openModal(
      'Issue certificate',
      'Free certificates from Let’s Encrypt (or the authority set in SSL settings). Each domain must point to this server.',
      (accountOptions.length > 1
        ? field('accountId', 'Account', accountOptions[0]?.value, 'text', true, accountOptions)
        : `<input type="hidden" name="accountId" value="${esc(accountOptions[0]?.value ?? '')}">`) +
        `<div class="field"><label>Domains</label><div id="issue-domains">${boxes(accountOptions[0]?.value)}</div></div>` +
        (caOptions.length > 1
          ? field('authorityId', 'Certificate authority', '', 'text', true, [
              { value: '', label: 'Keep the one each domain has' },
              { value: -1, label: 'The one AutoSSL uses' },
              ...caOptions,
            ])
          : ''),
      async (v) => {
        const domains = [...document.querySelectorAll('[name="issue-domain"]:checked')].map((b) => b.value);
        if (!domains.length) throw new Error('Tick at least one domain');
        await issue(v.accountId, domains, v.authorityId ? Number(v.authorityId) : undefined);
      },
      'Issue',
    );
    const select = document.querySelector('#modal-form [name="accountId"]');
    if (select) select.onchange = () => (document.getElementById('issue-domains').innerHTML = boxes(select.value));
  };
  document.getElementById('import-cert').onclick = () =>
    openModal(
      'Import certificate',
      'Paste a PEM certificate chain and private key.',
      field('accountId', 'Account', accounts.items[0]?.id, 'text', true, accountOptions) +
        field('certificate', 'Certificate PEM', '', 'textarea') +
        field('privateKey', 'Private key PEM', '', 'textarea'),
      async (v) => {
        await api('/api/certificates/import', {
          method: 'POST',
          body: JSON.stringify({
            accountId: Number(v.accountId),
            certificate: v.certificate,
            privateKey: v.privateKey,
          }),
        });
        toast('Certificate queued');
        renderPage();
      },
    );
  const { certificateCards } = await import('./dns-certs.js');
  await certificateCards(content, extraUI(), {
    inventory: data.items,
    accountOptions,
    authorities: authorities?.items,
  });
}

// addDestination: the dialog for a new backup destination. enabled false: only read from, by Restore
// from destination; a new server must not send its own backups there yet.
function addDestination(enabled) {
  openModal(
    'Add backup destination',
    'Secrets are stored in MariaDB and used only by the agent.',
    field('name', 'Name', 'offsite') +
      field('type', 'Type', 's3', 'text', true, [
        { value: 's3', label: 'S3' },
        { value: 'ftp', label: 'FTP' },
        { value: 'google-drive', label: 'Google Drive' },
        { value: 'rsync', label: 'Rsync/SSH' },
        { value: 'webdav', label: 'WebDAV' },
        { value: 'local', label: 'Local folder (second disk or mount)' },
        { value: 'nfs', label: 'NFS export' },
      ]) +
      field('path', 'Remote path (sub-folder)', 'otono') +
      field('endpoint', 'S3 endpoint / WebDAV URL / host / NFS server', '', 'text', false) +
      field('folder', 'Local folder, e.g. /mnt/backup (local only)', '', 'text', false) +
      field('export', 'NFS export, e.g. /srv/backups (NFS only)', '', 'text', false) +
      field('options', 'NFS mount options, e.g. vers=4.2 (optional)', '', 'text', false) +
      field('bucket', 'S3 bucket', '', 'text', false) +
      field('region', 'S3 region', '', 'text', false) +
      field('accessKey', 'Access key', '', 'text', false) +
      field('secretKey', 'Secret key / FTP/WebDAV password', '', 'password', false) +
      field('username', 'FTP/SSH username', '', 'text', false) +
      field('port', 'Port', '', 'number', false) +
      field('privateKey', 'SSH private key', '', 'textarea', false) +
      field('serviceAccount', 'Google service account JSON', '', 'textarea', false),
    async (v) => {
      const type = v.type;
      const config = { path: v.path };
      const secret = {};
      if (type === 's3') {
        config.endpoint = v.endpoint;
        config.bucket = v.bucket;
        config.region = v.region;
        secret.accessKey = v.accessKey;
        secret.secretKey = v.secretKey;
      }
      if (type === 'ftp') {
        config.host = v.endpoint;
        config.port = v.port;
        config.username = v.username;
        secret.password = v.secretKey;
      }
      if (type === 'webdav') {
        config.url = v.endpoint;
        config.username = v.username;
        secret.password = v.secretKey;
      }
      if (type === 'rsync') {
        config.host = v.endpoint;
        config.port = v.port;
        config.username = v.username;
        secret.privateKey = v.privateKey;
      }
      if (type === 'google-drive') {
        secret.serviceAccount = v.serviceAccount;
      }
      if (type === 'local') {
        config.folder = v.folder;
      }
      if (type === 'nfs') {
        config.host = v.endpoint;
        config.export = v.export;
        config.options = v.options;
      }
      await api('/api/backup-destinations', {
        method: 'POST',
        body: JSON.stringify({ name: v.name, type, config, secret, enabled }),
      });
      toast('Destination added');
      renderPage();
    },
  );
  // Only the fields the chosen type uses are shown, with labels for that type.
  const fieldsFor = {
    s3: ['endpoint', 'bucket', 'region', 'accessKey', 'secretKey'],
    ftp: ['endpoint', 'port', 'username', 'secretKey'],
    webdav: ['endpoint', 'username', 'secretKey'],
    rsync: ['endpoint', 'port', 'username', 'privateKey'],
    'google-drive': ['serviceAccount'],
    local: ['folder'],
    nfs: ['endpoint', 'export', 'options'],
  };
  const endpointLabel = {
    s3: 'S3 endpoint (empty for AWS)',
    ftp: 'FTP host',
    webdav: 'WebDAV URL',
    rsync: 'SSH host',
    nfs: 'NFS server',
  };
  const form = document.getElementById('modal-form');
  const typeSelect = form.elements.namedItem('type');
  const label = (name, text) => {
    const el = form.elements.namedItem(name)?.closest('.field')?.querySelector('label');
    if (el) el.textContent = text;
  };
  const sync = () => {
    const type = typeSelect.value;
    form.querySelectorAll('.field').forEach((el) => {
      const name = el.querySelector('[name]')?.name;
      if (!name || ['name', 'type', 'path'].includes(name)) return;
      el.style.display = (fieldsFor[type] || []).includes(name) ? '' : 'none';
    });
    label('endpoint', endpointLabel[type] || 'Host');
    label('secretKey', type === 's3' ? 'Secret key' : 'Password');
    label('username', type === 'rsync' ? 'SSH username' : 'Username');
    label('folder', 'Local folder, e.g. /mnt/backup');
    label('export', 'NFS export, e.g. /srv/backups');
    label('path', type === 'local' || type === 'nfs' ? 'Sub-folder' : 'Remote path (sub-folder)');
  };
  typeSelect.onchange = sync;
  sync();
}

// view 'config': schedule, destinations, create; 'restore': the stored backups with restore and download.
async function renderBackups(content, view = 'config') {
  const [data, accounts, settings, destinations, rebuild, sealing] = await Promise.all([
    api('/api/backups'),
    api('/api/accounts'),
    api('/api/backups/settings'),
    api('/api/backup-destinations'),
    view === 'config' ? api('/api/server/panel-restore').catch(() => ({})) : {},
    view === 'config' ? api('/api/server/panel-backup-key').catch(() => ({})) : {},
  ]);
  if (view === 'restore') {
    content.innerHTML = head(
      'Restore',
      'Stored account backups. Restore one over the account, or download all or part of it.',
      `<a class="btn" href="/backups">Backup configuration</a> <a class="btn" href="/restoreremote">Restore from destination</a> <button class="btn primary" id="upload-backup">Upload backup</button>`,
    );
  } else {
    content.innerHTML = head(
      'Backup configuration',
      'Incremental rsync snapshots, retention, destinations and scheduled account backups. Stored backups are under Restore.',
      `<button class="btn" id="run-retention">Run retention</button> <button class="btn" id="run-schedule">Run schedule</button> <button class="btn primary" id="add-backup">Create backup</button>`,
    );
    const weekdays = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    const check = (id, label, on) =>
      `<label class="small"><input type="checkbox" id="${id}" ${on ? 'checked' : ''}> ${label}</label>`;
    const dayChecks = weekdays.map((d, i) => check(`bk-dd-${i}`, d, settings.dailyDays & (1 << i))).join('<br>');
    const excluded = settings.excludedAccounts || [];
    const excludable = accounts.items.filter((a) => a.status !== 'terminated' && !excluded.some((x) => x.id === a.id));
    if (rebuild.held)
      content.innerHTML += `<div class="card" style="margin-bottom:14px" role="note"><strong>Scheduled backups are paused</strong> while this server is rebuilt. They start again with the last step under <a href="/restoreremote">Restore from destination</a>.</div>`;
    content.innerHTML += `<div class="card" style="margin-bottom:14px"><h2>Scheduling and retention</h2>
      <div class="grid cols-2">${check('bk-enabled', '<b>Scheduled backups enabled</b>', settings.enabled)}${field(
        'bk-hour',
        `Run at (server time, ${esc(settings.timezone || '')})`,
        String(settings.runHour ?? 2),
        'text',
        true,
        Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, '0')}:00` })),
      )}</div>
      <div class="grid cols-3" style="margin-top:10px">
        <div>${check('bk-daily', '<b>Daily backup</b>', settings.dailyEnabled)}<div style="margin:6px 0 6px 18px">${dayChecks}</div>${field('bk-daily-keep', 'Daily backups kept', settings.dailyKeep, 'number')}</div>
        <div>${check('bk-weekly', '<b>Weekly backup</b>', settings.weeklyEnabled)}${field(
          'bk-weekly-day',
          'Day of the week',
          String(settings.weeklyDay ?? 0),
          'text',
          true,
          weekdays.map((d, i) => ({ value: String(i), label: d })),
        )}${field('bk-weekly-keep', 'Weekly backups kept', settings.weeklyKeep, 'number')}</div>
        <div>${check('bk-monthly', '<b>Monthly backup</b>', settings.monthlyEnabled)}<div style="margin:6px 0 6px 18px">${check('bk-m1', 'The 1st day of the month', settings.monthlyDays & 1)}<br>${check('bk-m15', 'The 15th day of the month', settings.monthlyDays & 2)}</div>${field('bk-monthly-keep', 'Monthly backups kept', settings.monthlyKeep, 'number')}</div>
      </div>
      <p class="small muted">One backup a day at most: on a day due for several, it is the monthly one, else the weekly one. Each account keeps its newest backups of each kind up to these counts; manual backups and Run schedule count as daily.</p>
      <div class="grid cols-2" style="margin-top:10px">${field('bk-mode', 'Mode', settings.mode, 'text', true, [
        { value: 'incremental', label: 'Incremental' },
        { value: 'full', label: 'Full' },
      ])}${field('bk-db-mode', 'Database mode', settings.databaseMode || 'account', 'text', true, [
        { value: 'account', label: 'Per-account dumps' },
        { value: 'all', label: 'Entire MySQL directory (account dumps are kept too)' },
        { value: 'both', label: 'Both' },
      ])}${field('bk-engine', 'Backup engine', settings.engine || 'rsync', 'text', true, [
        { value: 'rsync', label: 'rsync (a hard-linked copy per backup)' },
        { value: 'restic', label: 'restic (deduplicated, faster for many files)' },
      ])}<div>${check('bk-compressed', 'Compress backup archive', settings.compressed)}<br>${check('bk-encrypt', 'Encrypt offsite archive (AES-256)', settings.encrypt)}</div></div>
      <h3 style="margin-top:14px">Files</h3>
      <div>${check('bk-suspended', 'Back up suspended accounts', settings.includeSuspended)}<br>${check('bk-logs', "Back up access logs (each site's current and rotated logs; kept for download, not restored over live logs)", settings.includeLogs)}<br>${check('bk-system', '<b>Back up System Files</b>: send the daily panel backup (panel database and /etc/otono) to the destinations, recommended for rebuilding the server', settings.systemFiles)}<div class="small muted" style="margin-left:18px">The copy holds the database password, the 2FA key and the TLS keys${sealing.encrypted === undefined ? '.' : sealing.encrypted ? '. It is encrypted: only your recovery key opens it.' : ', unencrypted: use only destinations you trust.'} Each destination keeps the newest 14.${sealing.encrypted === undefined ? '' : ` <button class="btn sm" id="bk-seal">${sealing.encrypted ? 'New recovery key' : 'Encrypt it'}</button>${sealing.encrypted ? ' <button class="btn sm" id="bk-unseal">Stop encrypting</button>' : ''}`}${sealing.fingerprint && !sealing.encrypted ? `<br>Copies are signed. Write down this server’s fingerprint and keep it elsewhere: with it, a restore refuses a copy that was changed at the destination.<br><span class="mono" style="user-select:all">${esc(sealing.fingerprint)}</span>` : ''}${sealing.signError ? `<br><b>Copies cannot be signed:</b> ${esc(sealing.signError)}` : ''}</div></div>
      <div class="field" style="margin-top:10px"><label>Accounts left out of scheduled backups</label><div>${excluded.map((a) => `<span class="badge" style="margin-right:6px">${esc(a.username)} <a href="#" data-bk-include="${a.id}" title="Back up again">✕</a></span>`).join('') || '<span class="small muted">None: every account is backed up.</span>'}</div>
        <div style="display:flex;gap:6px;margin-top:6px"><input id="bk-exclude-q" placeholder="Search accounts" style="max-width:200px"><select id="bk-exclude">${excludable.map((a) => `<option value="${a.id}">${esc(a.username)}${a.domain ? ` (${esc(a.domain)})` : ''}</option>`).join('')}</select><button class="btn sm" id="bk-exclude-go">Leave out</button></div></div>
      <div class="small muted" style="margin-top:10px">last run: ${settings.lastRun && settings.lastRun !== '0001-01-01T00:00:00Z' ? new Date(settings.lastRun).toLocaleString() : 'never'}<br>${esc(settings.lastResult || '')}</div>
      <button class="btn primary" id="save-backup-settings" style="margin-top:10px">Save schedule</button></div>`;
    content.innerHTML += `<div class="card" style="margin-bottom:14px"><div style="display:flex;justify-content:space-between;align-items:center"><h2>Destinations</h2><button class="btn" id="add-destination">Add destination</button></div><div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Enabled</th><th>Last test</th><th></th></tr></thead><tbody>${destinations.items.map((d) => `<tr><td>${esc(d.name)}</td><td>${esc(d.type)}</td><td data-i18n>${d.enabled ? 'yes' : 'no'}</td><td class="small">${esc(d.lastResult || '—')}</td><td><button class="btn sm" data-test-destination="${d.id}">Test</button> <button class="btn sm" data-switch-destination="${d.id}" data-on="${d.enabled ? 1 : 0}">${d.enabled ? 'Turn off' : 'Turn on'}</button> <button class="btn sm danger" data-del-destination="${d.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="5" class="muted">No destinations.</td></tr>'}</tbody></table></div></div>`;
    content.innerHTML += `<p class="small muted">${data.items.length} stored backup(s). <a href="/restore">Restore or download them</a>.</p>`;
  }
  if (view === 'restore')
    content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Account</th><th>Kind</th><th>Status</th><th>Size</th><th>Offsite</th><th>Storage</th><th>Path</th><th>Checksum</th><th>Created</th><th></th></tr></thead><tbody>${data.items.map((b) => `<tr><td>${esc(b.account)}${b.accountId ? '' : `<div class="small muted">${esc(b.username)} · terminated</div>`}</td><td>${esc(b.kind || 'full')}</td><td>${badge(b.status)}${b.pinned ? ' <span class="badge">pinned</span>' : ''}</td><td>${b.sizeMb} MB</td><td>${b.uploads || 0}</td><td class="mono small">${b.encryptedPath ? '🔒 encrypted' : b.archiveFormat || 'plaintext'}</td><td class="mono small">${b.archiveFormat === 'offsite' ? 'at the destination only' : esc(b.archivePath || b.path)}</td><td class="mono small">${esc(b.checksum)}</td><td class="small">${new Date(b.createdAt).toLocaleString()}</td><td>${b.status === 'completed' ? `${b.archiveFormat === 'offsite' ? '<span class="small muted" data-i18n>Did not fit on the server: use Restore from destination.</span> ' : `<a class="btn sm" href="/api/backups/${b.id}/download">Download</a> <button class="btn sm" data-backup-wizard="${b.id}">Wizard</button> ${b.accountId ? `<button class="btn sm" data-restore="${b.id}">Restore</button> ` : `<button class="btn sm" data-restore-account="${b.id}">Restore account</button> `}<button class="btn sm" data-archive="${b.id}">Archive</button> `}<button class="btn sm" data-pin="${b.id}" data-on="${b.pinned ? 1 : 0}" title="A pinned backup is never removed by retention">${b.pinned ? 'Unpin' : 'Pin'}</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="10" class="muted">No backups.</td></tr>'}</tbody></table></div>`;
  if (view === 'restore')
    document.getElementById('upload-backup').onclick = () =>
      openModal(
        'Upload backup',
        'A full account backup: one made by this panel (backup-….tar.gz) or by cPanel (cpmove-<user>.tar.gz, backup-<date>_<user>.tar.gz). The account it holds is read from the file; the next step asks whether to create it or restore over it.',
        `<div class="field"><label>Backup file</label><input type="file" name="file" accept=".gz,.tgz,.tar,application/gzip" required></div>${uploadProgressHtml}`,
        async () => {
          const file = document.getElementById('modal-form').file.files[0];
          if (!file) throw new Error('Choose a file');
          const r = await xhrUpload('/api/migrations/upload', file);
          await restoreUploadedArchive(r.archivePath);
        },
        'Upload',
      );
  if (view === 'config') {
    document.getElementById('save-backup-settings').onclick = async () => {
      const on = (id) => document.getElementById(id).checked;
      const num = (name) => Number(content.querySelector(`[name="${name}"]`).value);
      // The settings PATCH writes every field: send them all.
      await api('/api/backups/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          enabled: on('bk-enabled'),
          runHour: num('bk-hour'),
          dailyEnabled: on('bk-daily'),
          dailyDays: [0, 1, 2, 3, 4, 5, 6].reduce((m, i) => m | (on(`bk-dd-${i}`) ? 1 << i : 0), 0),
          dailyKeep: num('bk-daily-keep'),
          weeklyEnabled: on('bk-weekly'),
          weeklyDay: num('bk-weekly-day'),
          weeklyKeep: num('bk-weekly-keep'),
          monthlyEnabled: on('bk-monthly'),
          monthlyDays: (on('bk-m1') ? 1 : 0) | (on('bk-m15') ? 2 : 0),
          monthlyKeep: num('bk-monthly-keep'),
          includeSuspended: on('bk-suspended'),
          includeLogs: on('bk-logs'),
          systemFiles: on('bk-system'),
          mode: content.querySelector('[name="bk-mode"]').value,
          databaseMode: content.querySelector('[name="bk-db-mode"]').value,
          engine: content.querySelector('[name="bk-engine"]').value,
          compressed: on('bk-compressed'),
          encrypt: on('bk-encrypt'),
        }),
      });
      toast('Backup schedule saved');
      // Asked for when a lost server is rebuilt: too late to look it up then.
      if (on('bk-system') && !settings.systemFiles && sealing.fingerprint && !sealing.encrypted) {
        openModal(
          'Fingerprint of the panel backup',
          'Write it down and keep it away from this server and the destinations. When you rebuild the panel from a backup, it proves that nobody changed the copy. Without it the restore still works, but unchecked.',
          `<p class="mono" style="font-size:1.15em;user-select:all;word-break:break-all">${esc(sealing.fingerprint)}</p><label class="small"><input type="checkbox" required> I have stored the fingerprint</label>`,
          async () => {},
          'Done',
        );
        document.getElementById('cancel').remove();
      }
      renderPage();
    };
    const sealButton = (id, action, title, text) => {
      const button = document.getElementById(id);
      if (button)
        button.onclick = () =>
          openModal(
            title,
            text,
            field('password', 'Your password', '', 'password'),
            async (v) => {
              const r = await api('/api/server/panel-backup-key', {
                method: 'POST',
                body: JSON.stringify({ action, password: v.password }),
              });
              if (!r.key) {
                toast('Panel backups are sent unencrypted from now on');
                return renderPage();
              }
              openModal(
                'Your recovery key',
                'Write it down or print it, and keep it away from this server. It is shown only now. Without it nobody can open the encrypted panel backups, and a lost server cannot be rebuilt from them.',
                `<p class="mono" data-shown-once style="font-size:1.15em;user-select:all;word-break:break-all">${esc(r.key)}</p><label class="small"><input type="checkbox" required> I have stored the recovery key</label>`,
                async () => {},
                'Done',
              );
              document.getElementById('cancel').remove(); // the key is in use already
              renderPage();
            },
            title,
          );
    };
    sealButton(
      'bk-seal',
      'create',
      sealing.encrypted ? 'New recovery key' : 'Encrypt the panel backup',
      sealing.encrypted
        ? 'Copies sent from now on open with the new key only. Copies already at the destinations still need the old one: keep it until they are gone.'
        : 'Makes a recovery key. Copies sent from now on are encrypted with it. Unencrypted copies already at the destinations stay until newer ones replace them.',
    );
    sealButton(
      'bk-unseal',
      'remove',
      'Stop encrypting',
      'Copies sent from now on are not encrypted. Copies already at the destinations still need the recovery key: keep it until they are gone.',
    );
    const backupSwitch = async (id, enabled) => {
      await api(`/api/accounts/${id}/backup-enabled`, { method: 'PUT', body: JSON.stringify({ enabled }) });
      toast(enabled ? 'Account backed up again' : 'Account left out of scheduled backups');
      renderPage();
    };
    selectSearch('bk-exclude-q', 'bk-exclude', (v) => backupSwitch(Number(v), false));
    document.getElementById('bk-exclude-go').onclick = () => {
      const v = document.getElementById('bk-exclude').value;
      if (v) backupSwitch(Number(v), false);
    };
    content.querySelectorAll('[data-bk-include]').forEach(
      (el) =>
        (el.onclick = (e) => {
          e.preventDefault();
          backupSwitch(Number(el.dataset.bkInclude), true);
        }),
    );
    document.getElementById('add-destination').onclick = () => addDestination(true);
    content.querySelectorAll('[data-test-destination]').forEach(
      (b) =>
        (b.onclick = async () => {
          const r = await api(`/api/backup-destinations/${b.dataset.testDestination}/test`, { method: 'POST' });
          toast(r.ok ? 'Destination test passed' : r.error);
          renderPage();
        }),
    );
    content.querySelectorAll('[data-switch-destination]').forEach(
      (b) =>
        (b.onclick = async () => {
          const enabled = b.dataset.on === '0';
          if (!enabled && !confirm('Turn this destination off? No new backups are sent there.')) return;
          try {
            await api(`/api/backup-destinations/${b.dataset.switchDestination}`, {
              method: 'PATCH',
              body: JSON.stringify({ enabled }),
            });
            renderPage();
          } catch (e) {
            toast(e.message);
          }
        }),
    );
    content.querySelectorAll('[data-del-destination]').forEach(
      (b) =>
        (b.onclick = async () => {
          if (!confirm('Delete destination?')) return;
          await api(`/api/backup-destinations/${b.dataset.delDestination}`, { method: 'DELETE' });
          toast('Destination deleted');
          renderPage();
        }),
    );
    document.getElementById('run-schedule').onclick = async () => {
      const r = await api('/api/backups/run', { method: 'POST' });
      toast(r.queued ? 'Backup schedule queued' : r.message);
      renderPage();
    };
    document.getElementById('run-retention').onclick = async () => {
      await api('/api/backups/retention/run', { method: 'POST' });
      toast('Retention job queued');
    };
    document.getElementById('add-backup').onclick = () =>
      openModal(
        'Create backup',
        'Snapshot backups are incremental by default; a full snapshot is used when no previous snapshot exists.',
        field(
          'accountId',
          'Account',
          accounts.items[0]?.id,
          'text',
          true,
          accounts.items.map((a) => ({ value: a.id, label: a.domain })),
        ) +
          field('incremental', 'Incremental', '1', 'text', true, [
            { value: '1', label: 'Incremental' },
            { value: '0', label: 'Full' },
          ]),
        async (v) => {
          await api('/api/backups', {
            method: 'POST',
            body: JSON.stringify({ accountId: Number(v.accountId), incremental: v.incremental === '1' }),
          });
          toast('Backup queued');
          renderPage();
        },
      );
  }
  content.querySelectorAll('[data-restore]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Restore this backup over the account home and databases?')) return;
        await api(`/api/backups/${b.dataset.restore}/restore`, { method: 'POST' });
        toast('Restore queued');
      }),
  );
  content.querySelectorAll('[data-pin]').forEach(
    (b) =>
      (b.onclick = async () => {
        const pinned = b.dataset.on === '0';
        if (!pinned && !confirm('Unpin this backup? The next clean-up removes it when newer backups fill its place.'))
          return;
        try {
          await api(`/api/backups/${b.dataset.pin}/pin`, { method: 'PUT', body: JSON.stringify({ pinned }) });
          toast(pinned ? 'Backup pinned: it stays until you unpin it' : 'Backup unpinned');
          renderPage();
        } catch (e) {
          toast(e.message);
        }
      }),
  );
  content.querySelectorAll('[data-archive]').forEach(
    (b) =>
      (b.onclick = async () => {
        b.disabled = true;
        toast('Creating the archive…');
        try {
          await api(`/api/backups/${b.dataset.archive}/archive`, { method: 'POST' });
          toast('Archive created');
          renderPage();
        } finally {
          b.disabled = false;
        }
      }),
  );
  // A terminated account's backup: the account is built again (same username and domain)
  // and the backup restored into it.
  content.querySelectorAll('[data-restore-account]').forEach((b) => {
    b.onclick = async () => {
      const backup = data.items.find((x) => String(x.id) === b.dataset.restoreAccount);
      const packages = await api('/api/packages');
      openModal(
        'Restore account',
        `Creates ${backup.username} (${backup.account}) again and restores this backup into it: files, databases, mail, sites, DNS and cron. What cannot come back is named in the audit log.`,
        field('email', 'Owner email', '', 'email') +
          field('password', 'New password', '', 'password') +
          field(
            'packageId',
            'Package',
            packages.items[0]?.id,
            'text',
            true,
            packages.items.map((p) => ({ value: p.id, label: p.name })),
          ),
        async (v) => {
          const body = { email: v.email, password: v.password, packageId: Number(v.packageId) };
          if (v.includeOlder !== undefined) body.includeOlder = v.includeOlder === 'yes';
          try {
            await api(`/api/backups/${b.dataset.restoreAccount}/restore-account`, {
              method: 'POST',
              body: JSON.stringify(body),
            });
          } catch (error) {
            // Backups of an older terminated account with the same name: the administrator
            // decides whether they belong to the restored account too.
            if (error.code !== 'older_backups') throw error;
            document.querySelector('#modal-form .actions').insertAdjacentHTML(
              'beforebegin',
              field('includeOlder', 'Backups of the older account', 'no', 'text', true, [
                { value: 'no', label: "Keep them apart (only this account's backups)" },
                { value: 'yes', label: 'Link them to the restored account too' },
              ]),
            );
            throw new Error(`${error.message}. Choose below and submit again.`);
          }
          toast('Account restore queued');
          renderPage();
        },
        'Restore account',
      );
    };
  });
  content.querySelectorAll('[data-backup-wizard]').forEach((b) => {
    b.onclick = () => {
      const body =
        '<div class="grid cols-2">' +
        ['homedir', 'mysql', 'mysql-data', 'mail', 'ssl', 'dns', 'cron', 'logs']
          .map(
            (c) =>
              '<label class="small"><input type="checkbox" name="component" value="' +
              c +
              '" checked> ' +
              c +
              '</label>',
          )
          .join('') +
        '</div><p class="small muted">Partial downloads are built on the node and removed after transfer.</p><p><a class="btn sm" href="/api/backups/' +
        b.dataset.backupWizard +
        '/download">Full archive</a></p>';
      openModal(
        'Backup download wizard',
        'Choose components for a partial tar, or download the full archive.',
        body,
        async () => {
          const values = Array.from(document.querySelectorAll('[name="component"]:checked')).map((x) => x.value);
          if (!values.length) return toast('Select a component');
          window.location =
            '/api/backups/' + b.dataset.backupWizard + '/download?components=' + encodeURIComponent(values.join(','));
        },
      );
    };
  });
}

// ---- Admin: jobs (/jobs) -------------------------------------------------------------------
async function renderJobs(content) {
  const data = await api('/api/jobs');
  const several = data.servers > 1;
  content.innerHTML =
    head('Jobs', 'Queued and completed control-plane jobs.') +
    `<div class="table-wrap"><table><thead><tr><th>Type</th>${several ? '<th>Server</th>' : ''}<th>Status</th><th>Error</th><th>Created</th><th></th></tr></thead><tbody>${data.items.map((j) => `<tr><td><strong>${esc(j.type)}</strong></td>${several ? `<td class="small">${esc(j.server || '–')}</td>` : ''}<td>${badge(j.status)}</td><td class="small muted" data-i18n>${esc(j.error)}</td><td class="small">${new Date(j.createdAt).toLocaleString()}</td><td>${j.status === 'failed' ? `<button class="btn sm" data-retry-job="${esc(j.id)}">Retry</button>` : ''}${j.status === 'queued' ? `<button class="btn sm" data-cancel-job="${esc(j.id)}">Cancel</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No jobs.</td></tr>'}</tbody></table></div>`;
  content.querySelectorAll('[data-retry-job]').forEach((button) =>
    button.addEventListener('click', async () => {
      try {
        await api(`/api/jobs/${button.dataset.retryJob}/retry`, { method: 'POST' });
        toast('Job queued again');
        renderJobs(content);
      } catch (error) {
        toast(error.message);
      }
    }),
  );
  content.querySelectorAll('[data-cancel-job]').forEach((button) =>
    button.addEventListener('click', async () => {
      try {
        await api(`/api/jobs/${button.dataset.cancelJob}/cancel`, { method: 'POST' });
        toast('Job cancelled');
        renderJobs(content);
      } catch (error) {
        toast(error.message);
      }
    }),
  );
}

// Account pages: the router of the account panel. A feature that is off shows a notice instead of
// the page; an unknown route shows the account dashboard.
async function renderAccountPage(route, content) {
  if (route === '2fa') return renderTwoFactor(content);
  // The menu's own table, so a page that leaves the menu always says why, also one of pages-extra.js.
  if (state.accountFeatures?.[accountNavGate[route]] === false) {
    const [, label] = NAV.account.flatMap(([, , items]) => items).find(([key]) => key === route);
    content.innerHTML = head(label, 'This feature is disabled for your account.');
    return;
  }
  if (route === 'files') return renderFiles(content);
  if (route === 'cron') return renderCron(content);
  if (route === 'domains') return renderDomains(content);
  if (route === 'apps') return renderApps(content);
  if (route === 'git') return renderGit(content);
  if (route === 'stats') return renderStats(content);
  if (route === 'cache') return renderCache(content);
  if (route === 'mailtracking') return renderMailTracking(content);
  if (route === 'waf') return renderWAF(content);
  if (route === 'terminal') return renderAdminTerminal(content, true);
  if (route === 'ipblocker') return renderIPBlocker(content);
  if (route === 'mail') return renderMail(content);
  if (route === 'dns') return renderDNS(content);
  if (route === 'ftp') return renderFTP(content);
  if (route === 'ssl') return renderCertificates(content);
  if (route === 'php') return renderAccountPHP(content);
  if (route === 'diskusage') return renderDiskUsage(content);
  if (route === 'logs') return renderSiteLogs(content);
  if (route === 'sitetools') return renderSiteTools(content);
  if (route === 'ssh') return renderSSHKeys(content);
  if (route === 'metrics') return renderAccountMetrics(content);
  if (route === 'sites') {
    const data = await api('/api/account/sites');
    content.innerHTML = head('My sites', 'Domains attached to your hosting account.');
    content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Root</th><th>PHP</th><th>Engine</th><th>Status</th></tr></thead><tbody>${data.items.map((s) => `<tr><td><strong>${esc(s.domain)}</strong></td><td class="mono small">${esc(s.documentRoot)}</td><td>${esc(s.phpVersion)}</td><td>${esc(s.engine)}</td><td>${badge(s.status)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No sites.</td></tr>'}</tbody></table></div>`;
    return;
  }
  if (route === 'databases') return renderDatabases(content);
  if (route === 'databases-legacy') {
    const data = await api('/api/account/databases');
    content.innerHTML = head('My databases', 'MariaDB databases assigned to your account.');
    content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Database</th><th>User</th><th>Status</th></tr></thead><tbody>${data.items.map((d) => `<tr><td class="mono">${esc(d.name)}</td><td class="mono">${esc(d.username)}</td><td>${badge(d.status)}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No databases.</td></tr>'}</tbody></table></div>`;
    return;
  }
  if (route === 'backups') {
    const data = await api('/api/account/backups');
    const busy = data.items.some((b) => ['queued', 'running', 'restoring'].includes(b.status));
    content.innerHTML = head(
      'Backups',
      'A backup holds your files, mail and databases. It is saved in the backups folder of your File Manager and counts toward your disk space.',
      `${data.byDate && data.items.some((b) => b.browsable) ? `<button class="btn" id="account-restore-date" ${busy ? 'disabled' : ''}>Restore by date</button> ` : ''}<button class="btn" id="account-backup-upload" ${busy ? 'disabled' : ''}>Upload backup</button> <button class="btn primary" id="account-backup" ${busy ? 'disabled title="A backup or restore is running"' : ''}>Create backup</button>`,
    );
    const where = (b) =>
      b.file
        ? `<span class="mono small">${esc(b.file)}</span>${b.uploaded ? ' <span class="small muted">uploaded</span>' : ''}`
        : b.type === 'home'
          ? ''
          : '<span class="muted small">Made by your provider</span>';
    const actions = (b) => {
      if (b.status !== 'completed') return '';
      const restore = `<button class="btn sm" data-restore="${esc(b.id)}" ${busy ? 'disabled' : ''}>Restore</button>`;
      if (b.type === 'home') return restore;
      return `<a class="btn sm" href="${esc(resellerPath(`/api/account/backups/${b.id}/download`))}">Download</a> ${restore}`;
    };
    content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Created</th><th>Size</th><th>Status</th><th>File</th><th></th></tr></thead><tbody>${
      data.items
        .map(
          (b) =>
            `<tr><td class="small">${esc(new Date(b.createdAt).toLocaleString())}</td><td>${Number(b.sizeMb) < 1 ? esc(Math.max(1, Math.round(Number(b.sizeMb) * 1024))) + ' KB' : esc(Number(b.sizeMb).toFixed(1)) + ' MB'}</td><td>${badge(b.status)}${b.error ? `<div class="small muted" data-i18n>${esc(b.error)}</div>` : ''}</td><td>${where(b)}</td><td>${actions(b)}</td></tr>`,
        )
        .join('') || '<tr><td colspan="5" class="muted">No backups.</td></tr>'
    }</tbody></table></div>`;
    // A downloaded backup goes back into ~/backups, where the list picks it up. The folder
    // is made private first: another user of the server could read a file in a 0755 folder.
    document.getElementById('account-backup-upload').onclick = () =>
      openModal(
        'Upload backup',
        'A backup file you downloaded earlier (backup-….tar.gz). It is saved in the backups folder and listed here, ready to restore.',
        `<div class="field"><label>Backup file</label><input type="file" name="file" accept=".gz,application/gzip"></div>${uploadProgressHtml}`,
        async () => {
          const file = document.getElementById('modal-form').file.files[0];
          if (!file) throw new Error('Choose a file');
          await uploadBackupFile(file);
          toast('Backup uploaded');
          renderPage();
        },
        'Upload',
      );
    const byDate = document.getElementById('account-restore-date');
    if (byDate) byDate.onclick = () => restoreByDate(data.items.filter((b) => b.browsable));
    document.getElementById('account-backup').onclick = async () => {
      try {
        await api('/api/account/backups', { method: 'POST' });
        toast('Backup queued');
        renderPage();
      } catch (error) {
        toast(error.message);
      }
    };
    content.querySelectorAll('[data-restore]').forEach((button) => {
      button.onclick = async () => {
        if (
          !confirm(
            'Restore this backup? Files in the backup replace your current ones (files added since stay), and your databases go back to the state of the backup.',
          )
        )
          return;
        try {
          await api(`/api/account/backups/${button.dataset.restore}/restore`, { method: 'POST' });
          toast('Restore queued');
          renderPage();
        } catch (error) {
          toast(error.message);
        }
      };
    });
    return;
  }
  if (route === 'security') {
    const logins = await linkedLogins({ api, esc });
    content.innerHTML = head('Password', 'Change the password for your panel account.');
    content.innerHTML += `<div class="card"><form id="password-form" style="max-width:420px"><div class="field"><label>Current password</label><input name="current" type="password" required></div><div class="field"><label>New password</label><input name="password" type="password" required></div>${logins}<button class="btn primary">Update password</button></form></div>`;
    document.getElementById('password-form').onsubmit = async (event) => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(event.target).entries());
      try {
        await api('/api/account/password', {
          method: 'POST',
          body: JSON.stringify({ ...values, keepLogins: !!values.keepLogins }),
        });
        toast('Password changed; sign in again');
        state.user = null;
        renderLogin('Password changed. Sign in again.');
      } catch (error) {
        toast(error.message);
      }
    };
    return;
  }
  const data = await api('/api/account/overview');
  const allowed = new Set(navItems().map((i) => i.key));
  const link = (key) => (allowed.has(key) ? `/${key}` : '');
  content.innerHTML =
    head(
      data.domain,
      `Account ${data.accountId}`,
      `${badge(data.status)}${allowed.has('files') ? ` <a class="btn" href="/files">File manager</a>` : ''}`,
    ) +
    `<div class="grid cols-3">${statCard('Sites', fmt(data.counts.sites), 'Websites on this account', link('sites'))}${statCard('Databases', fmt(data.counts.databases), 'MariaDB', link('databases'))}${statCard('Backups', fmt(data.counts.backups), 'Stored archives', link('backups'))}${data.inodes != null ? statCard('Files', fmt(data.inodes), data.maxInodes ? `inodes · limit ${fmt(data.maxInodes)}` : 'inodes (files and folders)', link('files')) : ''}</div>` +
    `<h2 class="section-title">Common tasks</h2>${quickActions()}<h2 class="section-title">All tools</h2>${toolDirectory()}`;
}

// ---- Admin: architecture (/layout) ---------------------------------------------------------
async function renderLayout(content) {
  const data = await api('/api/system/layout');
  content.innerHTML = head(
    'Architecture',
    'Unprivileged control plane + privileged agent; MariaDB inventory + node-local flat files.',
  );
  content.innerHTML += `<div class="card"><h2>Separation</h2><p class="small">${esc(data.separation)}</p><p class="mono small">${esc(data.root)}</p></div>
    <div class="table-wrap" style="margin-top:14px"><table><thead><tr><th>Directory</th><th>Path</th><th>Exists</th><th>Mode</th></tr></thead><tbody>${data.directories.map((d) => `<tr><td>${esc(d.name)}</td><td class="mono small">${esc(d.path)}</td><td data-i18n>${d.exists ? 'yes' : 'no'}</td><td>${esc(d.mode || '')}</td></tr>`).join('')}</tbody></table></div>
    <div class="card" style="margin-top:14px"><h2>Account layout sample</h2><p class="muted small">${data.accounts.length} account directories. Files for ${esc(data.accounts[0] || 'none')}:</p><div class="grid cols-3">${data.sampleFiles.map((f) => `<div class="mono small">${esc(f.name)} <span class="muted">${esc(f.mode)}</span></div>`).join('') || '<span class="muted small">No account configuration files yet.</span>'}</div></div>`;
}

// ---- Admin: API tokens (/tokens) -----------------------------------------------------------
async function renderTokens(content) {
  const data = await api('/api/tokens');
  content.innerHTML = head(
    'API tokens',
    'Scoped bearer tokens. Shown once at creation; stored only as SHA-256 hashes.',
    `<button class="btn primary" id="add-token">Create token</button>`,
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Scopes</th><th>IP allowlist</th><th>Created</th><th>Last used</th><th>Expires</th><th>Status</th><th></th></tr></thead><tbody>${data.items.map((t) => `<tr><td><strong>${esc(t.name)}</strong>${t.account ? `<div class="small muted">of account ${esc(t.account)}</div>` : ''}</td><td>${esc(t.scopes)}</td><td class="mono small">${esc(t.ipAllowlist || 'any')}</td><td class="small">${new Date(t.createdAt).toLocaleDateString()}</td><td class="small" data-i18n>${t.lastUsedAt ? new Date(t.lastUsedAt).toLocaleString() : 'never'}</td><td class="small" data-i18n>${t.expiresAt ? new Date(t.expiresAt).toLocaleDateString() : 'never'}</td><td>${t.revokedAt ? badge('revoked') : badge('active')}</td><td><button class="btn sm danger" data-revoke="${t.id}">Revoke</button></td></tr>`).join('') || '<tr><td colspan="8" class="muted">No tokens.</td></tr>'}</tbody></table></div>`;
  document.getElementById('add-token').onclick = () =>
    openModal(
      'Create API token',
      'The token is displayed once. Use Authorization: Bearer <token>. IP allowlist accepts IPs or CIDRs; blank allows any source.',
      field('name', 'Name') +
        field('days', 'Expires in days (0 = never)', '90', 'number') +
        field('ipAllowlist', 'IP allowlist (comma separated)', '', 'text', false) +
        `<div class="field"><label>Scopes</label><div class="grid cols-2">${['accounts.read', 'accounts.write', 'sites.read', 'sites.write', 'dns.read', 'dns.write', 'mail.read', 'mail.write', 'databases.read', 'databases.write', 'backups.read', 'backups.write', 'ssl.read', 'ssl.write', 'files.read', 'files.write', 'security.read', 'security.write', 'monitoring.read', 'monitoring.write', 'migrations.read', 'migrations.write', 'features.read', 'features.write', 'whmcs', 'admin'].map((s) => `<label class="small"><input type="checkbox" name="scope" value="${s}"> ${s}</label>`).join('')}</div></div>`,
      async (v) => {
        const form = document.getElementById('modal-form');
        const scopes = Array.from(form.querySelectorAll('[name="scope"]:checked')).map((x) => x.value);
        const ipAllowlist = v.ipAllowlist
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean);
        const r = await api('/api/tokens', {
          method: 'POST',
          body: JSON.stringify({ name: v.name, days: Number(v.days), scopes, ipAllowlist }),
        });
        openModal(
          'Token created',
          'Copy it now; it cannot be shown again.',
          `<div class="mono" style="word-break:break-all">${esc(r.token)}</div>`,
          async () => {},
        );
        renderPage();
      },
    );
  content.querySelectorAll('[data-revoke]').forEach(
    (b) =>
      (b.onclick = async () => {
        await api(`/api/tokens/${b.dataset.revoke}`, { method: 'DELETE' });
        toast('Token revoked');
        renderPage();
      }),
  );
}

// Shell access per account: normal bash, jailed bash (own home only), or disabled (no SSH, no terminal).
async function renderShellAccess(content) {
  const data = await api('/api/accounts/shell');
  const modes = [
    ['normal', 'Normal shell'],
    ['jailed', 'Jailed shell'],
    ['disabled', 'Disabled'],
  ];
  content.innerHTML = head(
    'Shell access',
    'Choose the SSH and Terminal shell for each account. A jailed shell sees only its own home, read-only system programs and its own processes. Disabled turns off SSH and SFTP logins and hides the Terminal.',
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Account</th><th>User</th><th>Status</th>${modes.map(([, l]) => `<th>${l}</th>`).join('')}</tr></thead><tbody>${data.items.map((a) => `<tr><td>${esc(a.domain)}</td><td class="mono small">${esc(a.username)}</td><td>${badge(a.status)}</td>${modes.map(([m, l]) => `<td><label class="small"><input type="radio" name="shell-${a.id}" value="${m}" data-shell="${a.id}" aria-label="${esc(a.domain)}: ${l}" ${a.mode === m ? 'checked' : ''}></label></td>`).join('')}</tr>`).join('') || `<tr><td colspan="6" class="muted">No accounts.</td></tr>`}</tbody></table></div>
    <p class="small muted">Cron jobs, Git deploys, applications and PHP are not jailed. Accounts with the older SFTP-only SSH jail (API <span class="mono">POST /api/accounts/{id}/isolation</span>) cannot use the jailed shell.</p>`;
  content.querySelectorAll('[data-shell]').forEach(
    (input) =>
      (input.onchange = async () => {
        const id = input.dataset.shell;
        const before = data.items.find((a) => String(a.id) === id)?.mode;
        content.querySelectorAll(`[data-shell="${id}"]`).forEach((x) => {
          x.disabled = true;
        });
        try {
          await api(`/api/accounts/${id}/shell`, { method: 'PUT', body: JSON.stringify({ mode: input.value }) });
          toast('Shell access saved');
          renderPage();
        } catch (e) {
          toast(e.message);
          content.querySelectorAll(`[data-shell="${id}"]`).forEach((x) => {
            x.disabled = false;
            x.checked = x.value === before;
          });
        }
      }),
  );
}

// section: 'networking', 'services', 'dnscluster', 'bandwidth', 'emailusers', or 'all' (old /serveradmin link).
async function renderServerAdmin(content, section = 'all') {
  const want = (s) => section === 'all' || section === s;
  const none = Promise.resolve({ items: [] });
  const [services, processes, network, clusters, bandwidth] = await Promise.all([
    want('services') ? api('/api/server/services') : none,
    want('services') ? api('/api/server/processes') : none,
    want('networking') ? api('/api/server/network') : Promise.resolve({}),
    want('dnscluster') ? api('/api/server/dns-clusters') : none,
    want('bandwidth') ? api('/api/server/bandwidth') : none,
  ]);
  const titles = {
    all: ['Server admin', 'Services, processes, hostname, resolvers, IP addresses, DNS cluster and bandwidth.'],
    networking: [
      'Hostname & resolvers',
      'The server name, the DNS resolvers it uses, the nameservers given to new accounts. Its addresses are under IP addresses.',
    ],
    services: ['Service manager', 'Service status and restart, and running processes.'],
    dnscluster: ['DNS cluster', 'Other name servers that keep a copy of this server’s DNS zones.'],
    bandwidth: ['Disk & bandwidth', 'Disk space, web traffic of this month and the limits of each account.'],
    emailusers: ['Email all users', 'Send a plain-text message to every active mailbox and account owner.'],
  };
  content.innerHTML = head(
    ...titles[section],
    want('emailusers') ? `<button class="btn primary" id="email-all">Email all users</button>` : '',
  );
  if (want('networking'))
    content.innerHTML += `<div class="card" style="margin-bottom:14px"><h2>Hostname</h2><p class="small muted">Current: <span class="mono">${esc(network.fqdn || network.hostname || '')}</span>. Use a fully qualified name that resolves to this server, such as <span class="mono">server.example.com</span>. Mail uses it in HELO and as the sender domain for system mail.</p><div style="display:flex;gap:8px;align-items:end"><label class="small" style="flex:1">New hostname<input id="net-hostname" value="${esc(network.fqdn || network.hostname || '')}"></label><button class="btn primary" id="save-hostname">Change hostname</button></div></div>
    <div class="grid cols-2" style="margin-bottom:14px"><div class="card"><h2>Resolvers</h2><p class="small muted">DNS servers this server uses for lookups.</p><label class="small">Resolvers (comma separated)<input id="net-resolvers" value="${esc((network.resolvers || []).join(', '))}"></label><button class="btn sm" id="save-resolvers">Save resolvers</button></div><div class="card"><h2>Nameservers</h2><p class="small muted">Given to new DNS zones; existing zones keep theirs, and a reseller’s own come first. Leave empty for ns1 and ns2 of each domain.</p><label class="small">Nameservers<input id="net-ns" value="${esc((network.nameservers || []).join(', '))}"></label><button class="btn sm" id="save-ns">Save nameservers</button></div></div>`;
  const unused = (services.items || []).filter((s) => s.used === false).map((s) => s.name);
  const unitLabels = { lshttpd: 'LiteSpeed web server', csf: 'CSF firewall', lfd: 'CSF login failure blocking' };
  if (want('services'))
    content.innerHTML += `<div class="card"><h2>Services</h2><div class="table-wrap"><table><thead><tr><th>Unit</th><th>Active</th><th></th></tr></thead><tbody>${(
      services.items || []
    )
      .filter((s) => s.used !== false)
      .map(
        (s) =>
          `<tr><td class="mono small">${esc(s.name)}${unitLabels[s.name] ? `<div class="muted">${unitLabels[s.name]}</div>` : ''}</td><td>${badge(s.active)}</td><td><button class="btn sm" data-service-restart="${esc(s.name)}">Restart</button></td></tr>`,
      )
      .join(
        '',
      )}</tbody></table></div>${unused.length ? `<p class="small muted">Installed but not used on this server, so off on purpose: ${esc(unused.join(', '))}.</p>` : ''}</div>`;
  if (want('services'))
    content.innerHTML += `<div class="card" style="margin-top:14px"><h2>Processes</h2><div class="table-wrap"><table><thead><tr><th>PID</th><th>User</th><th>CPU</th><th>Mem</th><th>Command</th><th></th></tr></thead><tbody>${(
      processes.items || []
    )
      .slice(0, 30)
      .map(
        (p) =>
          `<tr><td>${p.pid}</td><td>${esc(p.user)}</td><td>${esc(p.cpu)}</td><td>${esc(p.mem)}</td><td class="mono small">${esc(p.command)}</td><td><button class="btn sm danger" data-kill="${p.pid}">Kill</button></td></tr>`,
      )
      .join('')}</tbody></table></div></div>`;
  if (want('dnscluster'))
    content.innerHTML += `${
      clusters.own?.length > 1
        ? `<div class="card" style="margin-top:14px"><h2>Name servers of this panel</h2><p class="small muted">Each one answers for every domain. A change is saved on the server of the account, and the others copy it by themselves within seconds. Nothing is set up here.</p><div class="table-wrap"><table><thead><tr><th>Server</th><th>Address</th><th>Holds</th><th>Status</th></tr></thead><tbody>${clusters.own
            .map(
              (n) =>
                `<tr><td><strong>${esc(n.name)}</strong></td><td class="mono small">${esc(n.address || '')}</td><td class="small" data-i18n>${n.dnsOnly ? 'Copies of all zones, for DNS only' : 'The zones of its accounts, and copies of the others'}</td><td>${badge(n.online ? 'online' : 'offline')}</td></tr>`,
            )
            .join('')}</tbody></table></div></div>`
        : ''
    }<div class="card" style="margin-top:14px"><h2>${clusters.own?.length > 1 ? 'Name servers outside this panel' : 'DNS cluster'}</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Peer</th><th>Status</th><th></th></tr></thead><tbody>${(clusters.items || []).map((c) => `<tr><td>${esc(c.name)}</td><td class="mono small">${esc(c.peer)}</td><td>${badge(c.status)}${c.lastError ? `<div class="small muted">${esc(c.lastError)}</div>` : ''}</td><td><button class="btn sm" data-cluster-test="${c.id}">Test</button> <button class="btn sm danger" data-cluster-delete="${c.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No peers.</td></tr>'}</tbody></table></div><button class="btn sm" id="add-cluster" style="margin-top:8px">Add peer</button>${clusters.public === false ? `<p class="small" style="margin-top:14px">The name server answers only this server now, so no peer can copy a zone and nobody can look one up.</p><button class="btn sm" id="dns-public">Answer the internet</button>` : ''}${clusters.copies ? `${clusters.hidden?.length ? `<p class="small"><strong>Not copied:</strong> the zones on ${esc(clusters.hidden.join(', '))}. A server needs a public address before others can copy its zones.</p>` : ''}` : ''}${clusters.setup && clusters.items.length ? `<h3 style="margin-top:14px">Set up a peer</h3><p class="small muted">Once per peer, in its named.conf (BIND 9.18 or later). New, changed and removed zones then follow by themselves. The key is a secret.</p><textarea class="mono small" rows="16" style="width:100%" readonly>${esc(clusters.setup)}</textarea>` : ''}${(clusters
      .items?.length
      ? clusters.servers || []
      : []
    )
      .filter((n) => !n.dnsOnly)
      .map(
        (n) =>
          `<h3 style="margin-top:14px">Set up a peer for the server ${esc(n.name)}</h3>${n.setup ? `<p class="small muted">The zones of the accounts on ${esc(n.name)} come from that server: a peer needs these lines too.</p><textarea class="mono small" rows="16" style="width:100%" readonly>${esc(n.setup)}</textarea>` : `<p class="small muted">${esc(n.error || 'No peers yet.')}</p>`}`,
      )
      .join('')}</div>`;
  if (want('bandwidth'))
    content.innerHTML += `<div class="card" style="margin-top:14px"><h2>Use and limits</h2><p class="small muted">Counted every 6 hours. Bandwidth is the web traffic in the site logs; FTP and mail are not in it.</p><div class="table-wrap"><table><thead><tr><th>Account</th><th>Disk MB</th><th>Bandwidth MB</th><th>Limit MB</th><th>Usage</th><th></th></tr></thead><tbody>${(bandwidth.items || []).map((b) => `<tr><td>${esc(b.domain)}<div class="small muted" data-i18n>${b.countedAt ? esc(new Date(b.countedAt).toLocaleString()) : 'Not counted yet'}</div></td><td>${fmt(b.diskMb)} / ${b.diskLimitMb ? fmt(b.diskLimitMb) : '∞'}</td><td>${fmt(b.usedMb)}</td><td data-i18n>${b.limitMb ? fmt(b.limitMb) : '∞'}${b.overrideMb ? ' (override)' : ''}</td><td>${b.percent}%</td><td><button class="btn sm" data-bw-limit="${b.id}" data-bw-value="${b.overrideMb || b.limitMb}">Set limit</button></td></tr>`).join('')}</tbody></table></div><button class="btn sm" id="recount-usage" style="margin-top:8px">Count now</button></div>`;
  document.querySelectorAll('[data-service-restart]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm(`Restart ${b.dataset.serviceRestart}?`)) return;
        await api('/api/server/services', {
          method: 'POST',
          body: JSON.stringify({ unit: b.dataset.serviceRestart, action: 'restart' }),
        });
        toast('Restarted ' + b.dataset.serviceRestart);
        renderPage();
      }),
  );
  document.querySelectorAll('[data-kill]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Send TERM to PID ' + b.dataset.kill + '?')) return;
        await api('/api/server/processes', {
          method: 'POST',
          body: JSON.stringify({ pid: Number(b.dataset.kill), signal: 'TERM' }),
        });
        toast('Signal sent');
        renderPage();
      }),
  );
  // A section that is not shown has no button. The "|| {}" lets the assignment run without one.
  (document.getElementById('save-hostname') || {}).onclick = async () => {
    const name = document.getElementById('net-hostname').value.trim();
    if (!confirm(`Change the server hostname to ${name}? Mail starts using it at once.`)) return;
    const r = await api('/api/server/network', {
      method: 'PATCH',
      body: JSON.stringify({ action: 'hostname', hostname: name }),
    });
    toast(['Hostname changed', ...(r.notes || [])].join('. '));
    renderPage();
  };
  (document.getElementById('save-resolvers') || {}).onclick = async () => {
    await api('/api/server/network', {
      method: 'PATCH',
      body: JSON.stringify({
        action: 'resolvers',
        resolvers: document
          .getElementById('net-resolvers')
          .value.split(',')
          .map((x) => x.trim())
          .filter(Boolean),
      }),
    });
    toast('Resolvers saved');
  };
  (document.getElementById('save-ns') || {}).onclick = async () => {
    await api('/api/server/network', {
      method: 'PATCH',
      body: JSON.stringify({
        action: 'nameservers',
        nameservers: document
          .getElementById('net-ns')
          .value.split(',')
          .map((x) => x.trim())
          .filter(Boolean),
      }),
    });
    toast('Nameservers saved');
  };
  (document.getElementById('add-cluster') || {}).onclick = () =>
    openModal(
      'Add DNS cluster peer',
      'A name server that will copy all zones of this server. After adding it, set it up with the lines shown on this page.',
      field('name', 'Name', 'dns2') + field('peer', 'IP address, or address:port', ''),
      async (v) => {
        await api('/api/server/dns-clusters', { method: 'POST', body: JSON.stringify(v) });
        toast('Cluster peer added');
        renderPage();
      },
    );
  document.querySelectorAll('[data-cluster-test]').forEach(
    (b) =>
      (b.onclick = async () => {
        const r = await api(`/api/server/dns-clusters/${b.dataset.clusterTest}/test`, { method: 'POST', body: '{}' });
        toast(r.ok ? `The peer has all ${r.zones} zones` : r.error);
        renderPage();
      }),
  );
  (document.getElementById('dns-public') || {}).onclick = async () => {
    if (
      !confirm(
        'Open the name server to the internet? It answers for the zones of this panel only; looking up other names stays limited to this server. Port 53 opens in the firewall. The servers of this panel then copy each other’s zones.',
      )
    )
      return;
    await api('/api/server/dns-public', { method: 'POST', body: '{}' });
    toast('The name server answers the internet');
    renderPage();
  };
  (document.getElementById('recount-usage') || {}).onclick = async () => {
    await api('/api/server/bandwidth', { method: 'POST', body: '{}' });
    toast('Counting starts within a minute');
  };
  document.querySelectorAll('[data-cluster-delete]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this DNS cluster peer?')) return;
        await api(`/api/server/dns-clusters/${b.dataset.clusterDelete}`, { method: 'DELETE' });
        toast('Peer removed');
        renderPage();
      }),
  );
  document.querySelectorAll('[data-bw-limit]').forEach(
    (b) =>
      (b.onclick = () =>
        openModal(
          'Bandwidth limit',
          '0 means use the package limit.',
          field('limit', 'Limit MB', b.dataset.bwValue, 'number'),
          async (v) => {
            await api(`/api/server/bandwidth/${b.dataset.bwLimit}`, {
              method: 'PATCH',
              body: JSON.stringify({ limitMb: Number(v.limit) }),
            });
            toast('Bandwidth limit saved');
            renderPage();
          },
        )),
  );
  (document.getElementById('email-all') || {}).onclick = () =>
    openModal(
      'Email all users',
      'Sends a plain-text message to every active mailbox and account owner email.',
      field('subject', 'Subject', 'Otono Panel maintenance') +
        `<div class="field"><label>Message</label><textarea name="body" rows="6"></textarea></div>`,
      async (v) => {
        const body = document.querySelector('[name="body"]').value;
        await api('/api/server/email-all', { method: 'POST', body: JSON.stringify({ subject: v.subject, body }) });
        toast('Broadcast queued');
      },
    );
}

// ---- Account: domains (/domains) -----------------------------------------------------------
async function renderDomains(content) {
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  if (isAccount) accountId = (await api('/api/account/overview')).accountId;
  else {
    accounts = await api('/api/accounts');
    if (!accounts.items.length) {
      content.innerHTML = head('Domains', 'No accounts.');
      return;
    }
    accountId = Number(state.domainsAccount || accounts.items[0].id);
  }
  const base = isAccount ? '/api/account/domains' : '/api/domains';
  const data = await api(`${base}?accountId=${accountId}`);
  content.innerHTML = head(
    'Domains',
    'Addon domains, subdomains, aliases and redirects.',
    `<button class="btn primary" id="add-domain">Add domain</button>`,
  );
  content.innerHTML += `<div class="card">${isAccount ? '' : `<label class="small">Account <select id="domains-account">${accounts.items.map((a) => `<option value="${a.id}" ${a.id === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`}<div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Domain</th><th>Type</th><th>Document root / redirect</th><th>Status</th><th></th></tr></thead><tbody>${(data.items || []).map((d) => `<tr><td class="mono small">${esc(d.domain)}</td><td>${badge(d.type)}</td><td class="mono small">${esc(d.type === 'redirect' ? d.redirectTo : d.documentRoot)}</td><td>${badge(d.status)}</td><td>${d.type === 'main' ? '' : `<button class="btn sm danger" data-domain-delete="${d.id}">Delete</button>`}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No domains.</td></tr>'}</tbody></table></div></div>`;
  if (!isAccount)
    document.getElementById('domains-account').onchange = (e) => {
      state.domainsAccount = Number(e.target.value);
      renderPage();
    };
  // Sites an alias can point at: every domain with its own folder, the main domain first.
  const parents = (data.items || []).filter((d) => d.type !== 'alias' && d.type !== 'redirect');
  document.getElementById('add-domain').onclick = () => {
    openModal(
      'Add domain',
      'Addon domain: a new site with its own folder. Subdomain: a site under one of your domains. Alias: another name that shows the same site. Redirect: sends visitors to another address (301).',
      field('type', 'Type', 'addon', 'text', true, [
        { value: 'addon', label: 'Addon domain' },
        { value: 'subdomain', label: 'Subdomain' },
        { value: 'alias', label: 'Alias' },
        { value: 'redirect', label: 'Redirect' },
      ]) +
        field('domain', 'Domain', '', 'text', true) +
        (parents.length
          ? field(
              'parent',
              'Show the same site as',
              parents[0].domain,
              'text',
              true,
              parents.map((d) => ({ value: d.domain, label: d.domain })),
            )
          : '') +
        (lacksFiles(state.access)
          ? ''
          : field('path', 'Folder (optional; empty: a new folder in public_html)', '', 'text', false)) +
        field('redirectTo', 'Send visitors to (http:// or https://)', '', 'url', true),
      async (v) => {
        // Only the fields of the chosen type go to the API.
        if (v.type !== 'alias') delete v.parent;
        if (v.type !== 'addon' && v.type !== 'subdomain') delete v.path;
        if (v.type !== 'redirect') delete v.redirectTo;
        await api(`${base}?accountId=${accountId}`, { method: 'POST', body: JSON.stringify(v) });
        toast('Domain queued');
        renderPage();
      },
    );
    // Show each field only for the types that use it; a hidden field is not required.
    const form = document.getElementById('modal-form');
    const show = { parent: ['alias'], path: ['addon', 'subdomain'], redirectTo: ['redirect'] };
    const sync = () => {
      const type = form.elements.type.value;
      for (const [name, types] of Object.entries(show)) {
        const el = form.elements[name];
        if (!el) continue;
        const on = types.includes(type);
        el.closest('.field').hidden = !on;
        el.disabled = !on;
      }
    };
    form.elements.type.onchange = sync;
    sync();
  };
  content.querySelectorAll('[data-domain-delete]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Delete this domain and its vhost?')) return;
        await api(`${base}/${b.dataset.domainDelete}?accountId=${accountId}`, { method: 'DELETE' });
        toast('Domain deleting');
        renderPage();
      }),
  );
}

// selectSearch: a search box narrows a <select>; Enter picks the first match (pick(value)).
function selectSearch(inputId, selectId, pick) {
  const q = document.getElementById(inputId);
  const sel = document.getElementById(selectId);
  q.oninput = () => {
    const t = q.value.trim().toLowerCase();
    [...sel.options].forEach((o) => {
      o.hidden = !!t && !o.textContent.toLowerCase().includes(t);
    });
  };
  q.onkeydown = (e) => {
    if (e.key !== 'Enter') return;
    const o = [...sel.options].find((x) => !x.hidden);
    if (o) pick(o.value);
  };
}

// ---- Applications (/apps) ------------------------------------------------------------------
async function renderApps(content) {
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  if (isAccount) accountId = (await api('/api/account/overview')).accountId;
  else {
    accounts = await api('/api/accounts');
    if (!accounts.items.length) {
      content.innerHTML = head('Applications', 'No accounts.');
      return;
    }
    accountId = Number(state.appsAccount || accounts.items[0].id);
  }
  const base = isAccount ? '/api/account/apps' : '/api/apps';
  const [data, domains] = await Promise.all([
    api(`${base}?accountId=${accountId}`),
    api(isAccount ? '/api/account/domains' : `/api/domains?accountId=${accountId}`).catch(() => ({ items: [] })),
  ]);
  const domainChoices = [
    { value: '', label: 'None: use the port' },
    ...(domains.items || [])
      .filter((d) => !['redirect', 'alias'].includes(d.siteType || d.type))
      .map((d) => ({ value: d.domain, label: d.domain })),
  ];
  content.innerHTML = head(
    'Applications',
    'Node.js, Python and Ruby services managed by systemd, plus the WordPress installer.',
    `<button class="btn primary" id="add-app">Add app</button> <button class="btn" id="add-wp">WordPress</button>`,
  );
  content.innerHTML += `<div class="card">${
    isAccount
      ? ''
      : `<label class="small">Account <input id="apps-account-q" placeholder="Search domain" style="width:180px"> <select id="apps-account">${[
          ...accounts.items,
        ]
          .sort((x, y) => x.domain.localeCompare(y.domain))
          .map((a) => `<option value="${a.id}" ${a.id === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`)
          .join('')}</select></label>`
  }<div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Name</th><th>Runtime</th><th>Port / URL</th><th>Status</th><th>Command / Error</th><th></th></tr></thead><tbody>${(data.items || []).map((a) => `<tr><td><strong>${esc(a.name)}</strong><div class="mono small">${esc(a.appRoot)}</div></td><td>${esc(a.runtime)}</td><td>${a.port || ''}${a.url ? `<div class="small">${/^https?:\/\//i.test(a.url) ? `<a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.url)}</a>` : esc(a.url)}</div>` : ''}</td><td>${badge(a.status)}</td><td class="mono small">${esc(a.lastError || a.command)}</td><td>${a.port ? `<button class="btn sm" data-app-domain="${a.id}">Domain</button> ` : ''}<button class="btn sm" data-app-action="restart" data-app-id="${a.id}">Restart</button> <button class="btn sm danger" data-app-action="delete" data-app-id="${a.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="6" class="muted">No applications.</td></tr>'}</tbody></table></div></div>`;
  if (!isAccount) {
    const sel = document.getElementById('apps-account');
    sel.onchange = (e) => {
      state.appsAccount = Number(e.target.value);
      renderPage();
    };
    selectSearch('apps-account-q', 'apps-account', (v) => {
      state.appsAccount = Number(v);
      renderPage();
    });
  }
  document.getElementById('add-app').onclick = () =>
    openModal(
      'Add Node.js, Python or Ruby app',
      'The command runs as the account user via systemd. Use $PORT to bind the assigned port.',
      field('name', 'Name', 'myapp') +
        field('runtime', 'Runtime', 'node', 'text', true, [
          { value: 'node', label: 'Node.js' },
          { value: 'python', label: 'Python' },
          { value: 'ruby', label: 'Ruby' },
        ]) +
        field('domain', 'Domain (the app answers for the whole domain)', '', 'text', false, domainChoices) +
        '<div class="field"><label>Port (30000–32767, unique across all apps)</label><input name="port" type="number" min="30000" max="32767" step="1" value="31000" required><span class="small muted">Pick a free port in 30000–32767. The panel rejects ports already used by another app.</span></div>' +
        field('command', 'Start command', 'node server.js') +
        field('appRoot', 'App directory', 'apps/myapp'),
      async (v) => {
        await api(`${base}?accountId=${accountId}`, {
          method: 'POST',
          body: JSON.stringify({ ...v, port: Number(v.port) }),
        });
        toast('App deployment queued');
        renderPage();
      },
    );
  document.getElementById('add-wp').onclick = () =>
    openModal(
      'Install WordPress',
      'Installs WordPress under the account web root and creates its database.',
      field('path', 'Path', 'public_html/wp') +
        field('title', 'Site title', 'My WordPress') +
        field('adminUser', 'Admin user', 'admin') +
        field('adminPassword', 'Admin password', '', 'password') +
        field('adminEmail', 'Admin email', 'admin@example.com'),
      async (v) => {
        await api(isAccount ? '/api/account/wordpress' : `/api/wordpress?accountId=${accountId}`, {
          method: 'POST',
          body: JSON.stringify(v),
        });
        toast('WordPress installation queued');
        renderPage();
      },
    );
  content.querySelectorAll('[data-app-domain]').forEach(
    (b) =>
      (b.onclick = () => {
        const app = data.items.find((a) => String(a.id) === b.dataset.appDomain);
        openModal(
          `Domain of ${app.name}`,
          'The app answers every request of the domain instead of the files in its folder, and its port is closed to the outside. With no domain the port is open again. The app restarts.',
          field('domain', 'Domain', app.domain, 'text', false, domainChoices),
          async (v) => {
            await api(`${base}/${app.id}/domain?accountId=${accountId}`, {
              method: 'PUT',
              body: JSON.stringify({ domain: v.domain }),
            });
            toast('Change queued');
            renderPage();
          },
        );
      }),
  );
  content.querySelectorAll('[data-app-action]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (b.dataset.appAction === 'delete' && !confirm('Delete this app and its systemd unit?')) return;
        const path = isAccount
          ? `/api/account/apps/${b.dataset.appId}/action`
          : `/api/apps/${b.dataset.appId}/action?accountId=${accountId}`;
        const sep = path.includes('?') ? '&' : '?'; // the admin path already has ?accountId=
        await api(`${path}${sep}action=${b.dataset.appAction}`, { method: 'POST', body: '{}' });
        toast('App ' + b.dataset.appAction);
        renderPage();
      }),
  );
}

// ---- Git deploy (/git) ---------------------------------------------------------------------
async function renderGit(content) {
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  if (isAccount) accountId = (await api('/api/account/overview')).accountId;
  else {
    accounts = await api('/api/accounts');
    if (!accounts.items.length) {
      content.innerHTML = head('Git Deploy', 'No accounts.');
      return;
    }
    accountId = Number(state.gitAccount || accounts.items[0].id);
  }
  const base = isAccount ? '/api/account/git' : '/api/git';
  const data = await api(`${base}?accountId=${accountId}`);
  content.innerHTML = head(
    'Git Deploy',
    'Deploy a public Git repository into an account directory.',
    `<button class="btn primary" id="add-git">Add deployment</button>`,
  );
  content.innerHTML += `<div class="card">${isAccount ? '' : `<label class="small">Account <select id="git-account">${accounts.items.map((a) => `<option value="${a.id}" ${a.id === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`}<div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Repo</th><th>Branch</th><th>Path</th><th>Status</th><th>Commit</th><th></th></tr></thead><tbody>${(data.items || []).map((g) => `<tr><td class="mono small">${esc(g.repoUrl)}<div class="small muted">${esc(g.lastError || '')}</div></td><td>${esc(g.branch)}</td><td class="mono small">${esc(g.path)}</td><td>${badge(g.status)}</td><td class="mono small">${esc(g.lastCommit || '—')}</td><td><button class="btn sm" data-git-deploy="${g.id}">Deploy</button> <button class="btn sm danger" data-git-delete="${g.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="6" class="muted">No deployments.</td></tr>'}</tbody></table></div></div>`;
  if (!isAccount)
    document.getElementById('git-account').onchange = (e) => {
      state.gitAccount = Number(e.target.value);
      renderPage();
    };
  document.getElementById('add-git').onclick = () =>
    openModal(
      'Add Git deployment',
      'Public HTTPS/Git/file repository. Target path is relative to the account home.',
      field('repoUrl', 'Repository URL', 'https://github.com/example/repo.git') +
        field('branch', 'Branch', 'main') +
        field('path', 'Target path', 'public_html'),
      async (v) => {
        await api(base, { method: 'POST', body: JSON.stringify({ ...v, accountId }) });
        toast('Deployment queued');
        renderPage();
      },
    );
  content.querySelectorAll('[data-git-deploy]').forEach(
    (b) =>
      (b.onclick = async () => {
        await api(`${base}/${b.dataset.gitDeploy}/deploy`, { method: 'POST', body: JSON.stringify({ accountId }) });
        toast('Deployment queued');
        renderPage();
      }),
  );
  content.querySelectorAll('[data-git-delete]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this deployment?')) return;
        await api(`${base}/${b.dataset.gitDelete}?accountId=${accountId}`, { method: 'DELETE' });
        toast('Deployment removed');
        renderPage();
      }),
  );
}

// ---- Account: NGINX cache (/cache) ---------------------------------------------------------
async function renderCache(content) {
  const data = await api('/api/account/cache');
  content.innerHTML = head('NGINX Cache', 'Cache the Apache origin response for all sites in this account.');
  content.innerHTML += `<div class="card"><label class="switch"><input type="checkbox" role="switch" id="cache-enabled" ${data.enabled ? 'checked' : ''}><span></span> NGINX page cache <span class="muted small" id="cache-state">${data.enabled ? 'on' : 'off'}</span></label>${field('cache-ttl', 'Cache TTL seconds', data.ttl || 600, 'number')}<button class="btn primary" id="save-cache">Save TTL</button> <button class="btn" id="purge-cache" ${data.enabled ? '' : 'disabled'}>Clear cache</button><p class="small muted">The switch applies at once to every site on this account. The NGINX front caches 200/301/302 responses; direct NGINX-only sites are not affected. Clear cache empties the cache of all sites on this account.</p></div>`;
  const sw = document.getElementById('cache-enabled');
  if (!data.enabled && lacksFiles(state.access)) {
    sw.disabled = true;
    sw.closest('.switch').title = 'Only the account owner, or somebody with access to the files, can turn this on';
  }
  const ttl = () => Number(content.querySelector('[name="cache-ttl"]').value);
  const save = async (enabled) => {
    const r = await api('/api/account/cache', { method: 'PATCH', body: JSON.stringify({ enabled, ttl: ttl() }) });
    toast(`Cache ${r.enabled ? 'enabled' : 'disabled'} for ${r.sites} site(s)`);
    return r;
  };
  sw.onchange = async () => {
    sw.disabled = true;
    try {
      const r = await save(sw.checked);
      document.getElementById('cache-state').textContent = r.enabled ? 'on' : 'off';
      document.getElementById('purge-cache').disabled = !r.enabled;
    } catch (e) {
      sw.checked = !sw.checked;
      toast(e.message);
    } finally {
      sw.disabled = false;
    }
  };
  document.getElementById('save-cache').onclick = async () => {
    try {
      await save(sw.checked);
    } catch (e) {
      toast(e.message);
    }
  };
  document.getElementById('purge-cache').onclick = async () => {
    try {
      const r = await api('/api/account/cache/purge', { method: 'POST' });
      toast(`Cache cleared for ${r.cleared} site(s)`);
    } catch (e) {
      toast(e.message);
    }
  };
}

// ---- Statistics (/stats) -------------------------------------------------------------------
async function renderStats(content) {
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  let domain = '';
  if (isAccount) {
    const ov = await api('/api/account/overview');
    accountId = ov.accountId;
    const sites = await api('/api/account/sites');
    domain = sites.items[0]?.domain || '';
  } else {
    accounts = await api('/api/accounts');
    if (!accounts.items.length) {
      content.innerHTML = head('Statistics', 'No accounts.');
      return;
    }
    accountId = Number(state.statsAccount || accounts.items[0].id);
    const sites = await api('/api/sites');
    domain = (sites.items.find((s) => Number(s.accountId) === accountId) || {}).domain || '';
  }
  const base = isAccount ? '/api/account/stats' : `/api/stats?accountId=${accountId}&`;
  const data = await api(`${base}${isAccount ? '?' : '&'}domain=${encodeURIComponent(domain)}&days=30`);
  const total = data.total || { hits: 0, visitors: 0, bytes: 0 };
  content.innerHTML = head(
    'Statistics',
    'AWStats/Analog-style access-log visits and bandwidth for this domain.',
    `<button class="btn" id="stats-refresh">Refresh</button>`,
  );
  content.innerHTML += `<div class="card">${isAccount ? `<span class="mono small">${esc(domain)}</span>` : `<label class="small">Account <select id="stats-account">${accounts.items.map((a) => `<option value="${a.id}" ${a.id === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`}<div class="mono small muted" style="margin-top:8px">${esc(data.logPath || '')}</div></div>`;
  content.innerHTML += `<div class="grid cols-3"><div class="card"><div class="stat-label">Hits</div><div class="stat">${total.hits}</div></div><div class="card"><div class="stat-label">Visitors</div><div class="stat">${total.visitors}</div></div><div class="card"><div class="stat-label">Bandwidth</div><div class="stat">${fmt(total.bytes)}</div></div></div>`;
  content.innerHTML += `<div class="grid cols-2" style="margin-top:14px" id="stats-charts"></div>`;
  content.innerHTML += `<div class="card" style="margin-top:14px"><h2>Daily</h2><div class="table-wrap"><table><thead><tr><th>Day</th><th>Hits</th><th>Visitors</th><th>Bytes</th><th>2xx</th><th>3xx</th><th>4xx</th><th>5xx</th></tr></thead><tbody>${(data.daily || []).map((d) => `<tr><td>${esc(d.day)}</td><td>${d.hits}</td><td>${d.visitors}</td><td>${fmt(d.bytes)}</td><td>${d.status2xx}</td><td>${d.status3xx}</td><td>${d.status4xx}</td><td>${d.status5xx}</td></tr>`).join('') || '<tr><td colspan="8" class="muted">No access-log entries.</td></tr>'}</tbody></table></div></div>`;
  content.innerHTML += `<div class="grid cols-2" style="margin-top:14px"><div class="card"><h2>Top paths</h2>${(data.topPaths || []).map((p) => `<div class="mono small">${p.count} ${esc(p.value)}</div>`).join('') || '<p class="muted small">No paths.</p>'}</div><div class="card"><h2>Top referrers</h2>${(data.topReferrers || []).map((p) => `<div class="mono small">${p.count} ${esc(p.value)}</div>`).join('') || '<p class="muted small">No referrers.</p>'}</div></div>`;
  if (!isAccount)
    document.getElementById('stats-account').onchange = (e) => {
      state.statsAccount = Number(e.target.value);
      renderPage();
    };
  document.getElementById('stats-refresh').onclick = () => renderPage();
  (await import('./metrics.js')).sampleCharts(content.querySelector('#stats-charts'), data.daily || [], [
    ['hits', 'Daily hits'],
    ['visitors', 'Daily visitors'],
  ]);
}

// ---- Cron jobs (/cron) ---------------------------------------------------------------------
const CRON_DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
// The choices of Add cron job. A key with spaces is the schedule itself.
const CRON_CHOICES = [
  ['* * * * *', 'Every minute'],
  ...[5, 10, 15, 30].map((n) => [`*/${n} * * * *`, `Every ${n} minutes`]),
  ['0 * * * *', 'Every hour'],
  ...[2, 3, 6, 12].map((n) => [`0 */${n} * * *`, `Every ${n} hours`]),
  ['day', 'Every day at a time'],
  ['week', 'Every week on a day'],
  ['month', 'Every month on a day'],
  ['@reboot', 'When the server starts'],
  ['custom', 'Custom (cron format)'],
];

// cronSchedule builds the crontab schedule from the Add cron job form.
function cronSchedule(v) {
  if (v.every === 'custom') return v.custom.trim();
  if (!['day', 'week', 'month'].includes(v.every)) return v.every;
  const [hour, minute] = v.time.split(':').map(Number);
  return `${minute} ${hour} ${v.every === 'month' ? v.monthDay : '*'} * ${v.every === 'week' ? v.weekday : '*'}`;
}

// cronWords says a schedule in plain words, or '' when it is not one of the common forms.
function cronWords(schedule) {
  const special = {
    '@reboot': 'When the server starts',
    '@hourly': 'Every hour',
    '@daily': 'Every day at 00:00',
    '@midnight': 'Every day at 00:00',
    '@weekly': 'Every Sunday at 00:00',
    '@monthly': 'Every month on day 1 at 00:00',
    '@yearly': 'Every year on 1 January at 00:00',
    '@annually': 'Every year on 1 January at 00:00',
  }[schedule];
  if (special) return special;
  const choice = CRON_CHOICES.find(([key]) => key === schedule);
  if (choice) return choice[1];
  let m = schedule.match(/^\*\/(\d+) \* \* \* \*$/);
  if (m && Number(m[1]) > 1 && 60 % Number(m[1]) === 0) return `Every ${Number(m[1])} minutes`;
  m = schedule.match(/^(\d+) \* \* \* \*$/);
  if (m) return `Every hour, at minute ${Number(m[1])}`;
  m = schedule.match(/^(\d+) (\d+) (\*|\d+) \* (\*|[0-7])$/);
  if (!m || (m[3] !== '*' && m[4] !== '*')) return '';
  const at = `at ${m[2].padStart(2, '0')}:${m[1].padStart(2, '0')}`;
  if (m[3] !== '*') return `Every month on day ${Number(m[3])} ${at}`;
  return m[4] === '*' ? `Every day ${at}` : `Every ${CRON_DAYS[m[4] % 7]} ${at}`;
}

// cronRow shows one crontab line: when it runs, then the command. Comments and settings stay as they are.
function cronRow(l) {
  const m = l.line.trim().match(/^(@\w+|[\d*/,-]+(?:\s+[\w*/,-]+){4})\s+(.+)$/);
  const schedule = m ? m[1].replace(/\s+/g, ' ') : '';
  const words = cronWords(schedule);
  return `<tr>${m ? `<td>${words ? `${esc(words)}<div class="mono small muted">${esc(schedule)}</div>` : `<span class="mono small">${esc(schedule)}</span>`}</td><td class="mono small">${esc(m[2])}</td>` : `<td class="small muted" data-i18n>Not a job</td><td class="mono small">${esc(l.line)}</td>`}<td><button class="btn sm danger" data-del-cron="${l.index}">Delete</button></td></tr>`;
}

async function renderCron(content) {
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  if (isAccount) accountId = (await api('/api/account/overview')).accountId;
  else {
    accounts = await api('/api/accounts');
    if (!accounts.items.length) {
      content.innerHTML = head('Cron Jobs', 'No accounts.');
      return;
    }
    accountId = Number(state.cronAccount || accounts.items[0].id);
  }
  const base = isAccount ? '/api/account/cron' : '/api/cron';
  const data = await api(`${base}?accountId=${accountId}`);
  content.innerHTML = head(
    'Cron Jobs',
    'Commands that run by themselves at set times. Times are in the time zone of the server.',
    `<button class="btn primary" id="add-cron">Add cron job</button>`,
  );
  content.innerHTML += `<div class="card">${isAccount ? '' : `<label class="small">Account <select id="cron-account">${accounts.items.map((a) => `<option value="${a.id}" ${a.id === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`}<div class="mono small" style="margin-top:8px">${esc(data.path || '')}</div><div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Runs</th><th>Command</th><th></th></tr></thead><tbody>${(data.lines || []).map(cronRow).join('') || '<tr><td colspan="3" class="muted">No cron jobs.</td></tr>'}</tbody></table></div></div>`;
  if (!isAccount)
    document.getElementById('cron-account').onchange = (e) => {
      state.cronAccount = Number(e.target.value);
      renderPage();
    };
  document.getElementById('add-cron').onclick = () => {
    openModal(
      'Add cron job',
      'Choose how often the command runs. Times are in the time zone of the server.',
      field(
        'every',
        'How often',
        'day',
        'text',
        true,
        CRON_CHOICES.map(([value, label]) => ({ value, label })),
      ) +
        `<div data-cron="week">${field(
          'weekday',
          'Day',
          '1',
          'text',
          true,
          [1, 2, 3, 4, 5, 6, 0].map((d) => ({ value: d, label: CRON_DAYS[d] })),
        )}</div>
        <div data-cron="month">${field(
          'monthDay',
          'Day of the month (up to 28, so that no month is skipped)',
          '1',
          'text',
          true,
          Array.from({ length: 28 }, (_, i) => ({ value: i + 1, label: i + 1 })),
        )}</div>
        <div data-cron="day week month">${field('time', 'Time', '03:00', 'time')}</div>
        <div data-cron="custom">${field('custom', 'Schedule: minute, hour, day of the month, month, day of the week (0 is Sunday)', '0 3 * * *')}</div>` +
        field('command', 'Command') +
        '<p class="small muted" id="cron-preview" aria-live="polite"></p>',
      async (v) => {
        await api(base, {
          method: 'POST',
          body: JSON.stringify({ line: `${cronSchedule(v)} ${v.command}`, accountId }),
        });
        toast('Cron job added');
        renderPage();
      },
      'Add',
    );
    const form = document.getElementById('modal-form');
    const refresh = () => {
      const v = Object.fromEntries(new FormData(form).entries());
      form.querySelectorAll('[data-cron]').forEach((part) => {
        part.hidden = !part.dataset.cron.split(' ').includes(v.every);
        // A hidden required field would block the form without a message.
        part.querySelector('input,select').required = !part.hidden;
      });
      if (['day', 'week', 'month'].includes(v.every) && !v.time) return;
      const schedule = cronSchedule(v);
      const words = cronWords(schedule);
      document.getElementById('cron-preview').textContent = words
        ? `Runs: ${words} (${schedule})`
        : `Runs: ${schedule}`;
    };
    form.oninput = refresh;
    refresh();
  };
  content.querySelectorAll('[data-del-cron]').forEach(
    (b) =>
      (b.onclick = async () => {
        // The line goes along: the agent refuses when the crontab changed since this page was drawn.
        const line = (data.lines || []).find((l) => String(l.index) === b.dataset.delCron)?.line || '';
        if (!confirm(`Delete this cron job?\n\n${line}`)) return;
        await api(`${base}/${b.dataset.delCron}?accountId=${accountId}`, {
          method: 'DELETE',
          body: JSON.stringify({ line }),
        });
        toast('Cron job deleted');
        renderPage();
      }),
  );
}

// ---- IP blocker (/ipblocker) ---------------------------------------------------------------
async function renderIPBlocker(content) {
  const isAccount = state.user.role === 'account';
  let accountId = 0;
  let accounts = null;
  if (isAccount) {
    accountId = (await api('/api/account/overview')).accountId;
  } else {
    accounts = await api('/api/accounts');
    if (!accounts.items.length) {
      content.innerHTML = head('IP Blocker', 'No accounts.');
      return;
    }
    accountId = Number(state.ipBlockAccount || accounts.items[0].id);
  }
  const base = isAccount ? '/api/account/ip-blocker' : '/api/ip-blocker';
  const data = await api(`${base}?accountId=${accountId}`);
  content.innerHTML = head(
    'IP Blocker',
    'Block IPs and CIDRs from reaching this account’s websites through Apache .htaccess.',
    `<button class="btn primary" id="add-ipblock">Block IP/CIDR</button>`,
  );
  content.innerHTML += `<div class="card">${isAccount ? '' : `<label class="small">Account <select id="ipb-account">${accounts.items.map((a) => `<option value="${a.id}" ${a.id === accountId ? 'selected' : ''}>${esc(a.domain)}</option>`).join('')}</select></label>`}<div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>IP / CIDR</th><th>Note</th><th>Created</th><th></th></tr></thead><tbody>${data.items.map((b) => `<tr><td class="mono">${esc(b.cidr)}</td><td>${esc(b.note)}</td><td class="small">${new Date(b.createdAt).toLocaleString()}</td><td><button class="btn sm danger" data-del-ipblock="${b.id}">Remove</button></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No blocked IPs.</td></tr>'}</tbody></table></div></div>`;
  if (!isAccount)
    document.getElementById('ipb-account').onchange = (e) => {
      state.ipBlockAccount = Number(e.target.value);
      renderPage();
    };
  document.getElementById('add-ipblock').onclick = () =>
    openModal(
      'Block IP / CIDR',
      'The address is denied by an Apache RequireAll block in public_html/.htaccess.',
      field('cidr', 'IP or CIDR') + field('note', 'Note', '', 'text', false),
      async (v) => {
        await api(base, { method: 'POST', body: JSON.stringify({ ...v, accountId }) });
        toast('IP blocked');
        renderPage();
      },
    );
  content.querySelectorAll('[data-del-ipblock]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this block?')) return;
        await api(`${base}/${b.dataset.delIpblock}?accountId=${accountId}`, { method: 'DELETE' });
        toast('Block removed');
        renderPage();
      }),
  );
}

// ---- Admin: brute-force protection (/security) ---------------------------------------------
async function renderSecurity(content) {
  const data = await api('/api/security/bruteforce');
  const s = data.settings;
  content.innerHTML = head(
    'Brute-force protection',
    'Account/IP failure windows, CIDR allowlist and authentication-layer country policy.',
    `<button class="btn primary" id="save-bruteforce">Save thresholds</button>`,
  );
  content.innerHTML += `<div class="card"><h2>Failure windows</h2><div class="grid cols-4">
    <div class="field"><label>Account window (min)</label><input id="aw" type="number" min="1" value="${s.accountWindowMinutes}"></div>
    <div class="field"><label>Account max failures</label><input id="am" type="number" min="1" value="${s.accountMaxFailures}"></div>
    <div class="field"><label>IP window (min)</label><input id="iw" type="number" min="1" value="${s.ipWindowMinutes}"></div>
    <div class="field"><label>IP max failures</label><input id="im" type="number" min="1" value="${s.ipMaxFailures}"></div>
  </div><p class="small muted">Country blacklists reject at the authentication layer; they do not block TCP or websites. Allowlisted IP/CIDR always bypasses the check.</p></div>
  <div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center"><h2>Authentication sources (24h)</h2><button class="btn sm" id="collect-auth">Collect now</button></div><div class="table-wrap"><table><thead><tr><th>Service</th><th>Failures</th><th>Last seen</th></tr></thead><tbody>${(data.services || []).map((s) => `<tr><td class="mono">${esc(s.service)}</td><td>${s.count}</td><td class="small">${new Date(s.lastSeen).toLocaleString()}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No service failures recorded.</td></tr>'}</tbody></table></div><p class="small muted">Ingests SSH from /var/log/secure, Dovecot/Postfix from /var/log/maillog, and Pure-FTPd from /var/log/messages.</p></div>
  <div class="grid cols-2" style="margin-top:14px"><div class="card"><h2>Per-account counters</h2><div class="table-wrap"><table><thead><tr><th>Account</th><th>Failures</th><th>Last seen</th><th></th></tr></thead><tbody>${data.users.map((u) => `<tr><td>${esc(u.username)} ${u.blocked ? badge('locked') : ''}</td><td>${u.count}</td><td class="small">${new Date(u.lastSeen).toLocaleString()}</td><td><button class="btn sm" data-reset-user="${esc(u.username)}">Reset</button></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No failures in window.</td></tr>'}</tbody></table></div></div>
    <div class="card"><h2>Per-IP counters</h2><div class="table-wrap"><table><thead><tr><th>IP</th><th>Failures</th><th>Last seen</th><th></th></tr></thead><tbody>${data.ips.map((i) => `<tr><td class="mono">${esc(i.ip)} ${i.blocked ? badge('locked') : ''}</td><td>${i.count}</td><td class="small">${new Date(i.lastSeen).toLocaleString()}</td><td><button class="btn sm" data-reset-ip="${esc(i.ip)}">Reset</button></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No failures in window.</td></tr>'}</tbody></table></div></div></div>
  <div class="grid cols-2" style="margin-top:14px"><div class="card"><h2>IP / CIDR allowlist</h2>
    ${data.allowlist.map((a) => `<div class="small" style="display:flex;justify-content:space-between;border-bottom:1px solid var(--line);padding:6px 0"><span class="mono">${esc(a.cidr)} <span class="muted">${esc(a.note)}</span></span><button class="btn sm danger" data-del-allow="${a.id}">Remove</button></div>`).join('') || '<p class="muted small">No allowlist entries.</p>'}
    <div style="margin-top:10px"><button class="btn" id="add-allow">Add CIDR</button></div></div>
  <div class="card"><h2>Country CIDR policy</h2>
    ${data.countries.map((c) => `<div class="small" style="display:flex;gap:8px;align-items:center;border-bottom:1px solid var(--line);padding:6px 0"><strong>${esc(c.country)}</strong><span class="mono">${esc(c.cidr)}</span><select data-country="${esc(c.country)}"><option ${c.policy === 'unspecified' ? 'selected' : ''}>unspecified</option><option ${c.policy === 'whitelisted' ? 'selected' : ''}>whitelisted</option><option ${c.policy === 'blacklisted' ? 'selected' : ''}>blacklisted</option></select><button class="btn sm danger" data-del-country="${c.id}">×</button></div>`).join('') || '<p class="muted small">No country CIDRs configured.</p>'}
    <div style="margin-top:10px"><button class="btn" id="add-country">Add country CIDR</button></div></div></div>`;
  document.getElementById('save-bruteforce').onclick = async () => {
    await api('/api/security/bruteforce', {
      method: 'PATCH',
      body: JSON.stringify({
        accountWindowMinutes: Number(document.getElementById('aw').value),
        accountMaxFailures: Number(document.getElementById('am').value),
        ipWindowMinutes: Number(document.getElementById('iw').value),
        ipMaxFailures: Number(document.getElementById('im').value),
      }),
    });
    toast('Thresholds saved');
  };
  document.getElementById('collect-auth').onclick = async () => {
    await api('/api/security/bruteforce/collect', { method: 'POST' });
    toast('Auth logs collected');
    renderPage();
  };
  document.getElementById('add-allow').onclick = () =>
    openModal(
      'Allow IP / CIDR',
      'Always allow authentication from this address.',
      field('cidr', 'IP or CIDR') + field('note', 'Note', '', 'text', false),
      async (v) => {
        await api('/api/security/allowlist', { method: 'POST', body: JSON.stringify(v) });
        toast('Allowlisted');
        renderPage();
      },
    );
  content.querySelectorAll('[data-del-allow]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this address from the allowlist?')) return;
        await api(`/api/security/allowlist/${b.dataset.delAllow}`, { method: 'DELETE' });
        toast('Removed');
        renderPage();
      }),
  );
  content.querySelectorAll('[data-country]').forEach(
    (select) =>
      (select.onchange = async () => {
        await api('/api/security/countries', {
          method: 'PATCH',
          body: JSON.stringify({ country: select.dataset.country, policy: select.value }),
        });
        toast('Country policy saved');
      }),
  );
  content.querySelectorAll('[data-del-country]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this country range?')) return;
        await api(`/api/security/countries/cidr/${b.dataset.delCountry}`, { method: 'DELETE' });
        toast('Country CIDR removed');
        renderPage();
      }),
  );
  content.querySelectorAll('[data-reset-user]').forEach(
    (b) =>
      (b.onclick = async () => {
        await api('/api/security/bruteforce/reset', {
          method: 'POST',
          body: JSON.stringify({ username: b.dataset.resetUser }),
        });
        toast('Account counter reset');
        renderPage();
      }),
  );
  content.querySelectorAll('[data-reset-ip]').forEach(
    (b) =>
      (b.onclick = async () => {
        await api('/api/security/bruteforce/reset', {
          method: 'POST',
          body: JSON.stringify({ ip: b.dataset.resetIp }),
        });
        toast('IP counter reset');
        renderPage();
      }),
  );
  document.getElementById('add-country').onclick = () =>
    openModal(
      'Add country CIDR',
      'Map a CIDR range to a country code. The blacklist is enforced at login, not the firewall.',
      field('country', 'Country code (2 letters)') + field('cidr', 'CIDR'),
      async (v) => {
        await api('/api/security/countries/cidr', { method: 'POST', body: JSON.stringify(v) });
        toast('Country CIDR added');
        renderPage();
      },
    );
}

// ---- Admin: GeoIP (/geoip) -----------------------------------------------------------------
async function renderGeoIP(content) {
  const [status, overrides] = await Promise.all([api('/api/geoip/status'), api('/api/geoip/overrides')]);
  content.innerHTML = head(
    'GeoIP',
    'Country database, manual CIDR overrides and policy lookup.',
    `<button class="btn primary" id="geoip-update">Update database</button>`,
  );
  content.innerHTML += `<div class="grid cols-2"><div class="card"><h2>Database</h2><p>${badge(status.available ? 'active' : 'missing')}</p><p class="mono small">${esc(status.path || '')}</p><p class="small muted">type ${esc(status.databaseType || '—')} · build ${esc(String(status.buildEpoch || '—'))} · ${status.size ? Math.round(status.size / 1024 / 1024) + ' MB' : '—'}</p><button class="btn" id="geoip-lookup-btn">Lookup IP</button></div>
    <div class="card"><h2>Manual overrides</h2><div class="table-wrap"><table><thead><tr><th>CIDR</th><th>Country</th><th>Note</th><th></th></tr></thead><tbody>${overrides.items.map((o) => `<tr><td class="mono">${esc(o.cidr)}</td><td>${esc(o.country)}</td><td class="small">${esc(o.note)}</td><td><button class="btn sm danger" data-del-override="${o.id}">Delete</button></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No overrides.</td></tr>'}</tbody></table></div><div style="margin-top:10px"><button class="btn" id="add-override">Add override</button></div></div></div>
    <div id="geoip-result" style="margin-top:14px"></div>`;
  document.getElementById('geoip-update').onclick = async () => {
    await api('/api/geoip/update', { method: 'POST' });
    toast('GeoIP database update queued');
    renderPage();
  };
  document.getElementById('geoip-lookup-btn').onclick = () =>
    openModal(
      'GeoIP lookup',
      'Resolve country and policy for an IP.',
      field('ip', 'IP address', '8.8.8.8'),
      async (v) => {
        const r = await api(`/api/geoip/lookup?ip=${encodeURIComponent(v.ip)}`);
        toast(`${r.ip} · ${r.country || 'unknown'} · ${r.policy} · ${r.source || 'none'}`);
      },
    );
  document.getElementById('add-override').onclick = () =>
    openModal(
      'Add GeoIP override',
      'Manual CIDR wins over the country database.',
      field('cidr', 'CIDR') + field('country', 'Country code (2 letters)') + field('note', 'Note', '', 'text', false),
      async (v) => {
        await api('/api/geoip/overrides', { method: 'POST', body: JSON.stringify(v) });
        toast('Override added');
        renderPage();
      },
    );
  content.querySelectorAll('[data-del-override]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this override?')) return;
        await api(`/api/geoip/overrides/${b.dataset.delOverride}`, { method: 'DELETE' });
        toast('Override removed');
        renderPage();
      }),
  );
}

// ---- Admin: feature lists (/features) ------------------------------------------------------
async function renderFeatures(content) {
  const data = await api('/api/feature-lists');
  content.innerHTML = head(
    'Features',
    'Per-account feature lists. The disabled list is a global exclusion list.',
    `<button class="btn primary" id="add-feature-list">New list</button>`,
  );
  content.innerHTML += `<div class="grid cols-2">${data.items
    .map(
      (
        list,
      ) => `<div class="card"><div style="display:flex;justify-content:space-between;align-items:center"><h2>${esc(list.name)}</h2><span class="badge ${list.globalDisabled ? 'danger' : list.preset === 'default' ? 'ok' : ''}">${esc(list.preset)}</span></div><p class="small muted">${list.accountCount || 0} accounts · ${list.packageCount || 0} packages</p>
    <div class="grid cols-2" style="gap:4px 12px">${data.catalog.map((feature) => `<label class="small" style="display:flex;gap:7px;align-items:center"><input type="checkbox" data-list="${list.id}" data-feature="${esc(feature.key)}" ${list.items[feature.key] ? 'checked' : ''} ${feature.available ? '' : 'disabled'}> ${esc(feature.name)} ${feature.available ? '' : '<span class="badge danger">unavailable</span>'}</label>`).join('')}</div><div style="margin-top:10px"><button class="btn sm danger" data-delete-feature="${list.id}">Delete list</button></div></div>`,
    )
    .join('')}</div>`;
  document.getElementById('add-feature-list').onclick = () =>
    openModal('New feature list', 'Starts with every catalog feature enabled.', field('name', 'Name'), async (v) => {
      await api('/api/feature-lists', { method: 'POST', body: JSON.stringify(v) });
      toast('Feature list created');
      renderPage();
    });
  content.querySelectorAll('[data-feature]').forEach((input) => {
    input.onchange = async () => {
      await api(`/api/feature-lists/${input.dataset.list}`, {
        method: 'PATCH',
        body: JSON.stringify({ items: { [input.dataset.feature]: input.checked } }),
      });
      toast('Feature updated');
    };
  });
  content.querySelectorAll('[data-delete-feature]').forEach(
    (b) =>
      (b.onclick = async () => {
        try {
          if (!confirm('Delete this feature list?')) return;
          await api(`/api/feature-lists/${b.dataset.deleteFeature}`, { method: 'DELETE' });
          toast('Feature list deleted');
          renderPage();
        } catch (e) {
          toast(e.message);
        }
      }),
  );
}

// ---- Admin: audit log (/audit) -------------------------------------------------------------
async function renderAudit(content) {
  const data = await api('/api/audit');
  content.innerHTML =
    head(
      'Audit log',
      'Hash-chained administrative actions.',
      `<button class="btn" id="verify-audit">Verify chain</button>`,
    ) +
    `<div class="table-wrap"><table><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead><tbody>${data.items.map((a) => `<tr><td class="small">${new Date(a.createdAt).toLocaleString()}</td><td>${esc(a.actorName)}</td><td><strong>${esc(a.action)}</strong></td><td class="small">${esc(a.targetType)} ${esc(a.targetId)}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No entries.</td></tr>'}</tbody></table></div>`;
  document.getElementById('verify-audit').onclick = async () => {
    const result = await api('/api/audit/verify');
    toast(result.ok ? `Chain valid (${result.checked})` : `Broken at ${result.failedAt}`);
  };
}

// Tweak settings: the registry (store/tweaks.go) grouped in tabs. "link" rows open the page that owns the control.
async function renderSettings(content) {
  const data = await api('/api/settings');
  const items = data.items || [],
    values = data.values || {};
  const tabs = [...new Set(items.map((t) => t.tab))];
  const tab = tabs.includes(state.tweakTab) ? state.tweakTab : 'All';
  const shown = items.filter((t) => tab === 'All' || t.tab === tab);
  const dflt = (t) => t.default ?? (t.kind === 'bool' ? false : t.kind === 'int' ? 0 : ''); // JSON omits zero defaults
  const shownDefault = (t) =>
    t.kind === 'bool'
      ? dflt(t)
        ? 'On'
        : 'Off'
      : dflt(t) === ''
        ? '(empty)'
        : `${dflt(t)}${t.unit ? ' ' + t.unit : ''}`;
  const isDefault = (t) => String(values[t.key]) === String(dflt(t));
  const control = (t) => {
    const id = `tw-${t.key.replace(/[^a-z0-9]/gi, '-')}`,
      v = values[t.key];
    if (t.kind === 'link') return `<a class="btn sm" href="/${esc(t.route)}">Open</a>`;
    if (t.kind === 'bool')
      return `<label class="small"><input type="radio" name="${id}" data-tweak="${esc(t.key)}" value="true" ${v === true ? 'checked' : ''}> On</label> <label class="small" style="margin-left:10px"><input type="radio" name="${id}" data-tweak="${esc(t.key)}" value="false" ${v === false ? 'checked' : ''}> Off</label>`;
    if (t.kind === 'enum')
      return `<select id="${id}" data-tweak="${esc(t.key)}" aria-label="${esc(t.label)}">${t.options.map((o) => `<option ${o === v ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
    if (t.kind === 'int')
      return `<input id="${id}" data-tweak="${esc(t.key)}" type="number" min="${t.min ?? 0}" max="${t.max ?? ''}" step="1" value="${esc(v)}" style="width:140px" aria-label="${esc(t.label)}"> <span class="small muted">${esc(t.unit || '')}</span>`;
    return `<input id="${id}" data-tweak="${esc(t.key)}" value="${esc(v)}" style="width:100%;max-width:420px" aria-label="${esc(t.label)}">`;
  };
  const row = (
    t,
  ) => `<tr data-find="${esc((t.label + ' ' + (t.help || '') + ' ' + t.key).toLowerCase())}"><td style="width:55%"><strong data-i18n>${esc(t.label)}</strong>${t.help ? `<div class="small muted" data-i18n>${esc(t.help)}</div>` : ''}${tab === 'All' ? `<div class="small muted">${esc(t.tab)}</div>` : ''}</td>
    <td>${control(t)}</td><td class="small">${t.kind === 'link' ? '' : isDefault(t) ? '<span class="badge">default</span>' : `<span class="badge warn">changed</span> <span class="muted">default: ${esc(shownDefault(t))}</span>`}</td></tr>`;
  content.innerHTML =
    head(
      'Tweak settings',
      'Server-wide defaults and switches. Settings that another page already manages link to it.',
    ) +
    `<div class="tabs" role="tablist">${['All', ...tabs].map((x) => `<button class="tab" role="tab" aria-selected="${x === tab}" data-tweak-tab="${esc(x)}">${esc(x)}</button>`).join('')}</div>
    <div class="card"><input id="tweak-find" type="search" placeholder="Find a setting…" style="width:100%;max-width:360px;margin-bottom:10px" aria-label="Find a setting">
    <div class="table-wrap"><table><tbody>${shown.map(row).join('') || '<tr><td class="muted" data-i18n>No setting matches.</td></tr>'}</tbody></table></div>
    <div style="margin-top:12px"><button class="btn primary" id="save-tweaks">Save</button></div></div>`;
  content.querySelectorAll('[data-tweak-tab]').forEach(
    (b) =>
      (b.onclick = () => {
        state.tweakTab = b.dataset.tweakTab;
        renderPage();
      }),
  );
  const find = document.getElementById('tweak-find');
  find.oninput = () => {
    const q = find.value.trim().toLowerCase();
    content.querySelectorAll('tr[data-find]').forEach((tr) => {
      tr.hidden = q !== '' && !tr.dataset.find.includes(q);
    });
  };
  document.getElementById('save-tweaks').onclick = async () => {
    const changes = {};
    content.querySelectorAll('[data-tweak]').forEach((el) => {
      const t = items.find((x) => x.key === el.dataset.tweak);
      if (el.type === 'radio') {
        if (el.checked) changes[t.key] = el.value === 'true';
        return;
      }
      changes[t.key] = t.kind === 'int' ? Number(el.value) : el.value;
    });
    Object.keys(changes).forEach((k) => {
      if (String(changes[k]) === String(values[k])) delete changes[k];
    });
    if (!Object.keys(changes).length) {
      toast('Nothing changed');
      return;
    }
    await api('/api/settings', { method: 'PATCH', body: JSON.stringify(changes) });
    await loadBrand();
    toast('Settings saved');
    renderPage();
  };
}

// ---- Start-up -------------------------------------------------------------------------------
const savedTheme = localStorage.getItem('otono-v3-theme');
if (savedTheme) document.documentElement.dataset.theme = savedTheme;

// Designs: app.css is otono; design-<name>.css restyles the panel under html[data-design="<name>"].
// aurora and smoked share design-glass.css and are dark only.
const DESIGNS = {
  otono: ['Otono', 'Warm autumn colours, light or dark'],
  slate: ['Slate', 'Cool blue-grey, light or dark'],
  aurora: ['Aurora', 'Dark glass over northern lights, menu bar on the left'],
  smoked: ['Smoked', 'One dark glass window over city lights'],
};
const knownDesign = (d) => Object.hasOwn(DESIGNS, d || '');
function setDesign(design) {
  const root = document.documentElement.dataset;
  root.design = design;
  // The light or dark choice is kept for the designs that have both.
  root.theme = design === 'aurora' || design === 'smoked' ? 'dark' : localStorage.getItem('otono-v3-theme') || 'light';
}
// applyDesign: the user's own pick (saved with the user; signed out: the last one of this browser),
// else the server default (Tweak settings, Display). Only listed names reach the attribute. The last one is cached so the next load paints it
// before the server answers, instead of flashing otono first.
function applyDesign() {
  // The sign-in page keeps the pick of the user who last signed in with this browser.
  if (state.user) localStorage.setItem('otono-v3-own-design', state.design || '');
  const own = state.user ? state.design : localStorage.getItem('otono-v3-own-design');
  const design = [own, tweak('ui.design', 'otono')].find(knownDesign) || 'otono';
  const changed = design !== document.documentElement.dataset.design;
  setDesign(design);
  localStorage.setItem('otono-v3-design', design);
  if (changed) dockMenus();
}
const savedDesign = localStorage.getItem('otono-v3-design');
if (knownDesign(savedDesign)) setDesign(savedDesign);

// designModal: pick a design. It applies at once and is saved with the user, for every browser.
function designModal() {
  const server = tweak('ui.design', 'otono');
  const option = (value, name, text, look) =>
    `<label class="design-option"><input type="radio" name="design" value="${esc(value)}" ${(state.design || '') === value ? 'checked' : ''}><span class="design-look" data-look="${esc(look)}"></span><span><strong>${esc(name)}</strong><small>${esc(text)}</small></span></label>`;
  openModal(
    'Design',
    'Only for you, in every browser you sign in with.',
    `<div class="design-options" role="radiogroup" aria-label="Design">${Object.entries(DESIGNS)
      .map(([id, [name, text]]) => option(id, name, text, id))
      .join(
        '',
      )}${option('', 'Server default', `Follows the administrator's choice, now ${DESIGNS[server]?.[0] || 'Otono'}`, server)}</div>`,
    async (v) => {
      await api('/api/me/design', { method: 'PUT', body: JSON.stringify({ design: v.design || '' }) });
      state.design = v.design || '';
      // Not a new render: that would close an open terminal and empty a half-filled form.
      applyDesign();
      modalClose();
      toast('Design saved');
    },
  );
}

// Aurora's menu: on a wide screen the sidebar is a narrow bar of buttons, and each group opens as a menu
// beside it. On a narrow one it is the usual drawer.
const wideScreen = matchMedia('(min-width: 1100px)');
const docked = () => document.documentElement.dataset.design === 'aurora' && wideScreen.matches;
const openDockMenu = () => (docked() ? app.querySelector('.nav-group[open]') : null);
function dockMenus() {
  app.querySelectorAll('.nav-group').forEach((d) => (d.open = !docked() && !collapsedGroups.has(d.dataset.group)));
}
wideScreen.addEventListener('change', () => {
  if (document.documentElement.dataset.design === 'aurora') dockMenus();
});
// Moves an opened menu up when it would end below the window. "toggle" does not bubble: caught on the way down.
addEventListener(
  'toggle',
  () => {
    const list = openDockMenu()?.querySelector('.dock-menu');
    if (!list) return;
    list.style.setProperty('--up', '0px');
    list.style.setProperty('--up', `${Math.max(0, list.getBoundingClientRect().bottom + 16 - innerHeight)}px`);
  },
  true,
);
addEventListener('click', (e) => {
  const menu = openDockMenu();
  if (menu && (!menu.contains(e.target) || e.target.closest('a'))) menu.open = false;
});
addEventListener('keydown', (e) => {
  const menu = e.key === 'Escape' && openDockMenu();
  if (!menu) return;
  menu.open = false;
  menu.querySelector('summary').focus();
});
addEventListener('popstate', routeChanged);

// Tilt: number tiles, quick actions and the sign-in card lean toward the pointer (otono's 3D depth, app.css
// "Depth"). The pointer position goes into CSS variables once per frame; CSS draws the tilt and the sheen.
// Otono only, and skipped for touch screens and reduced motion, so those keep flat cards.
const TILT = '.kpi, .quick-action, .login-card';
let tiltEl = null;
let tiltFrame = 0;
function tiltReset() {
  cancelAnimationFrame(tiltFrame);
  if (tiltEl) for (const v of ['--rx', '--ry', '--mx', '--my']) tiltEl.style.removeProperty(v);
  tiltEl = null;
}
if (matchMedia('(hover: hover) and (pointer: fine)').matches) {
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  addEventListener(
    'pointermove',
    (e) => {
      const el = e.target instanceof Element ? e.target.closest(TILT) : null;
      if (el !== tiltEl) tiltReset();
      if (!el || reduce.matches || document.documentElement.dataset.design !== 'otono') return;
      tiltEl = el;
      cancelAnimationFrame(tiltFrame);
      tiltFrame = requestAnimationFrame(() => {
        const r = el.getBoundingClientRect();
        const x = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
        const y = Math.min(1, Math.max(0, (e.clientY - r.top) / r.height));
        // Degrees at the edge: the wide sign-in card tilts less than the small tiles.
        const max = el.classList.contains('login-card') ? 3 : 7;
        el.style.setProperty('--rx', ((0.5 - y) * max).toFixed(2) + 'deg');
        el.style.setProperty('--ry', ((x - 0.5) * max).toFixed(2) + 'deg');
        el.style.setProperty('--mx', (x * 100).toFixed(1) + '%');
        el.style.setProperty('--my', (y * 100).toFixed(1) + '%');
      });
    },
    { passive: true },
  );
  document.documentElement.addEventListener('pointerleave', tiltReset);
}

// Start: load the branding, then show one of three screens: the new-password form (an e-mailed
// #/reset/<token> link), the shell (a live session, which also returns the CSRF token) or the
// sign-in form.
(async () => {
  await loadBrand();
  // The reset token stays in the hash: a browser never sends it to the server (logs, Referer).
  const reset = location.hash.match(/^#\/reset\/([A-Za-z0-9_-]{20,128})$/);
  if (reset) {
    applyDesign();
    signInLanguage();
    return renderReset(reset[1]);
  }
  // Back from the sign-in provider (#/signin/<result>).
  const external = location.hash.match(/^#\/signin\/([a-z]{2,12})$/)?.[1];
  if (external) history.replaceState(null, '', '/');
  if (external === 'code') applyDesign();
  if (external === 'code') signInLanguage();
  if (external === 'code') return askCode({ app, api, esc, brand: brandMark(), done: openPanel, login: renderLogin });
  // Old #/route links and bookmarks open the same page under its clean address.
  if (location.hash.startsWith('#/')) history.replaceState(null, '', '/' + location.hash.slice(2));
  try {
    const me = await api('/api/me');
    state.user = me.user;
    state.csrf = me.csrf;
    state.access = me.access;
    state.setup = me.setup;
    if (location.pathname === '/') history.replaceState(null, '', external ? '/identities' : '/dashboard');
    renderShell();
    if (signInMessages[external]) toast(signInMessages[external]);
  } catch {
    renderLogin(signInMessages[external]);
    signInLanguage();
  }
})();

// ---- Account: PHP version and php.ini (/php) -----------------------------------------------
async function renderAccountPHP(content) {
  const [sites, versions] = await Promise.all([api('/api/account/sites'), api('/api/php/versions')]);
  content.innerHTML = head(
    'PHP version & INI',
    'Pick the PHP version per site and set allowed php.ini values (.user.ini in the document root).',
  );
  if (!sites.items.length) {
    content.innerHTML += '<p class="muted">No sites.</p>';
    return;
  }
  const siteId = Number(state.phpSite || sites.items[0].id);
  const site = sites.items.find((x) => x.id === siteId) || sites.items[0];
  const ini = await api(`/api/php/userini?siteId=${site.id}`).catch((e) => ({ settings: {}, error: e.message }));
  const keys = [
    'memory_limit',
    'upload_max_filesize',
    'post_max_size',
    'max_execution_time',
    'max_input_time',
    'max_input_vars',
    'display_errors',
    'log_errors',
    'date.timezone',
    'session.gc_maxlifetime',
    'short_open_tag',
    'output_buffering',
    'zlib.output_compression',
    'default_charset',
    'error_reporting',
  ];
  // On/Off directives get a select; error_reporting and date.timezone a suggestion list.
  const iniBool = ['display_errors', 'log_errors', 'short_open_tag', 'zlib.output_compression'];
  const iniField = (k, v) =>
    iniBool.includes(k)
      ? `<div class="field"><label>${esc(k)}</label><select name="${esc(k)}">${['On', 'Off'].map((o) => `<option ${String(v).toLowerCase() === o.toLowerCase() || (o === 'On' && ['1', 'true', 'yes'].includes(String(v).toLowerCase())) || (o === 'Off' && ['0', '', 'false', 'no'].includes(String(v).toLowerCase())) ? 'selected' : ''}>${o}</option>`).join('')}</select></div>`
      : `<div class="field"><label>${esc(k)}</label><input name="${esc(k)}" value="${esc(v)}" ${k === 'error_reporting' ? 'list="ini-er"' : k === 'date.timezone' ? 'list="ini-tz"' : ''}></div>`;
  const ps = await api(`/api/php/site-settings?siteId=${site.id}`).catch((e) => ({ error: e.message }));
  const onOff = (k) =>
    `<div class="field"><label>${esc(k)}</label><select name="ps-${esc(k)}">${[
      ['', 'Server default'],
      ['On', 'On'],
      ['Off', 'Off'],
    ]
      .map(([v, l]) => `<option value="${v}" ${(ps.settings?.[k] || '') === v ? 'selected' : ''}>${l}</option>`)
      .join('')}</select></div>`;
  // Without access to the files the folders stay as they are.
  const psLocked = lacksFiles(state.access)
    ? 'readonly title="Only somebody with access to the files can change this"'
    : '';
  const psText = (k, label, hint) =>
    `<div class="field"><label>${esc(label)}</label><input name="ps-${esc(k)}" value="${esc(ps.settings?.[k] || '')}" placeholder="${esc(hint)}" ${k.startsWith('mail.') ? '' : psLocked}></div>`;
  const home = ps.home || '/home/you';
  const fpm = ps.handler === 'fpm';
  // Every installed extension, ticked as this site runs it; "server: on/off" is the default.
  const extList = (ps.modules || []).length
    ? `<input id="ps-ext-q" placeholder="Search extensions" style="width:200px;margin-bottom:8px"><div class="grid cols-3" id="ps-ext-list">${ps.modules
        .map(
          (m) =>
            `<label class="small" data-ps-name="${esc(m.name)}" style="display:flex;gap:6px;align-items:center"><input type="checkbox" data-ps-ext="${esc(m.name)}" data-ps-server="${m.server ? 1 : 0}" ${m.enabled ? 'checked' : ''}> ${esc(m.name)} ${m.enabled !== m.server ? '<span class="badge warn">changed</span>' : `<span class="muted">server: ${m.server ? 'on' : 'off'}</span>`}</label>`,
        )
        .join(
          '',
        )}</div><p class="small muted">Ticked as the server has them; tick or untick any for this site. A site with its own choice runs in its own PHP process (more memory). PHP checks the selection when you save: an extension that needs another, or conflicts with one, is reported.</p>`
    : '<p class="small muted">No extensions found for PHP ' + esc(ps.phpVersion || '') + '.</p>';
  const psCard = ps.error
    ? `<div class="card" style="margin-top:14px"><h2>PHP options & extensions</h2><p class="small muted">${esc(ps.error)}</p></div>`
    : `<div class="card" style="margin-top:14px"><h2>PHP options & extensions</h2>
    ${
      fpm
        ? `<p class="small muted">Set in this site's PHP pool. Paths must be inside ${esc(home)}; separate several with a colon. Keep sessions outside public_html.</p><div class="grid cols-2">${onOff('allow_url_fopen')}${onOff('file_uploads')}
    ${psText('include_path', 'include_path', `.:${home}/lib`)}${psText('open_basedir', 'open_basedir (added to the document root and ~/tmp)', `${home}/private`)}
    ${psText('session.save_path', 'session.save_path (default ~/tmp)', `${home}/sessions`)}${psText('mail.force_extra_parameters', 'mail.force_extra_parameters', `-f you@${(ps.domains || [])[0] || 'example.com'}`)}</div>`
        : '<p class="small muted">PHP options are available for Apache and NGINX sites; this site runs on LiteSpeed. Use the php.ini overrides above.</p>'
    }
    <h2 style="margin-top:14px">Extensions</h2>${extList}
    <button class="btn primary" id="php-save-site">Save and apply</button></div>`;
  content.innerHTML += `<div class="card"><label class="small">Site <input id="php-site-q" placeholder="Search domain" style="width:180px"> <select id="php-site">${[
    ...sites.items,
  ]
    .sort((x, y) => x.domain.localeCompare(y.domain))
    .map((x) => `<option value="${x.id}" ${x.id === site.id ? 'selected' : ''}>${esc(x.domain)}</option>`)
    .join('')}</select></label>
    <label class="small" style="margin-left:12px">PHP version <select id="php-version">${versions.items
      .filter((v) => phpRunsOn(v, site.engine))
      .map((v) => `<option ${v.version === site.phpVersion ? 'selected' : ''}>${esc(v.version)}</option>`)
      .join('')}</select></label> <button class="btn" id="php-set-version">Apply version</button></div>
    <div class="card" style="margin-top:14px"><h2>php.ini overrides</h2>${ini.error ? `<p class="small muted">${esc(ini.error)}</p>` : ''}<div class="grid cols-2">${keys.map((k) => iniField(k, ini.settings?.[k] ?? ini.defaults?.[k] ?? '')).join('')}</div>
    <datalist id="ini-er">${['E_ALL', 'E_ALL & ~E_DEPRECATED & ~E_STRICT', 'E_ALL & ~E_NOTICE', 'E_ALL & ~E_NOTICE & ~E_DEPRECATED & ~E_STRICT', 'E_ERROR | E_WARNING | E_PARSE', '0'].map((v) => `<option value="${esc(v)}">`).join('')}</datalist>
    <datalist id="ini-tz">${(Intl.supportedValuesOf ? Intl.supportedValuesOf('timeZone') : ['UTC']).map((v) => `<option value="${esc(v)}">`).join('')}</datalist><button class="btn primary" id="php-save-ini">Save</button><p class="small muted">Filled in with the server defaults for PHP ${esc(site.phpVersion || '')}; change only what you need. A value equal to the default, or an empty one, uses the default.</p></div>${psCard}`;
  const savePS = document.getElementById('php-save-site');
  if (savePS)
    savePS.onclick = async () => {
      const settings = {};
      if (fpm)
        [
          'allow_url_fopen',
          'file_uploads',
          'include_path',
          'open_basedir',
          'session.save_path',
          'mail.force_extra_parameters',
        ].forEach((k) => {
          settings[k] = content.querySelector(`[name="ps-${k}"]`).value.trim();
        });
      // Only the differences from the server are sent.
      const boxes = [...content.querySelectorAll('[data-ps-ext]')];
      const on = boxes.filter((x) => x.checked && x.dataset.psServer !== '1').map((x) => x.dataset.psExt);
      const off = boxes.filter((x) => !x.checked && x.dataset.psServer === '1').map((x) => x.dataset.psExt);
      try {
        await api(`/api/php/site-settings?siteId=${site.id}`, {
          method: 'PUT',
          body: JSON.stringify({ settings, on, off }),
        });
        toast('PHP options saved; the site is being applied');
        renderPage();
      } catch (e) {
        toast(e.message);
      }
    };
  const extQ = document.getElementById('ps-ext-q');
  if (extQ)
    extQ.oninput = () => {
      const q = extQ.value.trim().toLowerCase();
      content.querySelectorAll('[data-ps-name]').forEach((l) => {
        l.style.display = !q || l.dataset.psName.toLowerCase().includes(q) ? 'flex' : 'none';
      });
    };
  document.getElementById('php-site').onchange = (e) => {
    state.phpSite = Number(e.target.value);
    renderPage();
  };
  selectSearch('php-site-q', 'php-site', (v) => {
    state.phpSite = Number(v);
    renderPage();
  });
  document.getElementById('php-set-version').onclick = async () => {
    await api(`/api/sites/${site.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ phpVersion: document.getElementById('php-version').value }),
    });
    toast('PHP version change queued');
    renderPage();
  };
  document.getElementById('php-save-ini').onclick = async () => {
    const settings = {};
    keys.forEach((k) => {
      const v = content.querySelector(`[name="${k}"]`).value.trim();
      settings[k] = v === (ini.defaults?.[k] ?? '') ? '' : v;
    });
    await api(`/api/php/userini?siteId=${site.id}`, { method: 'PATCH', body: JSON.stringify({ settings }) });
    toast('php.ini saved');
    renderPage();
  };
}

// ---- Account: disk usage (/diskusage) ------------------------------------------------------
async function renderDiskUsage(content) {
  const data = await api('/api/disk-usage');
  const mb = (kb) => (kb / 1024).toFixed(1) + ' MB';
  content.innerHTML = head('Disk Usage', `Home directory total: ${mb(data.totalKb || 0)}`);
  content.innerHTML += `<div class="grid cols-2"><div class="card"><h2>Largest directories</h2><div class="table-wrap"><table><thead><tr><th>Path</th><th>Size</th></tr></thead><tbody>${(data.entries || []).map((e) => `<tr><td class="mono small">${esc(e.path)}</td><td>${mb(e.kb)}</td></tr>`).join('') || '<tr><td colspan="2" class="muted">Empty.</td></tr>'}</tbody></table></div></div>
    <div class="card"><h2>Mail</h2>${
      Object.entries(data.mailKb || {})
        .map(
          ([d, kb]) =>
            `<div class="small" style="display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--line)"><span class="mono">${esc(d)}</span><span>${mb(kb)}</span></div>`,
        )
        .join('') || '<p class="muted small">No mail storage.</p>'
    }${
      Object.keys(data.mailboxKb || {}).length
        ? `<h2 style="margin-top:12px">Mailboxes</h2>${Object.entries(data.mailboxKb)
            .sort((a, b) => b[1] - a[1])
            .map(
              ([m, kb]) =>
                `<div class="small" style="display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--line)"><span class="mono">${esc(m)}</span><span>${mb(kb)}</span></div>`,
            )
            .join('')}`
        : ''
    }</div></div>`;
}

// ---- Account: site logs (/logs) ------------------------------------------------------------
async function renderSiteLogs(content) {
  const sites = await api('/api/account/sites');
  content.innerHTML = head('Error log', 'Last lines of the web server error log for a site.');
  if (!sites.items.length) {
    content.innerHTML += '<p class="muted">No sites.</p>';
    return;
  }
  const siteId = Number(state.logSite || sites.items[0].id);
  const data = await api(`/api/sites/${siteId}/log?kind=error&lines=200`).catch((e) => ({
    lines: [],
    path: e.message,
  }));
  content.innerHTML += `<div class="card"><label class="small">Site <select id="log-site">${sites.items.map((x) => `<option value="${x.id}" ${x.id === siteId ? 'selected' : ''}>${esc(x.domain)}</option>`).join('')}</select></label>
    <div class="mono small muted" style="margin-top:8px">${esc(data.path || '')}</div><pre class="mono small" style="max-height:480px;overflow:auto;white-space:pre-wrap">${esc((data.lines || []).join('\n')) || 'No entries.'}</pre></div>`;
  document.getElementById('log-site').onchange = (e) => {
    state.logSite = Number(e.target.value);
    renderPage();
  };
}

// ---- Account: site tools (/sitetools) ------------------------------------------------------
async function renderSiteTools(content) {
  const sites = await api('/api/account/sites');
  content.innerHTML = head(
    'Site Tools',
    'Hotlink protection, error pages, directory indexes and MIME types (managed blocks in .htaccess).',
  );
  if (!sites.items.length) {
    content.innerHTML += '<p class="muted">No sites.</p>';
    return;
  }
  const siteId = Number(state.toolSite || sites.items[0].id);
  const site = sites.items.find((x) => x.id === siteId) || sites.items[0];
  const subdir = state.toolSubdir || '';
  const load = (kind, q = '') => api(`/api/sites/${site.id}/htaccess/${kind}${q}`).catch((e) => ({ error: e.message }));
  const [hot, errp, idx, mime] = await Promise.all([
    load('hotlink'),
    load('errorpages'),
    load('indexes', `?subdir=${encodeURIComponent(subdir)}`),
    load('mime'),
  ]);
  const save = async (kind, settings, q = '') => {
    await api(`/api/sites/${site.id}/htaccess/${kind}${q}`, { method: 'PATCH', body: JSON.stringify({ settings }) });
    toast('Saved');
    renderPage();
  };
  const disabled = (r) => (r.error ? `<p class="small muted">${esc(r.error)}</p>` : '');
  const hs = hot.settings || {};
  const es = (errp.settings || {}).pages || {};
  const types = (mime.settings || {}).types || [];
  content.innerHTML += `<div class="card"><label class="small">Site <select id="tool-site">${sites.items.map((x) => `<option value="${x.id}" ${x.id === site.id ? 'selected' : ''}>${esc(x.domain)}</option>`).join('')}</select></label></div>
  <div class="grid cols-2" style="margin-top:14px">
    <div class="card"><h2>Hotlink protection</h2>${disabled(hot)}<label class="small"><input type="checkbox" id="hot-enabled" ${hs.enabled ? 'checked' : ''}> Block other sites from embedding files</label>
      <div class="field"><label>Allowed referrer domains (one per line)</label><textarea id="hot-allowed" rows="3" class="mono">${esc((hs.allowed || [site.domain]).join('\n'))}</textarea></div>
      <div class="field"><label>Protected extensions</label><input id="hot-ext" value="${esc((hs.extensions || ['jpg', 'jpeg', 'gif', 'png', 'webp', 'bmp']).join(' '))}"></div><button class="btn primary" id="hot-save">Save</button></div>
    <div class="card"><h2>Error pages</h2>${disabled(errp)}<p class="small muted">Path of a page in the site, e.g. /errors/404.html. Create the page with the File Manager.</p>${['400', '401', '403', '404', '500', '503'].map((c) => field('err-' + c, c, es[c] || '', 'text', false)).join('')}<button class="btn primary" id="err-save">Save</button></div>
    <div class="card"><h2>Indexes</h2>${disabled(idx)}${field('idx-subdir', 'Directory (relative to the site root, empty = root)', subdir, 'text', false)}<button class="btn sm" id="idx-load">Load</button>
      <div class="field"><label>Listing</label><select id="idx-mode">${[
        ['default', 'Default (server setting)'],
        ['none', 'No indexing'],
        ['list', 'Show filename and description'],
        ['names', 'Show filename only'],
      ]
        .filter(
          ([v]) => !lacksFiles(state.access) || v === 'default' || v === 'none' || (idx.settings || {}).mode === v,
        )
        .map(([v, l]) => `<option value="${v}" ${(idx.settings || {}).mode === v ? 'selected' : ''}>${l}</option>`)
        .join('')}</select></div><button class="btn primary" id="idx-save">Save</button></div>
    <div class="card"><h2>MIME types</h2>${disabled(mime)}<div class="field"><label>One per line: type extensions</label><textarea id="mime-types" rows="5" class="mono" placeholder="application/wasm wasm">${esc(types.map((t) => `${t.type} ${t.extensions.replace(/\./g, '')}`).join('\n'))}</textarea></div><button class="btn primary" id="mime-save">Save</button></div>
  </div>`;
  const lines = (id) =>
    document
      .getElementById(id)
      .value.split(/\s*\n\s*/)
      .map((x) => x.trim())
      .filter(Boolean);
  document.getElementById('tool-site').onchange = (e) => {
    state.toolSite = Number(e.target.value);
    state.toolSubdir = '';
    renderPage();
  };
  document.getElementById('hot-save').onclick = () =>
    save('hotlink', {
      enabled: document.getElementById('hot-enabled').checked,
      allowed: lines('hot-allowed'),
      extensions: document
        .getElementById('hot-ext')
        .value.split(/[\s,]+/)
        .filter(Boolean),
    });
  document.getElementById('err-save').onclick = () => {
    const pages = {};
    ['400', '401', '403', '404', '500', '503'].forEach((c) => {
      pages[c] = content.querySelector(`[name="err-${c}"]`).value;
    });
    save('errorpages', { pages });
  };
  document.getElementById('idx-load').onclick = () => {
    state.toolSubdir = content.querySelector('[name="idx-subdir"]').value;
    renderPage();
  };
  document.getElementById('idx-save').onclick = () =>
    save(
      'indexes',
      { mode: document.getElementById('idx-mode').value },
      `?subdir=${encodeURIComponent(content.querySelector('[name="idx-subdir"]').value)}`,
    );
  document.getElementById('mime-save').onclick = () =>
    save('mime', {
      types: lines('mime-types').map((l) => {
        const [type, ...ext] = l.split(/\s+/);
        return { type, extensions: ext.join(' ') };
      }),
    });
}

// ---- Account: SSH keys (/ssh) --------------------------------------------------------------
async function renderSSHKeys(content) {
  const data = await api('/api/ssh/keys');
  content.innerHTML = head(
    'SSH Access',
    'Public keys allowed to log in to your account over SSH/SFTP.',
    '<button class="btn primary" id="ssh-add">Add key</button>',
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Type</th><th>Comment</th><th>Fingerprint</th><th></th></tr></thead><tbody>${data.items.map((k) => `<tr><td>${esc(k.type)}</td><td>${esc(k.comment)}</td><td class="mono small">${esc(k.fingerprint)}</td><td><button class="btn sm danger" data-ssh-del="${esc(k.fingerprint)}">Remove</button></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No keys.</td></tr>'}</tbody></table></div>${data.unmanaged ? `<p class="small muted">${data.unmanaged} other line(s) in authorized_keys are kept unchanged.</p>` : ''}`;
  document.getElementById('ssh-add').onclick = () =>
    openModal(
      'Add SSH key',
      'Paste a public key: type, key and optional comment (e.g. ssh-ed25519 AAAA... me@laptop).',
      field('key', 'Public key', '', 'textarea'),
      async (v) => {
        await api('/api/ssh/keys', { method: 'POST', body: JSON.stringify({ key: v.key }) });
        toast('Key added');
        renderPage();
      },
    );
  content.querySelectorAll('[data-ssh-del]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Remove this key?')) return;
        await api(`/api/ssh/keys?fingerprint=${encodeURIComponent(b.dataset.sshDel)}`, { method: 'DELETE' });
        toast('Key removed');
        renderPage();
      }),
  );
}

// ---- Admin tools --------------------------------------------------------------------

// forcePassword: make the owner of an account choose a new password at their next request.
async function forcePassword(a) {
  if (!confirm(`Require the owner of ${a.domain} to set a new password at their next request?`)) return;
  try {
    await api(`/api/accounts/${a.id}/force-password`, { method: 'POST' });
    modalClose();
    toast('Password change required');
  } catch (e) {
    toast(e.message);
  }
}

// Shown when the API answers password_change_required: nothing else works until the password changes.
async function renderForcedPassword() {
  // Several requests can fail with this error at the same time; one form is enough.
  if (document.getElementById('forced-password')) return;
  modalClose();
  let message = '';
  try {
    message = (await api('/api/security/password-policy/me')).message;
  } catch {}
  app.innerHTML = `<div class="login"><form class="login-card" id="forced-password"><div class="brand" style="color:var(--ink)">${brandMark()}</div>
    <div class="alert">Your administrator requires a new password before you continue.</div>
    <p class="small muted">${esc(message)}</p>
    <div class="field"><label>Current password</label><input name="current" type="password" autocomplete="current-password" required autofocus></div>
    <div class="field"><label>New password</label><input name="password" type="password" autocomplete="new-password" required></div>
    ${state.brand?.oidc?.enabled ? '<p class="small muted">External logins linked to this user are removed. Link yours again afterwards.</p>' : ''}
    <button class="btn primary" style="width:100%">Change password</button>
    <button type="button" class="btn ghost" id="forced-logout" style="width:100%;margin-top:8px">Sign out</button></form></div>`;
  document.getElementById('forced-logout').onclick = async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {}
    state.user = null;
    afterLogout();
  };
  document.getElementById('forced-password').onsubmit = async (event) => {
    event.preventDefault();
    try {
      await api('/api/account/password', {
        method: 'POST',
        body: JSON.stringify(Object.fromEntries(new FormData(event.target).entries())),
      });
      state.user = null;
      renderLogin('Password changed. Sign in again.');
    } catch (e) {
      toast(e.message);
    }
  };
}

// severityBadge: the pill for a Security Advisor finding.
const severityBadge = (s) =>
  `<span class="badge ${s === 'high' ? 'danger' : s === 'medium' ? 'warn' : ''}">${esc(s)}</span>`;

// ---- Admin: security advisor (/advisor) ----------------------------------------------------
async function renderAdvisor(content) {
  content.innerHTML =
    head('Security Advisor', 'Checks this server and the panel for risky settings.') +
    '<p class="muted small">Running checks…</p>';
  const data = await api('/api/server/security-advisor');
  const order = { high: 0, medium: 1, low: 2, info: 3 };
  const checks = (data.checks || []).sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  content.innerHTML = head(
    'Security Advisor',
    'Checks this server and the panel for risky settings.',
    `<button class="btn" id="advisor-rerun">Run again</button>`,
  );
  content.innerHTML += checks.length
    ? `<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>How to fix</th></tr></thead><tbody>${checks.map((c) => `<tr><td>${severityBadge(c.severity)}</td><td><strong data-i18n>${esc(c.title)}</strong><div class="small muted" data-i18n>${esc(c.detail)}</div></td><td class="small">${esc(c.fix)}</td></tr>`).join('')}</tbody></table></div>`
    : '<div class="card"><p>No problems found.</p></div>';
  document.getElementById('advisor-rerun').onclick = () => renderPage();
}

// ---- Admin: password policy (/passwordpolicy) ----------------------------------------------
async function renderPasswordPolicy(content) {
  const p = await api('/api/security/password-policy');
  content.innerHTML = head(
    'Password policy',
    'Applies to every new or changed panel login password (admins, resellers, accounts, sub-users).',
  );
  content.innerHTML += `<div class="card"><form id="policy-form" style="max-width:420px"><div class="field"><label>Minimum length (12–64)</label><input name="minLength" type="number" min="12" max="64" value="${p.minLength}" required></div><div class="field"><label>Character classes required (2–4)</label><input name="minClasses" type="number" min="2" max="4" value="${p.minClasses}" required></div><p class="small muted">${esc(p.message)}</p><button class="btn primary">Save policy</button></form></div>`;
  document.getElementById('policy-form').onsubmit = async (event) => {
    event.preventDefault();
    const v = Object.fromEntries(new FormData(event.target).entries());
    try {
      await api('/api/security/password-policy', {
        method: 'PATCH',
        body: JSON.stringify({ minLength: Number(v.minLength), minClasses: Number(v.minClasses) }),
      });
      toast('Policy saved');
      renderPage();
    } catch (e) {
      toast(e.message);
    }
  };
}

// ---- Admin: MariaDB tuning (/mariadb) ------------------------------------------------------
const mariadbFields = [
  ['innodb_buffer_pool_size', 'InnoDB buffer pool size (e.g. 512M, 2G)'],
  ['max_connections', 'Max connections'],
  ['max_allowed_packet', 'Max packet (e.g. 64M)'],
  ['innodb_log_file_size', 'InnoDB log file size'],
  ['tmp_table_size', 'Temp table size'],
  ['max_heap_table_size', 'Max heap table size'],
  ['table_open_cache', 'Table open cache'],
  ['wait_timeout', 'Idle connection timeout (s)'],
  ['slow_query_log', 'Slow query log (0/1)'],
  ['long_query_time', 'Slow query threshold (s)'],
];

async function renderMariaDB(content) {
  const data = await api('/api/server/mariadb');
  content.innerHTML = head(
    'MariaDB',
    `Server tuning. Saved values go to ${data.path}; empty fields keep the MariaDB default.`,
  );
  content.innerHTML += `<div class="card"><form id="mariadb-form"><div class="table-wrap"><table><thead><tr><th>Setting</th><th>Running value</th><th>Configured here</th></tr></thead><tbody>${mariadbFields.map(([k, label]) => `<tr><td>${esc(label)}<div class="mono small muted">${esc(k)}</div></td><td class="mono small">${esc(data.current?.[k] ?? '')}</td><td><input name="${esc(k)}" value="${esc(data.configured?.[k] ?? '')}"></td></tr>`).join('')}</tbody></table></div><button class="btn primary" style="margin-top:10px">Save and restart MariaDB</button></form></div>`;
  document.getElementById('mariadb-form').onsubmit = async (event) => {
    event.preventDefault();
    if (
      !confirm(
        'Saving restarts MariaDB. Every site and running panel job loses its database connection for a few seconds. If MariaDB fails to start, the previous settings are restored. Continue?',
      )
    )
      return;
    const button = event.target.querySelector('button');
    button.disabled = true;
    try {
      await api('/api/server/mariadb', {
        method: 'PATCH',
        body: JSON.stringify({ confirm: true, settings: Object.fromEntries(new FormData(event.target).entries()) }),
      });
      toast('MariaDB restarted with the new settings');
      renderPage();
    } catch (e) {
      toast(e.message);
      button.disabled = false;
    }
  };
}

// ---- Admin: OWASP rule set (/crs) ----------------------------------------------------------
async function renderCRS(content) {
  const s = await api('/api/security/crs');
  const own = s.source === 'panel';
  const button = (action, label, kind = '') =>
    `<button type="button" class="btn ${kind}" data-crs="${action}">${esc(label)}</button>`;
  const buttons = [];
  if (!s.installed) buttons.push(button('install', 'Install ModSecurity and rules', 'primary'));
  else {
    // Long-term support chosen after "latest": its newest version is an older one.
    const older = own && s.latest && s.latest.localeCompare(s.version, 'en', { numeric: true }) < 0;
    if (!own || (s.latest && s.latest !== s.version))
      buttons.push(
        button(
          'update',
          s.latest ? `Install ${s.latest}${older ? ' (older)' : ''}` : 'Install the newest version',
          older ? '' : 'primary',
        ),
      );
    if (s.newLine && s.newLine !== s.version) buttons.push(button('newline', `Move to long-term line ${s.newLine}`));
    buttons.push(button('check', 'Check now'));
    buttons.push(button(s.enabled ? 'disable' : 'enable', s.enabled ? 'Disable' : 'Enable'));
    if (s.previous && s.enabled) buttons.push(button('previous', `Go back to ${s.previous}`));
  }
  // With several servers the buttons act on all of them, or on the one chosen above the page.
  const servers =
    (s.servers || []).length > 1 || s.noServer
      ? `<div class="table-wrap"><table><thead><tr><th>Server</th><th>Web server</th><th>Rules</th></tr></thead><tbody>${(
          s.servers || []
        )
          .map(
            (v) =>
              `<tr><td>${esc(v.name)}</td><td data-i18n>${esc(v.label)}</td><td class="small" data-i18n>${v.problem ? esc(v.problem) : `${badge(v.status.installed ? (v.status.enabled ? 'active' : 'disabled') : 'not installed')} ${esc(v.status.version || '')}`}</td></tr>`,
          )
          .join('')}</tbody></table></div>`
      : '';
  content.innerHTML = head(
    'OWASP Core Rule Set',
    'Generic attack rules (SQL injection, XSS, path traversal, …) for ModSecurity.',
  );
  content.innerHTML += `<div class="card"><h2>Rules</h2><p>Status: ${s.installed ? badge(s.enabled ? 'active' : 'disabled') : badge('not installed')} ${s.version ? `<span class="mono small">v${esc(s.version)}</span>` : ''} <span class="small muted">${fmt(s.activeFiles)} rule files loaded</span></p>
    ${s.source === 'package' ? '<p class="small">These rules are the older package of the distribution. Installing the newest version replaces it.</p>' : ''}
    <p class="small muted">${s.checkedAt ? `Last check: ${esc(new Date(s.checkedAt).toLocaleString())}.` : 'Not checked for a newer version yet.'}</p>
    ${s.checkError ? `<p class="error">${esc(s.checkError)}</p>` : ''}
    ${servers}
    ${s.noServer ? '' : `<div class="actions" style="justify-content:flex-start;flex-wrap:wrap">${buttons.join('')}</div>`}
    <p class="small muted">While the rules are on, ModSecurity is on and blocking for every account of the server. An account with a choice of its own (ModSecurity, Accounts) keeps it. When a normal request is blocked, switch off the rule that did it on the ModSecurity page.</p>
    ${s.customDir ? `<p class="small muted">Your own settings and exceptions: <span class="mono">${esc(s.customDir)}</span>. Updates leave them alone.</p>` : ''}</div>
    <form class="card" id="crs-settings" ${state.server ? 'hidden' : ''}><h2>Updates</h2>
    ${field('channel', 'Version', s.channel, 'text', true, [
      { value: 'lts', label: 'Long-term support: security fixes, few surprises' },
      { value: 'latest', label: 'Latest: new rules first, more false positives possible' },
    ])}
    <label class="small" style="display:block;margin-bottom:12px"><input type="checkbox" name="auto" ${s.auto ? 'checked' : ''}> Install new versions automatically</label>
    <p class="small muted">Checked about every 6 hours while the rules are on. A new version must carry the signature of the OWASP project, let normal requests pass and refuse known attacks. Otherwise the version in use stays.</p>
    <button class="btn primary">Save</button></form>`;
  const send = async (body, control, done) => {
    control.disabled = true;
    try {
      await api('/api/security/crs', { method: 'POST', body: JSON.stringify(body) });
      toast(done);
    } catch (e) {
      toast(e.message);
    }
    renderPage();
  };
  content.querySelectorAll('[data-crs]').forEach((b) => {
    b.onclick = () => {
      const action = b.dataset.crs;
      const extra =
        action === 'previous'
          ? '\n\nAutomatic updates are switched off.'
          : action === 'install' || action === 'enable'
            ? '\n\nModSecurity then blocks attacks on the sites of every account that has no choice of its own.'
            : '';
      if (action !== 'check' && !confirm(`${b.textContent}?\n\nThe web server is reloaded.${extra}`)) return;
      b.textContent = 'Working…';
      send({ action, confirm: true }, b, action === 'check' ? 'Checked' : 'Done');
    };
  });
  document.getElementById('crs-settings').onsubmit = (event) => {
    event.preventDefault();
    const form = event.target;
    send(
      { action: 'settings', channel: form.channel.value, auto: form.auto.checked },
      form.querySelector('button'),
      'Saved',
    );
  };
}

// ---- Reseller: packages (/rpackages) -------------------------------------------------------
async function renderResellerPackages(content) {
  const data = await api('/api/reseller/packages');
  content.innerHTML = head(
    'Packages',
    'Server packages and your own. Your packages cannot exceed your reseller limits.',
    `<button class="btn primary" id="rp-add">New package</button>`,
  );
  content.innerHTML += `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Disk</th><th>Bandwidth</th><th>Inodes</th><th></th></tr></thead><tbody>${data.items.map((p) => `<tr><td><strong>${esc(p.name)}</strong> ${p.own ? '' : '<span class="badge">server</span>'}</td><td>${fmt(p.diskMb)} MB</td><td>${fmt(p.bandwidthMb)} MB</td><td>${p.maxInodes ? fmt(p.maxInodes) : '∞'}</td><td>${p.own ? `<button class="btn sm danger" data-rp-del="${p.id}">Delete</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No packages.</td></tr>'}</tbody></table></div>`;
  document.getElementById('rp-add').onclick = () =>
    openModal(
      'New package',
      'The name gets your login as a prefix.',
      field('name', 'Name (a-z, 0-9, _)') +
        field('description', 'Description', '', 'text', false) +
        field('diskMb', 'Disk MB', String(tweak('packages.default_disk_mb', 1024)), 'number') +
        field('bandwidthMb', 'Bandwidth MB', String(tweak('packages.default_bandwidth_mb', 10240)), 'number') +
        field('maxDomains', 'Domains', '1', 'number') +
        field('maxEmail', 'Mailboxes', '10', 'number') +
        field('maxDatabases', 'Databases', '2', 'number') +
        field('maxFtp', 'FTP accounts', '2', 'number') +
        field('maxCron', 'Cron jobs', '5', 'number') +
        field('maxInodes', 'Max inodes (0 = unlimited)', '0', 'number'),
      async (v) => {
        const num = (k) => Number(v[k]);
        await api('/api/reseller/packages', {
          method: 'POST',
          body: JSON.stringify({
            name: v.name,
            description: v.description,
            diskMb: num('diskMb'),
            bandwidthMb: num('bandwidthMb'),
            maxDomains: num('maxDomains'),
            maxEmail: num('maxEmail'),
            maxDatabases: num('maxDatabases'),
            maxFtp: num('maxFtp'),
            maxCron: num('maxCron'),
            maxInodes: num('maxInodes'),
          }),
        });
        toast('Package created');
        renderPage();
      },
    );
  content.querySelectorAll('[data-rp-del]').forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm('Delete this package?')) return;
        try {
          await api(`/api/reseller/packages/${b.dataset.rpDel}`, { method: 'DELETE' });
          toast('Deleted');
          renderPage();
        } catch (e) {
          toast(e.message);
        }
      }),
  );
}

// ---- Branding, notifications, software -------------------------------------------------

// brandMark: the logo, or the first letter of the name, followed by the panel name. Name and logo
// address are escaped.
function brandMark() {
  const b = state.brand || {};
  const name = esc(b.name || 'Otono Panel');
  return b.logo
    ? `<img src="${esc(b.logo)}" alt="" style="height:26px;max-width:120px;object-fit:contain;margin-right:8px">${name}`
    : `<b>${esc((b.name || 'O').charAt(0).toUpperCase())}</b>${name}`;
}

// Default maple accent from app.css; the picker shows it when no colour is stored.
// Slate's light accent comes from design-slate.css, the last two from design-glass.css.
const DEFAULT_ACCENTS = { otono: '#a8321e', slate: '#2f5bd3', aurora: '#7cf0c8', smoked: '#ffc46b' };
const defaultAccent = () => DEFAULT_ACCENTS[document.documentElement.dataset.design] || DEFAULT_ACCENTS.otono;

// termTheme: the terminal colours of the current design (xterm needs plain #rrggbb values, not CSS
// variables), with otono's as the fallback.
function termTheme() {
  const cs = getComputedStyle(document.documentElement);
  const hex = (name, fallback) => {
    const v = cs.getPropertyValue(name).trim();
    return /^#[0-9a-fA-F]{6}$/.test(v) ? v : fallback;
  };
  return {
    background: hex('--term-bg', '#1a110d'),
    foreground: hex('--term-fg', '#f3e6da'),
    cursor: hex('--teal', '#ff9147'),
  };
}

// loadBrand: fetch the public branding and Tweak settings, then apply the accent colour and the
// page title. The colour is used only when it is a plain #rrggbb value, so nothing else can reach
// the style.
async function loadBrand() {
  try {
    state.brand = await api('/api/branding');
  } catch {
    state.brand = {};
  }
  const c = state.brand.color || '',
    root = document.documentElement.style;
  if (/^#[0-9a-fA-F]{6}$/.test(c)) {
    // Button text on a custom accent: white or near-black, whichever passes WCAG contrast (luminance crossover ~0.18).
    const lin = (v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    const [r, g, bl] = [1, 3, 5].map((i) => lin(parseInt(c.slice(i, i + 2), 16)));
    root.setProperty('--teal', c);
    root.setProperty('--on-accent', 0.2126 * r + 0.7152 * g + 0.0722 * bl > 0.18 ? '#1a0b04' : '#fff');
  } else {
    root.removeProperty('--teal');
    root.removeProperty('--on-accent');
  }
  document.title = state.brand.name || 'Otono Panel';
  // At start the user is not known yet: their cached design stays until the panel or the sign-in form shows.
  if (state.user) applyDesign();
}

// ---- Admin: branding (/branding) -----------------------------------------------------------
async function renderBranding(content) {
  const b = await api('/api/branding');
  content.innerHTML = head(
    'Branding',
    'Name, accent colour and logo shown on the login page and in the panel. The design of the server is under Tweak settings, Display; every user can pick their own in the top bar.',
  );
  content.innerHTML += `<div class="card"><form id="brand-form" style="max-width:480px">${field('name', 'Panel name (blank = Otono Panel)', b.name, 'text', false)}<div class="field"><label>Accent colour</label><input name="color" type="color" value="${esc(b.color || defaultAccent())}"></div><div class="field"><label>Logo (PNG, JPEG or WebP, under 70 KB)</label><input id="brand-logo" type="file" accept="image/png,image/jpeg,image/webp"></div><p class="small">${b.logo ? `<img src="${esc(b.logo)}" alt="Current logo" style="height:40px"> <label><input type="checkbox" id="brand-clear"> Remove logo</label>` : '<span class="muted">No logo.</span>'}</p><button class="btn primary">Save branding</button> <button type="button" class="btn" id="brand-reset">Reset to default</button></form></div>`;
  const save = async (body) => {
    await api('/api/branding', { method: 'PATCH', body: JSON.stringify(body) });
    await loadBrand();
    toast('Branding saved');
    renderShell();
  };
  document.getElementById('brand-reset').onclick = async () => {
    if (confirm('Reset name, colour and logo to the defaults?')) {
      try {
        await save({ name: '', color: '', logo: '' });
      } catch (e) {
        toast(e.message);
      }
    }
  };
  document.getElementById('brand-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = event.target;
    let logo = document.getElementById('brand-clear')?.checked ? '' : b.logo || '';
    const file = document.getElementById('brand-logo').files[0];
    if (file) {
      if (file.size > 70 * 1024) return toast('Logo is larger than 70 KB');
      logo = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
      });
    }
    // An untouched picker keeps the theme accents (maple light, ember dark) instead of pinning one colour.
    const color = !b.color && form.color.value.toLowerCase() === defaultAccent() ? '' : form.color.value;
    try {
      await save({ name: form.name.value, color, logo });
    } catch (e) {
      toast(e.message);
    }
  };
}

// ---- Admin: notifications (/notifications) -------------------------------------------------
async function renderNotifications(content) {
  const n = await api('/api/notifications/settings');
  content.innerHTML = head(
    'Notifications',
    'Which events send e-mail. Administrator messages go to the alert address and webhook under Metrics.',
  );
  content.innerHTML += `<div class="card"><form id="notify-form" style="max-width:560px"><p class="small">Administrator address: ${n.adminEmail ? `<span class="mono">${esc(n.adminEmail)}</span>` : '<span class="muted">not set (Metrics &gt; alert e-mail)</span>'}</p>
    ${n.events.map((e) => `<label class="small" style="display:flex;gap:8px;align-items:center;padding:4px 0"><input type="checkbox" name="ev" value="${esc(e.key)}" ${e.enabled ? 'checked' : ''}> ${esc(e.label)}</label>`).join('')}
    ${field('from', `Sender address (blank = ${n.effectiveFrom})`, n.from, 'email', false)}<button class="btn primary">Save</button></form></div>
    <div class="card" style="margin-top:14px"><h2>Send a test</h2><form id="notify-test" style="display:flex;gap:8px;max-width:560px"><input name="to" type="email" placeholder="you@example.com" required style="flex:1"><button class="btn">Send test</button></form></div>`;
  document.getElementById('notify-form').onsubmit = async (event) => {
    event.preventDefault();
    const checked = new Set([...event.target.querySelectorAll('input[name=ev]:checked')].map((x) => x.value));
    const events = Object.fromEntries(n.events.map((e) => [e.key, checked.has(e.key)]));
    try {
      await api('/api/notifications/settings', {
        method: 'PATCH',
        body: JSON.stringify({ events, from: event.target.from.value }),
      });
      toast('Saved');
      renderPage();
    } catch (e) {
      toast(e.message);
    }
  };
  document.getElementById('notify-test').onsubmit = async (event) => {
    event.preventDefault();
    try {
      await api('/api/notifications/test', { method: 'POST', body: JSON.stringify({ to: event.target.to.value }) });
      toast('Test message handed to the mail server');
    } catch (e) {
      toast(e.message);
    }
  };
}

// ---- Admin: PHP extensions and Apache modules (/software) ----------------------------------
async function renderSoftware(content) {
  content.innerHTML =
    head('PHP extensions & Apache modules', 'Install or remove packages from the enabled repositories.') +
    '<p class="muted small">Reading the package catalogue…</p>';
  const versions = await api('/api/php/versions');
  const runtimes = versions.items.filter((v) => !(v.version === '8.3' && v.handler === 'fpm'));
  // Pick what first (Apache modules or one PHP version), then its packages. The system catalogue
  // holds both the Apache modules (mod_*) and system PHP 8.3; they are split here.
  const runtime = state.swRuntime || 'apache';
  const system = runtime === 'apache' || runtime === 'system';
  const [rv, rh] = runtime.split('/');
  const data = await api(
    '/api/server/software' + (!system ? `?version=${encodeURIComponent(rv)}&handler=${encodeURIComponent(rh)}` : ''),
  );
  if (system) data.available = data.available.filter((n) => n.startsWith('mod_') === (runtime === 'apache'));
  const show = state.swShow || '';
  const picker = `<label class="small">Packages for <select id="sw-runtime"><option value="apache" ${runtime === 'apache' ? 'selected' : ''}>Apache modules</option><option value="system" ${runtime === 'system' ? 'selected' : ''}>PHP 8.3 (system)</option>${runtimes.map((v) => `<option value="${esc(v.version + '/' + v.handler)}" ${runtime === v.version + '/' + v.handler ? 'selected' : ''}>PHP ${esc(v.version)} (${esc(phpHandlerLabel(v.handler))})</option>`).join('')}</select></label>`;
  const installed = new Set(data.installed);
  const protectedSet = new Set(data.protected);
  const rows = data.available
    .filter((name) => !show || (show === 'on') === installed.has(name))
    .map((name) => {
      const on = installed.has(name);
      const action = on
        ? protectedSet.has(name)
          ? '<span class="small muted">required</span>'
          : `<button class="btn sm danger" data-sw="remove" data-pkg="${esc(name)}">Remove</button>`
        : `<button class="btn sm" data-sw="install" data-pkg="${esc(name)}">Install</button>`;
      return `<tr data-name="${esc(name)}"><td class="mono">${esc(name)}</td><td>${on ? badge('active') : '<span class="muted small" data-i18n>not installed</span>'}</td><td>${action}</td></tr>`;
    })
    .join('');
  content.innerHTML =
    head(
      'PHP extensions & Apache modules',
      `${data.available.filter((n) => installed.has(n)).length} installed, ${data.available.length} available. Changes that would also upgrade or remove other packages are refused.`,
    ) +
    `<div class="field" style="max-width:420px">${picker}</div><div class="field" style="max-width:320px"><label class="small">Show <select id="sw-show">${[
      ['', 'All'],
      ['on', 'Installed'],
      ['off', 'Not installed'],
    ]
      .map(([v, l]) => `<option value="${v}" ${show === v ? 'selected' : ''}>${l}</option>`)
      .join(
        '',
      )}</select></label></div><div class="field" style="max-width:320px"><input id="sw-filter" placeholder="Filter, e.g. redis or mod_"></div><div class="table-wrap"><table><thead><tr><th>Package</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  document.getElementById('sw-runtime').onchange = (event) => {
    state.swRuntime = event.target.value;
    renderPage();
  };
  document.getElementById('sw-show').onchange = (event) => {
    state.swShow = event.target.value;
    renderPage();
  };
  document.getElementById('sw-filter').oninput = (event) => {
    const q = event.target.value.toLowerCase();
    content.querySelectorAll('tr[data-name]').forEach((tr) => {
      tr.hidden = !tr.dataset.name.includes(q);
    });
  };
  content.querySelectorAll('[data-sw]').forEach(
    (b) =>
      (b.onclick = async () => {
        const { sw, pkg } = b.dataset;
        if (!confirm(`${sw === 'install' ? 'Install' : 'Remove'} ${pkg}? PHP-FPM is restarted or Apache reloaded.`))
          return;
        b.disabled = true;
        b.textContent = 'Working…';
        try {
          await api('/api/server/software', {
            method: 'POST',
            body: JSON.stringify({ package: pkg, action: sw, confirm: true }),
          });
          toast(`${pkg} ${sw === 'install' ? 'installed' : 'removed'}`);
        } catch (e) {
          toast(e.message);
        }
        renderPage();
      }),
  );
}
