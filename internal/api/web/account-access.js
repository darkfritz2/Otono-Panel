// Limited access to an account (docs/ACCOUNT_ACCESS.md): its extra users, its API tokens, and
// sign-in through an OpenID Connect provider. pages-extra.js loads the pages, app.js the rest.
// Every value is escaped.

const j = (method, body) => ({ method, body: JSON.stringify(body) });
const when = (v) => (v ? new Date(v).toLocaleString() : 'never');

// ---- What a limited user sees ------------------------------------------------------------------
// Menu page to its area, as in access_routes.go. '' is open to every user of the account. A page
// that is not here is for the account owner only. This only tidies the menu: the server decides.
const navArea = {
  dashboard: '',
  sites: '',
  '2fa': '',
  security: '',
  profile: '',
  identities: '',
  metrics: 'stats',
  diskusage: 'stats',
  stats: 'stats',
  logs: 'stats',
  domains: 'websites',
  ssl: 'websites',
  php: 'websites',
  cache: 'websites',
  lscache: 'websites',
  redis: 'apps',
  ipblocker: 'websites',
  waf: 'websites',
  malware: 'websites',
  sitetools: 'websites',
  sitesettings: 'websites',
  dns: 'dns',
  dnsttl: 'dns',
  nettools: 'dns',
  apps: 'apps',
  wordpress: 'apps',
  git: 'apps',
  mail: 'mail',
  mailtracking: 'mail',
  mailfilter: 'mail',
  mailinglists: 'mail',
  emailtools: 'mail',
  databases: 'databases',
  queries: 'databases',
  files: 'files',
  ftp: 'files',
  webdisk: 'files',
  leech: 'files',
  ssh: 'terminal',
  terminal: 'terminal',
  cron: 'cron',
  backups: 'backups',
};

// navAllowed: access is null for an account owner, else {areas} (GET /api/me).
export const navAllowed = (access, page) =>
  !access || navArea[page] === '' || (!!navArea[page] && access.areas.includes(navArea[page]));

// lacksFiles: a person without any area that opens the whole account. The server refuses them the
// settings that show files to visitors; the pages hide those.
export const lacksFiles = (access) =>
  !!access && !['files', 'backups', 'apps', 'cron', 'terminal'].some((area) => access.areas.includes(area));

// ---- Shared form parts -------------------------------------------------------------------------
const FULL_NOTE =
  'Each of these works as the one Linux user of this account. Whoever has it can read and change every file, and through the files the databases and mail too. Give it only to people and programs you trust with the whole account.';

// areaBoxes: one checkbox per area, the ones that open the whole account apart.
function areaBoxes(esc, areas, chosen = []) {
  const box = (a) =>
    `<label class="small" style="display:block;margin-top:8px"><input type="checkbox" name="area" value="${esc(a.key)}" ${chosen.includes(a.key) ? 'checked' : ''}> <strong>${esc(a.label)}</strong><br><span class="muted">${esc(a.help)}</span></label>`;
  return `<fieldset class="field"><legend>One part of the account</legend>${areas
    .filter((a) => !a.full)
    .map(box)
    .join('')}</fieldset>
    <fieldset class="field"><legend>The whole account</legend><p class="small">${esc(FULL_NOTE)}</p>${areas
      .filter((a) => a.full)
      .map(box)
      .join('')}</fieldset>`;
}

// chosenAreas reads the boxes of the open dialog.
function chosenAreas() {
  const areas = [...document.querySelectorAll('#modal-form [name="area"]:checked')].map((b) => b.value);
  if (!areas.length) throw new Error('Choose at least one area');
  return areas;
}

// askOwner: the owner's own password, for everything that gives somebody access.
const askOwner = (ui, data) =>
  data.askPassword ? ui.field('currentPassword', 'Your own password, to confirm', '', 'password') : '';

// areaNames: the areas of a user or token, for a table cell.
const areaNames = (esc, areas, keys) =>
  keys
    .map((k) => areas.find((a) => a.key === k) || { label: k })
    .map((a) => `<span class="badge ${a.full ? 'warn' : ''}">${esc(a.label)}</span>`)
    .join(' ') || '<span class="muted small">nothing</span>';

// showOnce: a value that is shown one time, for the user to copy.
function showOnce(ui, title, text, value) {
  ui.openModal(
    title,
    text,
    `<div class="field"><label for="once">Copy it now</label><textarea id="once" class="mono" rows="3" readonly>${ui.esc(value)}</textarea></div>`,
    async () => {},
    'Done',
  );
  document.getElementById('once').select();
}

// confirmDialog: a question with what it means, and a red button.
function confirmDialog(ui, title, text, label, action) {
  ui.openModal(title, text, '', action, label);
  document.querySelector('#modal-form button[type=submit]').className = 'btn danger';
}

// onEach: wire the buttons of a list. Each has data-<name>="<id>".
const onEach = (content, name, items, run) =>
  content
    .querySelectorAll(`[data-${name}]`)
    .forEach((b) => (b.onclick = () => run(items.find((i) => String(i.id) === b.getAttribute(`data-${name}`)))));

// ---- Account: people who can sign in to this account (/users) --------------------------------------
const STAYS =
  'Their panel sessions and phpMyAdmin end at once. What they made in the account stays: look through SSH keys, cron jobs, FTP and Web Disk logins, database and mailbox passwords, and API tokens.';

export async function users(content, ui) {
  const { esc } = ui;
  const data = await ui.api('/api/account/users');
  content.innerHTML =
    ui.head(
      'People',
      'Give somebody a login of their own for this account, without sharing your password.',
      `<button class="btn primary" id="add-user" ${data.items.length >= data.max ? 'disabled title="This account has the most users it can have"' : ''}>Add person</button>`,
    ) +
    `<div class="table-wrap"><table><thead><tr><th>Person</th><th>Can open</th><th>Two-factor</th><th>Last sign-in</th><th>Status</th><th></th></tr></thead><tbody>${
      data.items
        .map(
          (u) =>
            `<tr><td><strong>${esc(u.name || u.username)}</strong><div class="mono small muted">${esc(u.username)}</div><div class="small muted">${esc(u.email)}</div></td>
            <td>${areaNames(esc, data.areas, u.areas)}</td><td data-i18n>${u.twoFactor ? 'on' : 'off'}</td><td class="small">${esc(when(u.lastLoginAt))}</td>
            <td>${ui.badge(u.active ? 'active' : 'disabled')}${u.linkOpen ? '<div class="small muted" data-i18n>Password link not used yet</div>' : ''}</td>
            <td class="row-actions"><button class="btn sm" data-edit="${esc(u.id)}">Change</button> ${u.active ? `<button class="btn sm" data-link="${esc(u.id)}">Password link</button> ` : ''}<button class="btn sm" data-switch="${esc(u.id)}">${u.active ? 'Disable' : 'Enable'}</button> <button class="btn sm danger" data-delete="${esc(u.id)}">Delete</button></td></tr>`,
        )
        .join('') || '<tr><td colspan="6" class="muted">Nobody yet. Only you can sign in to this account.</td></tr>'
    }</tbody></table></div>
    <p class="small muted">Nobody here can see or change this list, your password or your API tokens, or open another account. The audit log names the person for each change.</p>`;

  const saved = (text, r) => {
    ui.toast(text);
    // A dialog, not the toast: somebody who was shut out may still be in the databases.
    if (r?.phpMyAdminOpen) {
      ui.openModal(
        `${text}, but phpMyAdmin could not be closed`,
        'If this person had phpMyAdmin open, they can still use it until it ends by itself, within the hour.',
        '',
        async () => {},
        'OK',
      );
      document.getElementById('cancel').remove(); // nothing to cancel
    }
    ui.renderPage();
  };
  const linkText = (r) =>
    r.mailed
      ? 'The person chooses a password with this link. It works once, for 48 hours. We also send it to their e-mail address.'
      : 'The person chooses a password with this link. It works once, for 48 hours. It was not e-mailed, because somebody else in this account can read that mailbox: give it to the person yourself.';

  document.getElementById('add-user').onclick = () =>
    ui.openModal(
      'Add person',
      `They sign in as name${data.suffix}, with a password of their own.`,
      ui.field('login', `Login name (${data.suffix} is added)`) +
        ui.field('name', 'Full name', '', 'text', false) +
        ui.field('email', 'E-mail address', '', 'email') +
        areaBoxes(esc, data.areas) +
        ui.field('password', 'First password (leave empty to make a one-time link)', '', 'password', false) +
        '<p class="small muted">A password you set must be changed at the first sign-in.</p>' +
        askOwner(ui, data),
      async (v) => {
        const r = await ui.api('/api/account/users', j('POST', { ...v, area: undefined, areas: chosenAreas() }));
        ui.toast(`${r.username} added`);
        if (r.passwordLink) showOnce(ui, `Link for ${r.username}`, linkText(r), r.passwordLink);
        ui.renderPage();
      },
      'Add',
    );
  onEach(content, 'edit', data.items, (u) =>
    ui.openModal(
      `Change ${u.username}`,
      'New areas count from the next click of this person.',
      ui.field('name', 'Full name', u.name, 'text', false) +
        areaBoxes(esc, data.areas, u.areas) +
        ui.field('password', 'New password (leave empty to keep the present one)', '', 'password', false) +
        '<p class="small muted">A new password ends their sessions, removes a linked external login, and must be changed at the next sign-in.</p>' +
        askOwner(ui, data),
      async (v) => {
        const body = { name: v.name, areas: chosenAreas(), currentPassword: v.currentPassword };
        if (v.password) body.password = v.password;
        saved('Saved', await ui.api(`/api/account/users/${u.id}`, j('PATCH', body)));
      },
    ),
  );
  onEach(content, 'link', data.items, (u) =>
    ui.openModal(
      `New password link for ${u.username}`,
      'Earlier links stop working. The present password works until the link is used.',
      askOwner(ui, data),
      async (v) => {
        const r = await ui.api(`/api/account/users/${u.id}/link`, j('POST', v));
        showOnce(ui, `Link for ${u.username}`, linkText(r), r.passwordLink);
        ui.renderPage();
      },
      'Make link',
    ),
  );
  onEach(content, 'switch', data.items, (u) => {
    const set = async (active, v) => {
      saved(active ? 'Enabled' : 'Disabled', await ui.api(`/api/account/users/${u.id}`, j('PATCH', { ...v, active })));
    };
    if (u.active) return confirmDialog(ui, `Disable ${u.username}`, STAYS, 'Disable', () => set(false));
    ui.openModal(
      `Enable ${u.username}`,
      'They can sign in again, with the same areas.',
      askOwner(ui, data),
      (v) => set(true, v),
      'Enable',
    );
  });
  onEach(content, 'delete', data.items, (u) =>
    confirmDialog(ui, `Delete ${u.username}`, `${STAYS} This cannot be undone.`, 'Delete', async () => {
      saved('Deleted', await ui.api(`/api/account/users/${u.id}`, { method: 'DELETE' }));
    }),
  );
}

// ---- Account: API tokens (/apitokens) ----------------------------------------------------------
export async function apiTokens(content, ui) {
  const { esc } = ui;
  const data = await ui.api('/api/account/tokens');
  content.innerHTML =
    ui.head(
      'API tokens',
      'Let a script or another service work with this account, without your password.',
      `<button class="btn primary" id="add-token" ${data.items.length >= data.max ? 'disabled title="This account has the most tokens it can have"' : ''}>Create token</button>`,
    ) +
    `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Can open</th><th>Rights</th><th>Allowed addresses</th><th>Last used</th><th>Valid until</th><th></th></tr></thead><tbody>${
      data.items
        .map(
          (t) =>
            `<tr><td><strong>${esc(t.name)}</strong></td><td>${areaNames(esc, data.areas, t.areas)}</td><td data-i18n>${t.readOnly ? 'read only' : 'read and change'}</td><td class="mono small">${esc(t.ipAllowlist || 'any')}</td>
            <td class="small">${esc(when(t.lastUsedAt))}</td><td class="small">${esc(when(t.expiresAt))}${t.expired ? ` ${ui.badge('expired')}` : ''}</td><td><button class="btn sm danger" data-revoke="${esc(t.id)}">Revoke</button></td></tr>`,
        )
        .join('') || '<tr><td colspan="7" class="muted">No tokens.</td></tr>'
    }</tbody></table></div>
    <p class="small muted">Send the token with each request in the header <code>Authorization: Bearer …</code>. A token cannot manage tokens, people, passwords or two-factor sign-in, and cannot open a terminal. It stops working while the account is suspended.</p>`;
  document.getElementById('add-token').onclick = () =>
    ui.openModal(
      'Create API token',
      'The token is shown once.',
      ui.field('name', 'Name') +
        ui.field('days', 'Valid for days (1 to 365)', '90', 'number') +
        ui.field('rights', 'Rights', 'read', 'text', true, [
          { value: 'read', label: 'Read only' },
          { value: 'write', label: 'Read and change' },
        ]) +
        ui.field('ips', 'Allowed IP addresses or ranges, one per line (empty: any)', '', 'textarea', false) +
        areaBoxes(esc, data.areas) +
        askOwner(ui, data),
      async (v) => {
        const r = await ui.api(
          '/api/account/tokens',
          j('POST', {
            name: v.name,
            days: Number(v.days),
            readOnly: v.rights !== 'write',
            areas: chosenAreas(),
            ipAllowlist: v.ips.split(/[\s,]+/).filter(Boolean),
            currentPassword: v.currentPassword,
          }),
        );
        showOnce(ui, 'Token created', 'It cannot be shown again. Keep it like a password.', r.token);
        ui.renderPage();
      },
      'Create',
    );
  onEach(content, 'revoke', data.items, (t) =>
    confirmDialog(
      ui,
      `Revoke ${t.name}`,
      'Whatever uses this token stops working at once. This cannot be undone.',
      'Revoke',
      async () => {
        await ui.api(`/api/account/tokens/${t.id}`, { method: 'DELETE' });
        ui.toast('Token revoked');
        ui.renderPage();
      },
    ),
  );
}

// linkedLogins: the part of the password form about linked external logins, '' when there are none.
export async function linkedLogins(ui) {
  const { items } = await ui.api('/api/me/identities');
  if (!items.length) return '';
  const names = items.map((i) => `<li><strong>${ui.esc(i.name)}</strong> at ${ui.esc(i.issuer)}</li>`).join('');
  return `<div class="alert"><p>These external logins can open the panel as you, without the password:</p><ul>${names}</ul>
    <p>They are removed when you change the password. You can link yours again afterwards.</p>
    <label><input type="checkbox" name="keepLogins"> Keep them, I know all of them</label></div>`;
}

// ---- Own login: linked external logins (/identities) -------------------------------------------
export async function identities(content, ui) {
  const { esc } = ui;
  const data = await ui.api('/api/me/identities');
  const name = data.provider.label || 'the sign-in provider';
  content.innerHTML =
    ui.head(
      'External login',
      `Sign in to the panel with your login at ${name}.`,
      data.provider.enabled ? '<button class="btn primary" id="add-identity">Link a login</button>' : '',
    ) +
    `<div class="table-wrap"><table><thead><tr><th>Login</th><th>Provider</th><th>Linked</th><th>Last sign-in</th><th></th></tr></thead><tbody>${
      data.items
        .map(
          (i) =>
            `<tr><td><strong>${esc(i.name || 'no name given')}</strong></td><td class="mono small">${esc(i.issuer)}</td><td class="small">${esc(when(i.createdAt))}</td><td class="small">${esc(when(i.lastLoginAt))}</td><td><button class="btn sm danger" data-unlink="${esc(i.id)}">Remove</button></td></tr>`,
        )
        .join('') || '<tr><td colspan="5" class="muted" data-i18n>No linked login.</td></tr>'
    }</tbody></table></div>
    <p class="small muted">Whoever can use a linked login can open the panel as you. Your password keeps working, and the panel still asks for your two-factor code when you have set it up.</p>`;
  const add = document.getElementById('add-identity');
  if (add)
    add.onclick = () =>
      ui.openModal(
        'Link a login',
        `Enter your panel password, then sign in at ${name}.`,
        ui.field('password', 'Panel password', '', 'password'),
        async (v) => {
          location.href = (await ui.api('/api/me/identities', j('POST', { password: v.password }))).url;
        },
        'Continue',
      );
  onEach(content, 'unlink', data.items, (i) =>
    confirmDialog(
      ui,
      'Remove this login',
      'It can no longer open the panel. Your password keeps working.',
      'Remove',
      async () => {
        await ui.api(`/api/me/identities/${i.id}`, { method: 'DELETE' });
        ui.toast('Login removed');
        ui.renderPage();
      },
    ),
  );
}

// ---- Administrator: the sign-in provider (/oidc) -----------------------------------------------
export async function signInProvider(content, ui) {
  const { esc, field } = ui;
  const s = await ui.api('/api/settings/oidc');
  content.innerHTML =
    ui.head('Sign-in provider', 'Let panel users sign in with a login of your own identity service (OpenID Connect).') +
    (s.addressOk
      ? ''
      : '<div class="alert">The panel has no public https address yet. Set OTONO_PUBLIC_URL first: the provider sends people back to it.</div>') +
    `<div class="card"><form id="oidc-form" style="max-width:640px">
      <label><input type="checkbox" name="enabled" ${s.enabled ? 'checked' : ''}> People can sign in through this provider</label>
      ${field('issuer', 'Issuer address (https), exactly as the provider shows it', s.issuer, 'url')}
      ${field('clientId', 'Client ID', s.clientId)}
      ${field('clientSecret', s.hasSecret ? 'Client secret (leave empty to keep the stored one)' : 'Client secret', '', 'password', false)}
      ${field('label', 'Name on the sign-in button', s.label, 'text', false)}
      <div class="field"><label>Redirect addresses to enter at the provider</label>${s.redirectUris.map((u) => `<div class="mono small" style="word-break:break-all">${esc(u)}</div>`).join('')}</div>
      <button class="btn primary">Save</button></form></div>
    <div class="card" style="margin-top:14px"><h2>How it works</h2><ul class="small">
      <li>Nobody gets in by having a login at the provider. Each panel user links their own login first, under External login, while signed in with their password.</li>
      <li>A matching e-mail address links nothing and creates no user.</li>
      <li>The panel still asks for the two-factor code of users who have one. Password sign-in keeps working.</li>
      <li>Linked logins at this provider: ${esc(s.links)}.</li></ul></div>`;
  document.getElementById('oidc-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = event.target;
    const button = form.querySelector('button');
    const v = Object.fromEntries(new FormData(form).entries());
    button.disabled = true;
    try {
      await ui.api('/api/settings/oidc', j('PUT', { ...v, enabled: form.enabled.checked }));
      ui.toast('Saved');
      location.reload(); // the menu and the sign-in button depend on it
    } catch (error) {
      ui.toast(error.message);
      button.disabled = false;
    }
  };
}

// ---- Back from the provider --------------------------------------------------------------------
// The server sends the browser to /#/signin/<code> (oidc.go). 'code' asks the authenticator code.
export const signInMessages = {
  off: 'Sign-in with an external login is off.',
  address: 'Open the panel under its own address to use an external login.',
  provider: 'The sign-in provider did not confirm your login. Try again, or use your password.',
  expired: 'This sign-in took too long or was started in another browser. Try again.',
  cancelled: 'The sign-in was cancelled at the provider.',
  linked: 'Login linked. You can sign in with it from now on.',
  taken: 'This login is already linked to a panel user.',
  unlinked: 'This login is not linked to a panel user. Sign in with your password, then link it under External login.',
  refused: 'This login cannot open this panel now.',
};

// askCode: the second step for a user with two-factor sign-in. done(data) opens the panel.
export function askCode({ app, api, esc, brand, done, login }, message = '') {
  app.innerHTML = `<div class="login"><form class="login-card" id="login-code-form"><div class="brand" style="color:var(--ink)">${brand}</div>
    <h1 class="login-brand">Two-factor code</h1><p class="login-sub">Your login was confirmed. Enter the code of your authenticator app, or a recovery code.</p>
    ${message ? `<div class="alert">${esc(message)}</div>` : ''}
    <div class="field"><label for="login-code">Code</label><input id="login-code" name="code" autocomplete="one-time-code" required autofocus></div>
    <button class="btn primary" style="width:100%">Sign in</button>
    <p class="small" style="text-align:center;margin-top:12px"><a href="#" id="back-login">Back to sign in</a></p></form></div>`;
  document.getElementById('login-code').focus();
  document.getElementById('back-login').onclick = (event) => {
    event.preventDefault();
    login();
  };
  document.getElementById('login-code-form').onsubmit = async (event) => {
    event.preventDefault();
    const code = event.target.code.value;
    try {
      done(await api('/api/auth/oidc/finish', j('POST', { code })));
    } catch (error) {
      if (error.code === 'invalid_code' || error.code === 'two_factor_required')
        askCode({ app, api, esc, brand, done, login }, error.message);
      else login(error.code === 'sign_in_expired' ? signInMessages.expired : error.message);
    }
  };
}
