// Running database queries (docs/DATABASES.md), administrators and accounts (/queries). Loaded by
// pages-extra.js on first use. Query texts and names come from customers: every value is escaped.

const size = (n) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.ceil(n / 1024)} KB`);
const time = (s) => {
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
};
const path = '/api/databases/queries';

export async function queries(content, ui) {
  const { esc } = ui;
  const admin = ui.state.user.role === 'admin';
  content.innerHTML =
    ui.head(
      'Running queries',
      admin
        ? 'What the database servers work on now, and for which account.'
        : 'What your databases work on now. A query that runs for minutes can slow your site down.',
      '<button class="btn primary" id="dq-refresh">Refresh</button>',
    ) +
    `<div class="card"><div style="display:flex;gap:14px;align-items:end;flex-wrap:wrap">
      ${admin ? '<div class="field"><label for="dq-find">Find an account</label><input id="dq-find" type="search"></div><div class="field"><label for="dq-account">Account</label><select id="dq-account"></select></div>' : ''}
      <div class="field"><label for="dq-longer">Longer than (seconds)</label><input id="dq-longer" type="number" min="0" value="0"></div>
      <label class="small"><input type="checkbox" id="dq-active" checked> Only connections that run a query</label>
      <label class="small"><input type="checkbox" id="dq-auto"> Refresh every 5 seconds</label>
    </div></div><div id="dq-list" style="margin-top:14px"><p class="small muted">Reading the list…</p></div>`;
  const $ = (id) => content.querySelector(`#${id}`);
  // Found once: after a change of page `content` is empty while the old page still shows.
  const [box, account, longer, active, auto] = ['list', 'account', 'longer', 'active', 'auto'].map((id) =>
    $(`dq-${id}`),
  );
  const find = $('dq-find');
  let data = { items: [] };
  let timer;
  let asked = 0;

  const fields = ({ engine, server, id, queryId, user }) => ({ engine, server, id, queryId, user });
  const fillAccounts = () => {
    if (!account) return;
    const chosen = account.value;
    const names = new Map(data.items.filter((t) => t.account).map((t) => [String(t.account), t.domain || '']));
    // The chosen account stays in the list when it has no connection just now.
    if (Number(chosen) > 0 && !names.has(chosen)) names.set(chosen, account.selectedOptions[0].textContent);
    const options = [...names].sort((a, b) => a[1].localeCompare(b[1]));
    account.innerHTML = `<option value="">All</option><option value="0">No account</option>${options.map(([id, name]) => `<option value="${esc(id)}">${esc(name)}</option>`).join('')}`;
    account.value = chosen;
    find.oninput(); // the new options follow the search text too
  };
  const draw = () => {
    const only = account?.value || '';
    const seconds = Number(longer.value) || 0;
    const shown = data.items.filter(
      (t) =>
        (!only || String(t.account) === only) && (t.active || !active.checked) && (!seconds || t.seconds > seconds),
    );
    const where = (t) =>
      t.engine === 'postgres' ? 'PostgreSQL' : t.server ? `MariaDB, server ${t.server}` : 'MariaDB';
    const focused = box.contains(document.activeElement) ? document.activeElement.dataset.dqKey : '';
    const button = (t, i, what, label, cls = '') =>
      `<button class="btn sm ${cls}" data-dq="${what}" data-i="${i}" data-dq-key="${esc(`${what}/${t.engine}/${t.server}/${t.id}`)}">${label}</button>`;
    box.innerHTML = `${(data.problems || []).map((p) => `<p class="small" role="alert">${esc(p)}</p>`).join('')}
      ${data.more ? '<p class="small">There are more than 1000 connections on a server: the longest queries are here.</p>' : ''}
      <div class="table-wrap"><table><thead><tr><th>Id</th><th>User</th>${admin ? '<th>Account</th>' : ''}<th>Database</th><th>From</th><th>State</th><th>Time</th><th>Memory, rows read</th><th>Query</th><th></th></tr></thead><tbody>${
        shown
          .map(
            (t, i) =>
              `<tr><td class="mono small" style="white-space:nowrap">${esc(t.id)}<div class="muted">${esc(where(t))}</div></td><td class="mono small">${esc(t.user)}</td>${admin ? `<td class="small">${esc(t.domain || '')}</td>` : ''}<td class="mono small">${esc(t.database)}</td><td class="mono small" style="white-space:nowrap">${esc(t.client)}</td><td class="small">${esc(t.command)}${t.state ? `<div class="muted">${esc(t.state)}</div>` : ''}</td><td>${esc(time(t.seconds))}</td><td class="small">${t.engine === 'postgres' ? '' : `${esc(size(t.memory))}, ${esc(Number(t.rows).toLocaleString())}`}</td><td class="mono small" style="min-width:260px;max-width:460px;overflow-wrap:anywhere">${esc(t.query)}${t.cut ? `… ${button(t, i, 'text', 'Show all')}` : ''}</td><td>${
                t.system
                  ? '<span class="small muted">system</span>'
                  : `${t.active ? button(t, i, 'query', 'Stop query') : ''} ${button(t, i, 'connection', 'Close connection', 'danger')}`
              }</td></tr>`,
          )
          .join('') || `<tr><td colspan="${admin ? 10 : 9}" class="muted">Nothing runs that fits the filters.</td></tr>`
      }</tbody></table></div><p class="small muted">${shown.length} of ${data.items.length} connections, ${esc(new Date().toLocaleTimeString())}. Values in statements that can hold a password are hidden.</p>`;
    if (focused) [...box.querySelectorAll('[data-dq-key]')].find((b) => b.dataset.dqKey === focused)?.focus();
    box.querySelectorAll('[data-dq]').forEach((b) => {
      const t = shown[Number(b.dataset.i)];
      b.onclick = () => act(b, t, b.dataset.dq).catch((e) => ((b.disabled = false), ui.toast(e.message)));
    });
  };
  const act = async (button, t, what) => {
    if (what === 'text') {
      const r = await ui.api(`${path}?${new URLSearchParams(fields(t))}`);
      ui.openModal(
        'Query',
        `${t.user}, ${t.database || 'no database'}`,
        `<pre class="mono small" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:60vh;overflow:auto">${esc(r.items[0].query)}${r.items[0].cut ? '…' : ''}</pre>`,
        async () => {},
        'Close',
      );
      return;
    }
    const ask =
      what === 'query'
        ? 'Stop this query? The program that started it gets an error. Its connection stays open.'
        : 'Close this connection? A query that runs on it stops, and changes it has not finished are taken back.';
    if (!window.confirm(`${ask}\n\n${t.user}, connection ${t.id}`)) return;
    button.disabled = true;
    try {
      await ui.api(`${path}/stop`, { method: 'POST', body: JSON.stringify({ ...fields(t), action: what }) });
      ui.toast(what === 'query' ? 'Query stopped' : 'Connection closed');
    } finally {
      load();
    }
  };
  // One chain of refreshes; it ends when the page is left, because the box is no longer there then.
  const load = async () => {
    clearTimeout(timer);
    const mine = ++asked;
    try {
      const next = await ui.api(path);
      if (!box.isConnected || mine !== asked) return;
      data = next;
      fillAccounts();
      draw();
    } catch (e) {
      if (!box.isConnected || mine !== asked) return;
      box.innerHTML = `<p class="small" role="alert">${esc(e.message)}</p>`;
    }
    plan();
  };
  const plan = () => {
    clearTimeout(timer);
    if (auto.checked) timer = setTimeout(() => box.isConnected && (document.hidden ? plan() : load()), 5000);
  };
  if (admin) {
    const pick = (id) => {
      account.value = id;
      draw();
    };
    ui.selectSearch('dq-find', 'dq-account', pick);
    account.onchange = draw;
  }
  longer.oninput = active.onchange = draw;
  auto.onchange = plan;
  $('dq-refresh').onclick = load;
  await load();
}
