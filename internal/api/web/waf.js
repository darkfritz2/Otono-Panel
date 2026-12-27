// Security › ModSecurity for the administrator (docs/SECURITY_TOOLS.md), in the order admins know:
// the hits list, the rules list with own rules, and the switch of each account. Paths and hosts come
// from visitors, also hostile ones, so every value goes through esc().

const api = '/api/server/waf';
const when = (v) => (v ? new Date(v).toLocaleString() : '');
const card = (title, body, intro) =>
  `<div class="card" style="margin-top:14px"><h2>${title}</h2><p class="small muted">${intro}</p>${body}</div>`;
const table = (heads, rows, empty) =>
  `<div class="table-wrap"><table><thead><tr>${heads.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('') || `<tr><td colspan="${heads.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;

const post = (ui, path, body) => ui.api(path, { method: 'POST', body: JSON.stringify(body) });

export async function modSecurity(content, ui, accounts) {
  const tabs = { hits: ['Hits list', hits], rules: ['Rules list', rules], accounts: ['Accounts', accounts] };
  const asked = new URLSearchParams(location.search).get('tab');
  const tab = Object.hasOwn(tabs, asked || '') ? asked : 'hits';
  content.innerHTML = `${ui.head('ModSecurity', 'The web application firewall: what it blocked, which rules it uses and for whom it is on.')}
    <div class="tabs" role="tablist">${Object.entries(tabs)
      .map(
        ([k, [label]]) =>
          `<button class="tab" role="tab" aria-selected="${k === tab}" data-waf-tab="${k}">${label}</button>`,
      )
      .join('')}</div>`;
  const box = document.createElement('div');
  content.append(box);
  content.querySelectorAll('[data-waf-tab]').forEach((b) => {
    b.onclick = () => ui.navigate(`/waf?tab=${b.dataset.wafTab}`);
  });
  await tabs[tab][1](box, ui);
}

// node: the server of a row in the list of all servers; undefined for the server chosen above.
const at = (path, node) => (node ? `${path}${path.includes('?') ? '&' : '?'}node=${node}` : path);

// switchOff asks where and why, then switches the rule off.
function switchOff(ui, id, site, node) {
  const where = [{ value: '', label: 'The whole server' }];
  if (site) where.unshift({ value: site, label: `Only ${site}` });
  ui.openModal(
    `Switch off rule ${id}`,
    'Requests are no longer checked with this rule. All other rules stay on. The web server reloads.',
    ui.field('site', 'Where', where[0].value, 'text', false, where) +
      ui.field('reason', 'Reason (optional)', '', 'text', false),
    async (v) => {
      await post(ui, at(api, node), { action: 'off', rule: id, ...v });
      ui.toast(`Rule ${id} is off`);
      ui.renderSoon(0);
    },
    'Switch off',
  );
}

async function switchOn(ui, button, rule, site, node) {
  if (!confirm(`Switch rule ${rule} on again for ${site || 'the whole server'}? The web server reloads.`)) return;
  button.disabled = true;
  try {
    await post(ui, at(api, node), { action: 'on', rule, site });
    ui.toast(`Rule ${rule} is on again`);
    ui.renderSoon(0);
  } catch (e) {
    ui.toast(e.message);
    button.disabled = false;
  }
}

async function rules(box, ui) {
  const { esc } = ui;
  const p = new URLSearchParams(location.search);
  const f = Object.fromEntries(['q', 'vendor', 'state', 'page'].map((k) => [k, p.get(k) || '']));
  let data;
  try {
    data = await ui.api(`${api}/rules?${new URLSearchParams(f)}`);
  } catch (e) {
    box.innerHTML = `<div class="card" role="alert">The rules could not be read: ${esc(e.message)}</div>`;
    return;
  }
  const together = data.rules.some((r) => r.server);
  const own = (r) => r.vendor === data.ownVendor;
  const status = (r) =>
    r.off
      ? '<span class="badge warn">off</span>'
      : r.removed
        ? '<span class="badge warn" title="SecRuleRemoveById in a config file takes this rule out">off in a config file</span>'
        : `<span class="badge ok">on</span>${r.offSites.length ? `<div class="small muted" style="overflow-wrap:anywhere">off for ${r.offSites.map(esc).join(', ')}</div>` : ''}`;
  const options = (list, value) =>
    list.map(([v, l]) => `<option value="${esc(v)}" ${v === value ? 'selected' : ''}>${esc(l)}</option>`).join('');
  const button = (what, i, label, id, kind = '') =>
    `<button class="btn sm ${kind}" data-waf-${what}="${i}" aria-label="${label} rule ${esc(id)}">${label}</button>`;
  box.innerHTML =
    (data.software ? `<div class="alert">${esc(data.software)}</div>` : '') +
    card(
      'Rules list',
      `${data.note ? `<div class="alert">${esc(data.note)}</div>` : ''}<form id="waf-rules" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px"><input name="q" type="search" value="${esc(f.q)}" placeholder="Rule number or text" aria-label="Rule number or text"><select name="vendor" aria-label="Vendor" style="width:auto">${options([['', 'All vendors'], ...data.vendors.map((v) => [v, v])], f.vendor)}</select><select name="state" aria-label="State" style="width:auto">${options(
        [
          ['', 'On and off'],
          ['on', 'On'],
          ['off', 'Switched off'],
        ],
        f.state,
      )}</select><button class="btn">Show</button><button type="button" class="btn primary" id="waf-add" ${data.nextOwn ? '' : 'disabled title="Choose one server above to add a rule"'}>Add rule</button></form>${table(
        ['Rule', ...(together ? ['Server'] : []), 'Message', 'Vendor', 'Severity', 'Status', 'Actions'],
        data.rules.map(
          (r, i) =>
            `<tr><td class="mono small" style="white-space:nowrap">${esc(r.id)}</td>${together ? `<td class="small">${esc(r.server)}</td>` : ''}<td class="small" style="overflow-wrap:anywhere">${esc(r.message)}</td><td class="small">${esc(r.vendor)}<div class="muted" style="overflow-wrap:anywhere">${esc(r.file)}</div></td><td class="small">${esc(r.severity.toLowerCase())}</td><td>${status(r)}</td><td><div style="display:flex;gap:4px;flex-wrap:wrap">${button('view', i, own(r) ? 'Edit' : 'View', r.id)}${own(r) ? button('copy', i, 'Copy', r.id) + button('delete', i, 'Delete', r.id, 'danger') : ''}${r.locked ? `<span class="small muted" title="${esc(r.locked)}">always on</span>` : r.off ? button('switch-on', i, 'Switch on', r.id) : r.removed ? '' : button('switch-off', i, 'Switch off', r.id)}</div></td></tr>`,
        ),
        'No rule matches.',
      )}<div style="display:flex;gap:8px;align-items:center;margin-top:10px"><button class="btn sm" id="waf-prev" ${data.page > 1 ? '' : 'disabled'}>Previous</button><span class="small muted">Page ${data.page} of ${data.pages}, ${data.total} rules</span><button class="btn sm" id="waf-next" ${data.page < data.pages ? '' : 'disabled'}>Next</button></div>`,
      'Every rule the web server loads, read from the installed rule files, so this list follows each update. Rules of a vendor can be switched off or copied; your own can be changed. A change is checked and loaded at once, there is no separate restart.',
    );

  const go = (more) => {
    const values = Object.entries({ ...f, page: '', ...more }).filter(([, v]) => v);
    ui.navigate(`/waf?${new URLSearchParams([['tab', 'rules'], ...values])}`);
  };
  const byId = (id) => document.getElementById(id);
  // edit opens the text of an own rule; old = 0 for a new one.
  const edit = (text, old, node) => {
    ui.openModal(
      old ? `Edit rule ${old}` : 'Add a rule',
      'One SecRule or SecAction, with its chain. It is checked by the web server before it counts, on every site whose firewall is on. The number (id) is from 1 to 89999.',
      ui.field('text', 'Rule', text, 'textarea'),
      async (v) => {
        const r = await post(ui, at(`${api}/rules`, node), { action: 'save', old, text: v.text });
        ui.toast(`Rule ${r.rule} is in use`);
        ui.renderSoon(0);
      },
    );
    const area = document.querySelector('#modal-form textarea');
    area.rows = 10;
    area.classList.add('mono');
    area.spellcheck = false;
  };
  const load = async (b, i, then) => {
    b.disabled = true;
    try {
      then(await ui.api(at(`${api}/rules?${new URLSearchParams({ id: data.rules[i].id })}`, data.rules[i].node)));
    } catch (e) {
      ui.toast(e.message);
    }
    b.disabled = false;
  };
  const copy = (r, node) => edit(r.rule.text.replace(/\bid:\s*'?\d+'?/, `id:${r.nextOwn}`), 0, node);

  byId('waf-rules').onsubmit = (e) => {
    e.preventDefault();
    go(Object.fromEntries([...new FormData(e.target)].map(([k, v]) => [k, v.trim()])));
  };
  byId('waf-prev').onclick = () => go({ page: String(data.page - 1) });
  byId('waf-next').onclick = () => go({ page: String(data.page + 1) });
  byId('waf-add').onclick = () =>
    edit(
      `SecRule REQUEST_URI "@beginsWith /example" \\\n    "id:${data.nextOwn},phase:1,t:none,deny,status:403,log,msg:'What this rule stops'"`,
      0,
    );
  const each = (what, fn) =>
    box.querySelectorAll(`[data-waf-${what}]`).forEach((b) => {
      const i = b.getAttribute(`data-waf-${what}`);
      b.onclick = () => fn(b, i, data.rules[i]);
    });
  each('view', (b, i, row) =>
    load(b, i, (r) => {
      if (own(row)) return edit(r.rule.text, row.id, row.node);
      ui.openModal(
        `Rule ${row.id}`,
        r.rule.file,
        `<pre class="mono small" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:50vh;overflow:auto">${esc(r.rule.text)}</pre>`,
        async () => copy(r, row.node),
        'Copy to an own rule',
      );
    }),
  );
  each('copy', (b, i, row) => load(b, i, (r) => copy(r, row.node)));
  each('switch-off', (b, i, row) => switchOff(ui, row.id, '', row.node));
  each('switch-on', (b, i, row) => switchOn(ui, b, row.id, '', row.node));
  each('delete', async (b, i, row) => {
    if (!confirm(`Delete your rule ${row.id}? The web server reloads.`)) return;
    b.disabled = true;
    try {
      await post(ui, at(`${api}/rules`, row.node), { action: 'delete', old: row.id });
      ui.toast(`Rule ${row.id} is deleted`);
      ui.renderSoon(0);
    } catch (e) {
      ui.toast(e.message);
      b.disabled = false;
    }
  });
}

async function hits(box, ui) {
  const { esc } = ui;
  const params = new URLSearchParams(location.search);
  const filter = Object.fromEntries(['site', 'ip', 'rule'].map((k) => [k, params.get(k) || '']));
  let data;
  try {
    data = await ui.api(`${api}?${new URLSearchParams(filter)}`);
  } catch (e) {
    box.innerHTML = `<div class="card" role="alert" style="margin-top:14px">The list of blocked requests could not be read: ${esc(e.message)}</div>`;
    return;
  }

  const together = [...data.hits, ...data.off].some((r) => r.server);
  const rule = (r, i) => {
    const text = `<a class="mono" href="/waf?tab=rules&q=${esc(r.id)}">${esc(r.id)}</a> ${esc(r.message || 'No description')}${r.severity ? ` <span class="badge">${esc(r.severity.toLowerCase())}</span>` : ''}`;
    if (r.locked) return `<div class="small muted" title="${esc(r.locked)}">${text}</div>`;
    const off = { server: 'now off for the whole server', site: 'now off for this site' }[r.off];
    return `<div class="small" style="margin-bottom:4px">${text} ${off ? `<span class="muted">(${off})</span>` : `<button class="btn sm" data-waf-off="${i}" data-rule="${esc(r.id)}" aria-label="Switch off rule ${esc(r.id)}">Switch off</button>`}</div>`;
  };
  // The rules that caused it first, then those that only add up the points.
  const rules = (h, i) =>
    [...h.rules.filter((r) => !r.locked), ...h.rules.filter((r) => r.locked)].map((r) => rule(r, i)).join('');
  const input = (name, label) =>
    `<input name="${name}" aria-label="${label}" placeholder="${label}" value="${esc(filter[name])}"${name === 'rule' ? ' inputmode="numeric" pattern="[0-9]*"' : ''}>`;

  box.innerHTML =
    card(
      'Blocked and flagged requests',
      `${data.note ? `<div class="alert">${esc(data.note)}</div>` : ''}<form id="waf-filter" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">${input('site', 'Site')}${input('ip', 'Address')}${input('rule', 'Rule number')}<button class="btn">Show</button></form>${table(
        ['Time', ...(together ? ['Server'] : []), 'From', 'Request', 'Result', 'Rules'],
        data.hits.map(
          (h, i) =>
            `<tr><td class="small">${esc(when(h.time))}</td>${together ? `<td class="small">${esc(h.server)}</td>` : ''}<td class="mono small">${esc(h.ip)}</td><td class="small" style="overflow-wrap:anywhere"><strong>${esc(h.host || 'no host name')}</strong><br>${esc(h.method)} ${esc(h.path)}</td><td><span class="badge ${h.blocked ? 'danger' : ''}">${h.blocked ? 'Blocked' : 'Only logged'}</span> <span class="small muted">${esc(h.status || '')}</span></td><td>${rules(h, i)}</td></tr>`,
        ),
        'No request matched a rule.',
      )}`,
      `The newest ${esc(data.max)} requests that matched a rule${data.oldest ? `, looking back to ${esc(when(data.oldest))}` : ''}. Only sites with the WAF switched on are checked. A single match is often only logged; the rule set blocks when enough points add up. When a normal request was blocked, switch off the rule that caused it, for that site only if you can.`,
    ) +
    card(
      'Rules switched off',
      table(
        ['Rule', ...(together ? ['Server'] : []), 'Where', 'Reason', 'By', 'Since', ''],
        data.off.map(
          (o, i) =>
            `<tr><td class="small"><a class="mono" href="/waf?tab=rules&q=${esc(o.rule)}">${esc(o.rule)}</a> ${esc(o.message || '')}</td>${together ? `<td class="small">${esc(o.server)}</td>` : ''}<td class="small">${o.site ? esc(o.site) : '<strong data-i18n>Whole server</strong>'}</td><td class="small" style="overflow-wrap:anywhere" data-i18n>${esc(o.reason)}</td><td class="small">${esc(o.by)}</td><td class="small">${esc(when(o.at))}</td><td><button class="btn sm" data-waf-on="${i}" aria-label="Switch on rule ${esc(o.rule)}">Switch on</button></td></tr>`,
        ),
        'Every rule is on.',
      ),
      'Updates of the rule set keep this list.',
    );

  box.querySelector('#waf-filter').onsubmit = (e) => {
    e.preventDefault();
    const values = [...new FormData(e.target)].map(([k, v]) => [k, v.trim()]).filter(([, v]) => v);
    ui.navigate(`/waf?${new URLSearchParams(values)}`);
  };
  box.querySelectorAll('[data-waf-off]').forEach((b) => {
    const h = data.hits[b.dataset.wafOff];
    b.onclick = () => switchOff(ui, Number(b.dataset.rule), h.site, h.node);
  });
  box.querySelectorAll('[data-waf-on]').forEach((b) => {
    const o = data.off[b.dataset.wafOn];
    b.onclick = () => switchOn(ui, b, o.rule, o.site, o.node);
  });
}
