// Security › WAF, the administrator's part (docs/SECURITY_TOOLS.md): requests ModSecurity blocked or
// flagged, and single rules switched off. Paths and hosts come from visitors, also hostile ones, so
// every value goes through esc().

const api = '/api/server/waf';
const when = (v) => (v ? new Date(v).toLocaleString() : '');
const card = (title, body, intro) =>
  `<div class="card" style="margin-top:14px"><h2>${title}</h2><p class="small muted">${intro}</p>${body}</div>`;
const table = (heads, rows, empty) =>
  `<div class="table-wrap"><table><thead><tr>${heads.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('') || `<tr><td colspan="${heads.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;

export async function wafRules(content, ui) {
  const { esc } = ui;
  const box = document.createElement('div');
  content.append(box);
  const params = new URLSearchParams(location.search);
  const filter = Object.fromEntries(['site', 'ip', 'rule'].map((k) => [k, params.get(k) || '']));
  let data;
  try {
    data = await ui.api(`${api}?${new URLSearchParams(filter)}`);
  } catch (e) {
    box.innerHTML = `<div class="card" role="alert" style="margin-top:14px">The list of blocked requests could not be read: ${esc(e.message)}</div>`;
    return;
  }

  const rule = (r, i) => {
    const text = `<span class="mono">${esc(r.id)}</span> ${esc(r.message || 'No description')}${r.severity ? ` <span class="badge">${esc(r.severity.toLowerCase())}</span>` : ''}`;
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
        ['Time', 'From', 'Request', 'Result', 'Rules'],
        data.hits.map(
          (h, i) =>
            `<tr><td class="small">${esc(when(h.time))}</td><td class="mono small">${esc(h.ip)}</td><td class="small" style="overflow-wrap:anywhere"><strong>${esc(h.host || 'no host name')}</strong><br>${esc(h.method)} ${esc(h.path)}</td><td><span class="badge ${h.blocked ? 'danger' : ''}">${h.blocked ? 'Blocked' : 'Only logged'}</span> <span class="small muted">${esc(h.status || '')}</span></td><td>${rules(h, i)}</td></tr>`,
        ),
        'No request matched a rule.',
      )}`,
      `The newest ${esc(data.max)} requests that matched a rule${data.oldest ? `, looking back to ${esc(when(data.oldest))}` : ''}. Only sites with the WAF switched on are checked. A single match is often only logged; the rule set blocks when enough points add up. When a normal request was blocked, switch off the rule that caused it, for that site only if you can.`,
    ) +
    card(
      'Rules switched off',
      table(
        ['Rule', 'Where', 'Reason', 'By', 'Since', ''],
        data.off.map(
          (o, i) =>
            `<tr><td class="small"><span class="mono">${esc(o.rule)}</span> ${esc(o.message || '')}</td><td class="small">${o.site ? esc(o.site) : '<strong>Whole server</strong>'}</td><td class="small" style="overflow-wrap:anywhere">${esc(o.reason)}</td><td class="small">${esc(o.by)}</td><td class="small">${esc(when(o.at))}</td><td><button class="btn sm" data-waf-on="${i}" aria-label="Switch on rule ${esc(o.rule)}">Switch on</button></td></tr>`,
        ),
        'Every rule is on.',
      ),
      'Updates of the rule set keep this list.',
    );

  box.querySelector('#waf-filter').onsubmit = (e) => {
    e.preventDefault();
    const values = [...new FormData(e.target)].map(([k, v]) => [k, v.trim()]).filter(([, v]) => v);
    history.pushState(null, '', `/waf?${new URLSearchParams(values)}`);
    ui.renderPage();
  };
  box.querySelectorAll('[data-waf-off]').forEach((b) => {
    b.onclick = () => {
      const { site } = data.hits[b.dataset.wafOff];
      const id = Number(b.dataset.rule);
      const where = [{ value: '', label: 'The whole server' }];
      if (site) where.unshift({ value: site, label: `Only ${site}` });
      ui.openModal(
        `Switch off rule ${id}`,
        'Requests are no longer checked with this rule. All other rules stay on. The web server reloads.',
        ui.field('site', 'Where', where[0].value, 'text', false, where) +
          ui.field('reason', 'Reason (optional)', '', 'text', false),
        async (v) => {
          await ui.api(api, { method: 'POST', body: JSON.stringify({ action: 'off', rule: id, ...v }) });
          ui.toast(`Rule ${id} is off`);
          ui.renderSoon(0);
        },
        'Switch off',
      );
    };
  });
  box.querySelectorAll('[data-waf-on]').forEach((b) => {
    b.onclick = async () => {
      const o = data.off[b.dataset.wafOn];
      if (!confirm(`Switch rule ${o.rule} on again for ${o.site || 'the whole server'}? The web server reloads.`))
        return;
      b.disabled = true;
      try {
        await ui.api(api, { method: 'POST', body: JSON.stringify({ action: 'on', rule: o.rule, site: o.site }) });
        ui.toast(`Rule ${o.rule} is on again`);
        ui.renderSoon(0);
      } catch (e) {
        ui.toast(e.message);
        b.disabled = false;
      }
    };
  });
}
