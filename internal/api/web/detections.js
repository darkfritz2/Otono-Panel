// Security › Detections (docs/DETECTIONS.md): site states, findings and the administrator's
// reactions. Every value from the server goes through ui.esc(); reactions are confirmed first
// and never run on their own.

import { fileCode } from './malware-scan.js';

const checkLabels = {
  processes: 'Processes',
  mail: 'Outgoing mail',
  weblog: 'Access logs',
  database: 'Databases',
  files: 'Files',
  cloak: 'Cloaking',
};
const actionLabels = {
  kill: 'Kill process',
  quarantine: 'Quarantine file',
  restore: 'Restore file',
  'block-ip': 'Block IP',
  'hold-mail': 'Hold queued mail',
  'release-mail': 'Release held mail',
  'disable-admin': 'Disable admin',
  'restore-admin': 'Restore admin',
  'trust-baseline': 'Trust plugin as clean',
};
// What each reaction does, shown before it runs.
const actionConfirm = {
  kill: 'Kill this process now (SIGKILL)? Only if it is still the same process.',
  quarantine: 'Move this file to the quarantine, outside the account? It can be restored from here.',
  restore: 'Move the quarantined file back to where it was?',
  'hold-mail':
    "Put the account's queued messages on hold (by sender domain)? New mail is not stopped. Release them from here or the mail queue.",
  'release-mail': "Release the account's held messages?",
  'disable-admin':
    'Remove every role of this WordPress user and end its sessions? The old roles are saved and can be restored.',
  'restore-admin': 'Give this WordPress user back the roles it had before it was disabled?',
  'trust-baseline':
    "Take the plugin's files as they are now as its clean baseline? Every open finding of this plugin folder is resolved; only do this once you know the files (or the update) are genuine.",
};
const sevClass = { critical: 'danger', warning: 'warn', info: 'ok' };
const stateClass = { compromised: 'danger', suspicious: 'warn', clean: 'ok' };
const kinds = {
  '': 'All kinds',
  process: 'Processes',
  mail: 'Mail',
  weblog: 'Access logs',
  db: 'Databases',
  file: 'Files',
  malware: 'Malware',
  cloak: 'Cloaking',
};

export async function detections(content, ui) {
  const { esc } = ui;
  const params = new URLSearchParams(location.search);
  const status = params.get('status') || 'open';
  const kind = params.get('kind') || '';
  const q = new URLSearchParams({ status });
  if (kind) q.set('kind', kind);
  const d = await ui.api(`/api/security/detections?${q}`);
  const when = (v) => (v ? new Date(v).toLocaleString() : '');
  const sev = (s) => `<span class="badge ${sevClass[s] || 'warn'}">${esc(s)}</span>`;
  const option = (value, label, current) =>
    `<option value="${esc(value)}" ${value === current ? 'selected' : ''}>${esc(label)}</option>`;

  const flagged = d.sites.filter((s) => s.state !== 'clean');
  const counts = { compromised: 0, suspicious: 0, clean: 0 };
  d.sites.forEach((s) => counts[s.state]++);

  const runsByCheck = {};
  d.runs.forEach((r) => (runsByCheck[r.check] ||= []).push(r));
  const runRows = Object.keys(checkLabels)
    .map((c) => {
      const busy = d.running.includes(c);
      return (runsByCheck[c] || [{}])
        .map((r, i) => {
          const last = busy ? 'running' : when(r.finishedAt) || (r.startedAt ? 'running' : 'never');
          const button = i
            ? ''
            : `<button class="btn sm" data-run="${esc(c)}" ${busy ? 'disabled' : ''}>Run now</button>`;
          return `<tr><td>${i ? '' : esc(checkLabels[c])}</td><td>${esc(r.node || '')}</td><td>${esc(last)}</td><td class="small" style="color:var(--danger)" data-i18n>${esc(r.error || '')}</td><td>${button}</td></tr>`;
        })
        .join('');
    })
    .join('');

  const actionsOf = (f) =>
    f.actions
      .map((a) => {
        const danger = a === 'kill' || a === 'quarantine' || a === 'disable-admin' ? ' danger' : '';
        return `<button class="btn sm${danger}" data-act="${esc(a)}" data-id="${esc(String(f.id))}">${esc(actionLabels[a] || a)}</button>`;
      })
      .join(' ');
  const statusButtons = (f) => {
    const id = esc(String(f.id));
    return f.status === 'open'
      ? `<button class="btn sm" data-st="ignored" data-id="${id}">Ignore</button> <button class="btn sm" data-st="false_positive" data-id="${id}">False positive</button> <button class="btn sm" data-st="resolved" data-id="${id}">Resolved</button>`
      : `<button class="btn sm" data-st="open" data-id="${id}">Reopen</button>`;
  };

  const siteRows =
    flagged
      .map(
        (s) =>
          `<tr><td>${esc(s.domain)}</td><td>${esc(s.account)}</td><td><span class="badge ${stateClass[s.state]}">${esc(s.state)}</span></td><td>${esc(String(s.critical))}</td><td>${esc(String(s.warning))}</td></tr>`,
      )
      .join('') || '<tr><td colspan="5" class="muted">Every site is clean.</td></tr>';
  const findingRows =
    d.findings
      .map(
        (f) =>
          `<tr><td>${sev(f.severity)}</td><td><a href="#" data-info="${esc(String(f.id))}">${esc(f.title)}</a><div class="small muted" data-i18n>${esc(f.kind)} · ${esc(f.rule)} · seen ${esc(String(f.seenCount))}×</div></td><td>${esc(f.account || '-')}${f.domain ? `<div class="small muted">${esc(f.domain)}</div>` : ''}</td><td class="small">${esc(when(f.lastSeen))}</td><td data-i18n>${esc(f.status)}${f.note ? `<div class="small muted" data-no-i18n>${esc(f.note)}</div>` : ''}</td><td style="white-space:nowrap">${actionsOf(f)} ${statusButtons(f)}</td></tr>`,
      )
      .join('') || '<tr><td colspan="6" class="muted">No findings.</td></tr>';

  content.innerHTML =
    ui.head(
      'Detections',
      'Signs that a site or account was compromised: processes, outgoing mail, access logs, databases, files and (optional) cloaking. Nothing is changed automatically: every reaction is yours.',
    ) +
    `<div class="grid cols-3">
      <div class="card"><h2>${esc(String(counts.compromised))}</h2><p class="small">sites compromised (open critical finding)</p></div>
      <div class="card"><h2>${esc(String(counts.suspicious))}</h2><p class="small">sites suspicious (open warning)</p></div>
      <div class="card"><h2>${esc(String(counts.clean))}</h2><p class="small">sites clean</p></div>
    </div>
    <div class="card" style="margin-top:14px"><h2>Sites that need a look</h2><div class="table-wrap"><table><thead><tr><th>Site</th><th>Account</th><th>State</th><th>Critical</th><th>Warnings</th></tr></thead><tbody>${siteRows}</tbody></table></div></div>
    <div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><h2>Findings</h2><div style="display:flex;gap:8px">
      <select id="det-status">${option('open', 'Open', status)}${option('all', 'All', status)}${option('ignored', 'Ignored', status)}${option('false_positive', 'False positive', status)}${option('resolved', 'Resolved', status)}</select>
      <select id="det-kind">${Object.entries(kinds)
        .map(([k, l]) => option(k, l, kind))
        .join('')}</select></div></div>
      <div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Account / site</th><th>Last seen</th><th>Status</th><th></th></tr></thead><tbody>${findingRows}</tbody></table></div></div>
    <div class="card" style="margin-top:14px"><h2>Checks</h2><p class="small muted">Processes every 5 minutes, mail and access logs every hour, databases and files daily between 02:00 and 06:00 UTC. Malware scans have their own schedule on the Malware scanner page.</p>
      <div class="table-wrap"><table><thead><tr><th>Check</th><th>Server</th><th>Last run</th><th>Error</th><th></th></tr></thead><tbody>${runRows}</tbody></table></div>
      <label class="small"><input type="checkbox" id="det-cloak" ${d.cloak ? 'checked' : ''}> Cloaking check: once a day, fetch every site's home page as a browser and as Googlebot (from this server) and compare. It runs the site's own code, as any visit does.</label></div>`;

  const reload = () => {
    const p = new URLSearchParams({ status: document.getElementById('det-status').value });
    const k = document.getElementById('det-kind').value;
    if (k) p.set('kind', k);
    history.replaceState(null, '', `/detections?${p}`);
    ui.renderPage();
  };
  document.getElementById('det-status').onchange = reload;
  document.getElementById('det-kind').onchange = reload;
  document.getElementById('det-cloak').onchange = async (e) => {
    try {
      await ui.api('/api/security/detections/settings', {
        method: 'PUT',
        body: JSON.stringify({ cloak: e.target.checked }),
      });
      ui.toast(e.target.checked ? 'Cloaking check on' : 'Cloaking check off');
    } catch (err) {
      ui.toast(err.message);
    }
  };
  content.querySelectorAll('[data-run]').forEach((b) => {
    b.onclick = async () => {
      b.disabled = true;
      try {
        await ui.api('/api/security/detections/run', {
          method: 'POST',
          body: JSON.stringify({ check: b.dataset.run }),
        });
        ui.toast('Check started; reload the page in a while');
      } catch (err) {
        ui.toast(err.message);
        b.disabled = false;
      }
    };
  });
  const byId = Object.fromEntries(d.findings.map((f) => [String(f.id), f]));
  content.querySelectorAll('[data-st]').forEach((b) => {
    b.onclick = async () => {
      const note = b.dataset.st === 'open' ? '' : prompt('Note (optional)') || '';
      try {
        await ui.api(`/api/security/detections/${b.dataset.id}/status`, {
          method: 'POST',
          body: JSON.stringify({ status: b.dataset.st, note }),
        });
        ui.renderPage();
      } catch (err) {
        ui.toast(err.message);
      }
    };
  });
  const act = async (id, action, ip = '') => {
    await ui.api(`/api/security/detections/${id}/action`, { method: 'POST', body: JSON.stringify({ action, ip }) });
    ui.toast('Done');
    ui.renderPage();
  };
  content.querySelectorAll('[data-act]').forEach((b) => {
    b.onclick = async () => {
      const f = byId[b.dataset.id];
      const action = b.dataset.act;
      if (action === 'block-ip') {
        const top = f.details.topIPs || {};
        const ips = [...new Set([f.details.ip, ...Object.keys(top)].filter(Boolean))];
        ui.openModal(
          'Block an address',
          `Adds it to the IP blocker of account ${f.account} (undo on Security › IP blocker).`,
          `<div class="field"><label>Address</label><select name="ip">${ips
            .map(
              (ip) =>
                `<option value="${esc(ip)}">${esc(ip)}${top[ip] ? ` (${esc(String(top[ip]))} attempts)` : ''}</option>`,
            )
            .join('')}</select></div>`,
          (v) => act(f.id, action, v.ip),
          'Block',
        );
        return;
      }
      if (!confirm(actionConfirm[action])) return;
      b.disabled = true;
      try {
        await act(f.id, action);
      } catch (err) {
        ui.toast(err.message);
        b.disabled = false;
      }
    };
  });
  content.querySelectorAll('[data-info]').forEach((a) => {
    a.onclick = async (e) => {
      e.preventDefault();
      try {
        const r = await ui.api(`/api/security/detections/${a.dataset.info}`);
        const f = r.finding;
        const val = (v) => (typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v));
        const details = Object.entries(f.details)
          .map(
            ([k, v]) =>
              `<tr><td class="small">${esc(k)}</td><td class="mono small" style="word-break:break-all">${esc(val(v))}</td></tr>`,
          )
          .join('');
        const events = r.events
          .map(
            (ev) =>
              `<tr><td class="small">${esc(when(ev.createdAt))}</td><td data-i18n>${esc(ev.action)}${ev.ok ? '' : ' (failed)'}${ev.undoneAt ? ' (undone)' : ''}</td><td>${esc(ev.actor)}</td><td class="mono small" style="word-break:break-all">${esc(val(ev.result))}</td></tr>`,
          )
          .join('');
        const code =
          (f.details.pathB64 || f.details.path) && ['file', 'malware'].includes(f.kind) ? await fileCode(ui, f.id) : '';
        // openModal escapes the title and subtitle itself.
        ui.openModal(
          f.title,
          `${f.kind} · ${f.rule} · first seen ${when(f.firstSeen)} · last seen ${when(f.lastSeen)}`,
          `<div class="table-wrap"><table><tbody>${details || '<tr><td class="muted" data-i18n>No details.</td></tr>'}</tbody></table></div>${code}<h3 style="margin-top:12px">History</h3><div class="table-wrap"><table><tbody>${events || '<tr><td class="muted" data-i18n>Nothing done yet.</td></tr>'}</tbody></table></div>`,
          async () => {},
          'Close',
        );
      } catch (err) {
        ui.toast(err.message);
      }
    };
  });
}
