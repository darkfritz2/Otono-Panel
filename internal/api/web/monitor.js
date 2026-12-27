// Monitor (docs/MONITOR.md): the PHP tracer, the checks' results with the issues they show,
// and the approval queue. Loaded by pages-extra.js on first use. Every value is escaped.

const j = (body) => ({ method: 'POST', body: JSON.stringify(body) });
const num = (v) => Number(v || 0).toLocaleString();
const ms = (v) => (Number(v) >= 1000 ? `${(Number(v) / 1000).toFixed(1)} s` : `${num(Math.round(Number(v || 0)))} ms`);
const size = (b) => {
  const n = Number(b || 0);
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(1)} GB`;
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  return `${Math.ceil(n / 1024)} KB`;
};
const when = (v) => (v ? new Date(v).toLocaleString() : '');
const sevClass = { critical: 'danger', warning: 'warn', info: '' };

// table: column names and the empty text are escaped here; render(item) escapes its own values.
const table = (esc, cols, list, render, empty) =>
  `<div class="table-wrap"><table><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${list.map(render).join('') || `<tr><td colspan="${cols.length}" class="muted">${esc(empty)}</td></tr>`}</tbody></table></div>`;
// card: title, body and actions are markup from the caller.
const card = (title, body, actions = '') =>
  `<div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><h2>${title}</h2><div>${actions}</div></div>${body}</div>`;
// bar: a share of the largest value, for the breakdowns (numbers only).
const bar = (value, max) =>
  `<div class="mon-bar"><span style="width:${max > 0 ? Math.max(2, Math.round((Number(value) * 100) / max)) : 0}%"></span></div>`;

const TABS = [
  ['overview', 'Overview'],
  ['tracer', 'PHP tracer'],
  ['sites', 'Sites'],
  ['database', 'Database'],
  ['errors', 'PHP errors'],
  ['cron', 'Cron'],
  ['bots', 'Bots'],
  ['disk', 'Disk'],
  ['approvals', 'Approvals'],
];

export async function monitor(content, ui) {
  const { esc } = ui;
  const params = new URLSearchParams(location.search);
  const tab = TABS.some(([k]) => k === params.get('tab')) ? params.get('tab') : 'overview';
  const data = await ui.api('/api/monitoring/monitor');
  const pending = data.approvals.filter((a) => a.status === 'pending').length;
  content.innerHTML = ui.head(
    'Monitor',
    'Finds the scripts, queries, sites and bots that load the server or fail, and proposes fixes for you to approve.',
    `<button class="btn" id="mon-refresh">Check now</button>`,
  );
  content.innerHTML += `<div class="tabs" role="tablist">${TABS.map(([k, l]) => `<button class="tab" role="tab" aria-selected="${k === tab}" data-mon-tab="${k}">${esc(l)}${k === 'approvals' && pending ? ` <span class="badge warn">${esc(pending)}</span>` : ''}</button>`).join('')}</div><div id="mon-body"></div>`;
  content.querySelectorAll('[data-mon-tab]').forEach((b) => {
    b.onclick = () => go(ui, b.dataset.monTab === 'overview' ? '/monitor' : `/monitor?tab=${b.dataset.monTab}`);
  });
  document.getElementById('mon-refresh').onclick = async (e) => {
    e.target.disabled = true;
    e.target.textContent = 'Checking…';
    try {
      await ui.api('/api/monitoring/monitor/refresh', { method: 'POST' });
      ui.toast('Checks finished');
    } catch (e) {
      ui.toast(e.message);
    } finally {
      ui.renderPage();
    }
  };
  const body = document.getElementById('mon-body');
  const pages = { overview, tracer, sites, database, errors, cron, bots, disk, approvals };
  return pages[tab]({ ui, esc, data, body, params });
}

// go: another view of this page.
function go(ui, url) {
  history.pushState(null, '', url);
  ui.renderPage();
}

// action runs one monitor action and redraws the page.
async function action(ui, name, params, done) {
  try {
    await ui.api('/api/monitoring/monitor/action', j({ action: name, params }));
    ui.toast(done);
  } catch (e) {
    ui.toast(e.message);
  } finally {
    ui.renderPage();
  }
}

const nodeData = (data, kind) =>
  Object.entries(data.nodes || {})
    .map(([node, k]) => [node, k[kind]])
    .filter(([, v]) => v);

const checked = (esc, data, kind) =>
  data.updated?.[kind]
    ? `<p class="small muted" style="margin-top:12px">Checked ${esc(when(data.updated[kind]))}.</p>`
    : '';

// ---- Overview ----------------------------------------------------------------------------
function overview({ esc, data, body }) {
  const count = (s) => data.issues.filter((i) => i.severity === s).length;
  const scoreClass = data.score >= 85 ? 'ok' : data.score >= 60 ? 'warn' : 'danger';
  const slow = data.sites.filter((s) => s.probe && s.probe.ttfbMs > 1200).length;
  const down = data.sites.filter((s) => s.probe && (s.probe.status === 0 || s.probe.status >= 500)).length;
  body.innerHTML = `<div class="grid cols-4" style="margin-top:14px">
    <div class="card kpi"><div class="label">Health</div><div class="value"><span class="badge ${scoreClass} mon-score">${esc(data.score)}</span></div><div class="sub">100 means nothing found</div></div>
    <div class="card kpi"><div class="label">Problems</div><div class="value">${esc(count('critical'))}</div><div class="sub">${esc(count('warning'))} warnings · ${esc(count('info'))} notes</div></div>
    <div class="card kpi"><div class="label">Sites</div><div class="value">${esc(data.sites.length)}</div><div class="sub">${esc(down)} failing · ${esc(slow)} slow</div></div>
    <div class="card kpi"><div class="label">Waiting for you</div><div class="value">${esc(data.approvals.filter((a) => a.status === 'pending').length)}</div><div class="sub">proposed actions</div></div>
  </div>`;
  body.innerHTML += card(
    'What needs attention',
    table(
      esc,
      ['Severity', 'Area', 'Problem', 'Detail'],
      data.issues,
      (i) =>
        `<tr><td><span class="badge ${sevClass[i.severity] || ''}">${esc(i.severity)}</span></td><td>${esc(i.area)}</td><td><strong data-i18n>${esc(i.title)}</strong></td><td class="small muted" data-i18n>${esc(i.detail)}</td></tr>`,
      Object.keys(data.updated || {}).length ? 'Nothing found.' : 'No check has run yet: click Check now.',
    ),
  );
}

// ---- PHP tracer --------------------------------------------------------------------------
async function tracer({ ui, esc, body, params }) {
  const [list, status] = await Promise.all([
    ui.api('/api/monitoring/trace'),
    ui.api('/api/monitoring/trace/status').catch(() => ({ nodes: [] })),
  ]);
  const siteId = Number(params.get('site') || list.traces[0]?.siteId || 0);
  const excimer = status.nodes.flatMap((n) =>
    (n.versions || []).map((v) => ({ ...v, nodeId: n.nodeId, node: n.node })),
  );
  const opts = list.sites
    .map(
      (s) =>
        `<option value="${esc(s.id)}" ${s.id === siteId ? 'selected' : ''}>${esc(s.domain)} (${esc(s.account)}, PHP ${esc(s.php)})</option>`,
    )
    .join('');
  body.innerHTML = card(
    'Trace a site',
    `<p class="small muted">Light: each request's script, time, CPU and memory. On PHP-FPM the pool logs them and nothing runs inside the site; its slow log also records the stack of every request past the threshold. On LiteSpeed a small file the panel prepends records them, as the account user. Deep: adds a sampling profiler (Excimer) that shows where slow requests spend their time: database, external calls, files, plugins, functions. A trace ends by itself. No query strings, form data, cookies or SQL text are recorded.</p>
    <div class="grid cols-4" style="align-items:end">
      <label class="small">Site <input id="tr-q" placeholder="Search" style="margin-bottom:4px"><select id="tr-site">${opts}</select></label>
      <label class="small">Mode <select id="tr-mode"><option value="log">Light (log)</option><option value="deep">Deep (profiler)</option></select></label>
      <label class="small">Hours <input id="tr-hours" type="number" min="1" max="168" value="24"></label>
      <label class="small">Slow from (ms) <input id="tr-th" type="number" min="100" max="60000" value="1000"></label>
    </div>
    <div style="margin-top:10px"><button class="btn primary" id="tr-start">Start trace</button></div>`,
  );
  body.innerHTML += card(
    'Running traces',
    table(
      esc,
      ['Site', 'Mode', 'Requests', 'Errors', 'Slow', 'Ends', ''],
      list.traces,
      (t) =>
        `<tr><td><a href="/monitor?tab=tracer&site=${esc(t.siteId)}" data-tr-open="${esc(t.siteId)}">${esc(t.domain)}</a></td><td data-i18n>${esc(t.mode === 'deep' ? 'deep' : 'light')}</td><td>${esc(num(t.requests))}</td><td>${esc(num(t.errors))}</td><td>${esc(num(t.slow))}</td><td class="small">${esc(when(t.until))}</td><td><button class="btn sm" data-tr-stop="${esc(t.siteId)}">Stop</button></td></tr>`,
      'No site is traced.',
    ),
  );
  if (excimer.length)
    body.innerHTML += card(
      'Profiler (Excimer) per PHP version',
      table(
        esc,
        ['Server', 'PHP', 'Build', 'Profiler', ''],
        excimer,
        (v) =>
          `<tr><td>${esc(v.node)}</td><td>${esc(v.version)}</td><td>${esc(v.handler === 'lsphp' ? 'lsphp (LiteSpeed)' : 'PHP-FPM')}</td><td>${v.excimer ? '<span class="badge ok">ready</span>' : '<span class="badge">not installed</span>'}</td><td>${!v.excimer && v.installable ? `<button class="btn sm" data-tr-install="${esc(v.version)}" data-handler="${esc(v.handler)}" data-source="${v.install === 'source' ? '1' : ''}" data-node="${esc(v.nodeId)}">${v.install === 'source' ? 'Build and install' : 'Install'}</button>` : ''}</td></tr>`,
        '',
      ),
    );
  body.innerHTML += '<div id="tr-site-body"></div>';
  ui.selectSearch('tr-q', 'tr-site', (v) => (document.getElementById('tr-site').value = v));
  document.getElementById('tr-start').onclick = async () => {
    const id = Number(document.getElementById('tr-site').value);
    const started = await ui
      .api(
        '/api/monitoring/trace',
        j({
          siteId: id,
          mode: document.getElementById('tr-mode').value,
          hours: Number(document.getElementById('tr-hours').value),
          thresholdMs: Number(document.getElementById('tr-th').value),
        }),
      )
      .catch((e) => ui.toast(e.message));
    if (!started) return;
    ui.toast(started.warning ? `Trace started. ${started.warning}` : 'Trace started');
    go(ui, `/monitor?tab=tracer&site=${id}`);
  };
  body.querySelectorAll('[data-tr-open]').forEach((a) => {
    a.onclick = (e) => {
      e.preventDefault();
      go(ui, `/monitor?tab=tracer&site=${Number(a.dataset.trOpen)}`);
    };
  });
  body.querySelectorAll('[data-tr-stop]').forEach((b) => {
    b.onclick = async () => {
      try {
        await ui.api('/api/monitoring/trace', j({ siteId: Number(b.dataset.trStop), mode: 'off' }));
        ui.toast('Trace stopped');
      } catch (e) {
        ui.toast(e.message);
      } finally {
        ui.renderPage();
      }
    };
  });
  body.querySelectorAll('[data-tr-install]').forEach((b) => {
    b.onclick = async () => {
      const lsphp = b.dataset.handler === 'lsphp';
      const how = b.dataset.source
        ? '\n\nThis build has no package: the panel installs its development files, downloads Excimer from PECL (checked against a pinned checksum) and builds it. That takes a few minutes.'
        : '';
      const restart = lsphp ? 'LiteSpeed restarts gracefully.' : 'Its PHP-FPM services restart.';
      if (!confirm(`Install Excimer for ${lsphp ? 'lsphp' : 'PHP'} ${b.dataset.trInstall}?${how}\n\n${restart}`))
        return;
      b.disabled = true;
      b.textContent = 'Installing…';
      try {
        await ui.api(
          '/api/monitoring/trace/install',
          j({ nodeId: Number(b.dataset.node), version: b.dataset.trInstall, handler: b.dataset.handler }),
        );
        ui.toast('Installed');
      } catch (e) {
        ui.toast(e.message);
      } finally {
        ui.renderPage();
      }
    };
  });
  if (siteId) await traceSite(ui, esc, siteId, document.getElementById('tr-site-body'), params);
}

async function traceSite(ui, esc, siteId, el, params) {
  const hours = [6, 24, 72, 168, 336].includes(Number(params.get('hours'))) ? Number(params.get('hours')) : 24;
  const d = await ui.api(`/api/monitoring/trace/${siteId}?hours=${hours}`);
  const totals = d.hourly.reduce(
    (a, h) => ({ r: a.r + h.requests, e: a.e + h.errors, s: a.s + h.slow, t: a.t + h.totalMs }),
    { r: 0, e: 0, s: 0, t: 0 },
  );
  const maxH = Math.max(1, ...d.hourly.map((h) => h.totalMs));
  const chart = d.hourly.length
    ? `<div class="mon-spark" title="Time spent in PHP per hour">${d.hourly.map((h) => `<span style="height:${Math.max(3, Math.round((h.totalMs * 100) / maxH))}%" title="${esc(when(h.hour))}: ${esc(num(h.requests))} requests, ${esc(ms(h.totalMs))}"></span>`).join('')}</div>`
    : '';
  const share = (list) => {
    const max = Math.max(1, ...list.map((w) => w.samples));
    const sum = list.reduce((a, x) => a + x.samples, 0) || 1;
    return `<table class="mon-breakdown">${list.map((w) => `<tr><td class="mono small">${esc(w.name)}</td><td style="width:50%">${bar(w.samples, max)}</td><td class="small muted">${esc(Math.round((w.samples * 100) / sum))}%</td></tr>`).join('')}</table>`;
  };
  const waits = d.summary.waits || [];
  const comps = d.summary.components || [];
  el.innerHTML = card(
    `Results <span class="small muted">last ${esc(hours)} h</span>`,
    `<div class="grid cols-4">
      <div class="kpi"><div class="label">Requests</div><div class="value">${esc(num(totals.r))}</div></div>
      <div class="kpi"><div class="label">Errors (5xx)</div><div class="value">${esc(num(totals.e))}</div></div>
      <div class="kpi"><div class="label">Slow</div><div class="value">${esc(num(totals.s))}</div></div>
      <div class="kpi"><div class="label">Average</div><div class="value">${esc(ms(totals.r ? totals.t / totals.r : 0))}</div></div>
    </div>${chart}`,
    `<select id="tr-hours-view">${[6, 24, 72, 168, 336].map((h) => `<option value="${h}" ${h === hours ? 'selected' : ''}>${h} h</option>`).join('')}</select>`,
  );
  if (waits.length || comps.length)
    el.innerHTML += `<div class="grid cols-2">${card('Where slow requests spend their time', share(waits))}${card('Which part of the site', share(comps))}</div>`;
  el.innerHTML += card(
    'Scripts by total time',
    table(
      esc,
      ['Script', 'Requests', 'Avg', 'Max', 'Slow', 'Errors', 'CPU', 'Memory', 'Slowest URL'],
      d.scripts,
      (s) =>
        `<tr><td class="mono small">${esc(s.script)}</td><td>${esc(num(s.requests))}</td><td>${esc(ms(s.avgMs))}</td><td>${esc(ms(s.maxMs))}</td><td>${s.slow ? `<span class="badge warn">${esc(num(s.slow))}</span>` : '0'}</td><td>${s.errors ? `<span class="badge danger">${esc(num(s.errors))}</span>` : '0'}</td><td>${esc(ms(s.cpuMs))}</td><td>${esc(size(s.maxMemKb * 1024))}</td><td class="mono small">${esc(s.sampleUri)}</td></tr>`,
      'No requests recorded yet: data arrives every minute.',
    ),
  );
  el.innerHTML += card(
    'Profiled slow requests',
    table(
      esc,
      ['When', 'Request', 'Status', 'Time', 'CPU', 'Memory', ''],
      d.samples,
      (s) =>
        s.source === 'slowlog'
          ? `<tr><td class="small">${esc(when(s.at))}</td><td class="mono small">${esc(s.uri)} <span class="badge">slow log</span></td><td></td><td data-i18n>over ${esc(ms(s.ms))}</td><td></td><td></td><td><button class="btn sm" data-sample="${esc(s.id)}">Open</button></td></tr>`
          : `<tr><td class="small">${esc(when(s.at))}</td><td class="mono small">${esc(s.method)} ${esc(s.uri)}</td><td>${esc(s.status)}</td><td>${esc(ms(s.ms))}</td><td>${esc(ms(s.cpuMs))}</td><td>${esc(size(s.memKb * 1024))}</td><td><button class="btn sm" data-sample="${esc(s.id)}">Open</button></td></tr>`,
      'None yet. Deep mode profiles requests slower than the threshold; on PHP-FPM the slow log shows where they were stuck.',
    ),
  );
  document.getElementById('tr-hours-view').onchange = (e) =>
    go(ui, `/monitor?tab=tracer&site=${siteId}&hours=${Number(e.target.value)}`);
  el.querySelectorAll('[data-sample]').forEach((b) => {
    b.onclick = () => openSample(ui, esc, b.dataset.sample).catch((e) => ui.toast(e.message));
  });
}

async function openSample(ui, esc, id) {
  const { sample: s } = await ui.api(`/api/monitoring/trace/samples/${encodeURIComponent(id)}`);
  const list = (items, mono) => {
    const max = Math.max(1, ...(items || []).map((x) => x.samples));
    return `<table class="mon-breakdown">${(items || []).map((x) => `<tr><td class="${mono ? 'mono ' : ''}small">${esc(x.name)}</td><td style="width:40%">${bar(x.samples, max)}</td><td class="small muted">${esc(x.samples * 10)} ms</td></tr>`).join('')}</table>`;
  };
  if (s.source === 'slowlog') {
    // One stack seen once by PHP-FPM, innermost call first: where the request was stuck.
    const frames = String(s.stacks?.[0]?.stack || '').split(';');
    ui.openModal(
      `${s.uri || ''}`,
      `Still running after ${ms(s.ms)}: PHP-FPM's slow log copied its stack (${s.waits?.[0]?.name || 'PHP working'}).`,
      `<div class="mon-sample"><h3 class="small">Where it was (innermost first)</h3><pre class="mono small" style="white-space:pre-wrap">${esc(frames.reverse().join('\n  ← '))}</pre><h3 class="small">Part of the site</h3>${list(s.components, true)}</div>`,
      async () => {},
      'Close',
    );
    return;
  }
  const stacks = (s.stacks || [])
    .slice(0, 30)
    .map((x) => {
      const frames = String(x.stack).split(';');
      return `<details><summary class="small">${esc(x.samples * 10)} ms · <span class="mono">${esc(frames[frames.length - 1])}</span></summary><pre class="mono small" style="white-space:pre-wrap">${esc(frames.join('\n  → '))}</pre></details>`;
    })
    .join('');
  ui.openModal(
    `${s.method || ''} ${s.uri || ''}`,
    `${ms(s.ms)} total · ${ms(s.cpuMs)} CPU · status ${s.status} · ${s.samples} samples of 10 ms`,
    `<div class="mon-sample"><h3 class="small">Time spent</h3>${list(s.waits)}<h3 class="small">Part of the site</h3>${list(s.components, true)}<h3 class="small">Functions (own time)</h3>${list(s.functions, true)}<h3 class="small">Call stacks</h3>${stacks || '<p class="muted small">None.</p>'}</div>`,
    async () => {},
    'Close',
  );
}

// ---- Sites -------------------------------------------------------------------------------
function sites({ ui, esc, data, body }) {
  const sorted = [...data.sites].sort((a, b) => (b.probe?.ttfbMs || 0) - (a.probe?.ttfbMs || 0));
  body.innerHTML =
    checked(esc, data, 'sites') +
    card(
      'Home page of every site',
      `<p class="small muted">Fetched from the server itself every 10 minutes, without following redirects. Time is to the first byte.</p>` +
        table(
          esc,
          ['Site', 'Account', 'Status', 'Time', '24 h avg', 'Failures 24 h', 'Certificate', ''],
          sorted,
          (s) => {
            const p = s.probe || {};
            const st = !s.probe
              ? '<span class="muted small">not checked</span>'
              : p.status === 0
                ? `<span class="badge danger">down</span> <span class="small muted">${esc(p.error)}</span>`
                : `<span class="badge ${p.status >= 500 ? 'danger' : p.status >= 400 ? 'warn' : 'ok'}">${esc(p.status)}</span>`;
            const ttfb = p.ttfbMs > 3000 ? 'danger' : p.ttfbMs > 1200 ? 'warn' : '';
            const cert =
              p.sslDays === undefined
                ? '<span class="small muted">none</span>'
                : `<span class="badge ${p.sslDays < 7 ? 'danger' : p.sslDays < 20 ? 'warn' : 'ok'}">${esc(p.sslDays)} days</span>`;
            return `<tr><td>${esc(s.domain)}</td><td>${esc(s.account)}</td><td>${st}</td><td>${s.probe ? `<span class="badge ${ttfb}">${esc(ms(p.ttfbMs))}</span>` : ''}</td><td>${p.avgTtfbMs ? esc(ms(p.avgTtfbMs)) : ''}</td><td>${p.failures24h ? `<span class="badge danger">${esc(p.failures24h)}</span>` : s.probe ? '0' : ''}</td><td>${s.probe ? cert : ''}</td><td><button class="btn sm" data-trace="${esc(s.id)}">Trace</button></td></tr>`;
          },
          'No sites.',
        ),
    );
  body.querySelectorAll('[data-trace]').forEach((b) => {
    b.onclick = () => go(ui, `/monitor?tab=tracer&site=${Number(b.dataset.trace)}`);
  });
}

// ---- Database ----------------------------------------------------------------------------
function database({ ui, esc, data, body }) {
  const list = nodeData(data, 'db');
  if (!list.length) {
    body.innerHTML = card('Database', '<p class="muted">No check has run yet.</p>');
    return;
  }
  body.innerHTML = checked(esc, data, 'db');
  for (const [node, d] of list) {
    const nodeId = Number(data.nodeIds?.[node] || 0);
    if (d.error) {
      body.innerHTML += card(esc(node), `<p><span class="badge danger">${esc(d.error)}</span></p>`);
      continue;
    }
    const st = d.status || {};
    const v = d.variables || {};
    const reqs = Number(st.Innodb_buffer_pool_read_requests);
    const hit = reqs > 0 ? (100 - (Number(st.Innodb_buffer_pool_reads) * 100) / reqs).toFixed(2) : '';
    const ps = v.performance_schema === 'ON';
    body.innerHTML += card(
      `${esc(node)} <span class="small muted">MariaDB ${esc(v.version)}</span>`,
      `<div class="grid cols-4">
        <div class="kpi"><div class="label">Connections</div><div class="value">${esc(st.Threads_connected)}</div><div class="sub">peak ${esc(st.Max_used_connections)} of ${esc(v.max_connections)}</div></div>
        <div class="kpi"><div class="label">Running now</div><div class="value">${esc(st.Threads_running)}</div><div class="sub">${esc(num(st.Slow_queries))} slow queries since start</div></div>
        <div class="kpi"><div class="label">Cache hits</div><div class="value">${esc(hit)}%</div><div class="sub">buffer pool ${esc(size(v.innodb_buffer_pool_size))}</div></div>
        <div class="kpi"><div class="label">Lock waits</div><div class="value">${esc(num(st.Innodb_row_lock_waits))}</div><div class="sub">${esc(num(st.Innodb_deadlocks))} deadlocks</div></div>
      </div>`,
      `<button class="btn sm" data-ps="${ps ? 'off' : 'on'}" data-node="${esc(nodeId)}">${ps ? 'Turn query statistics off' : 'Turn query statistics on'}</button>`,
    );
    const tune = d.tuning || {};
    body.innerHTML += card(
      'Configuration advice',
      `<p class="small muted">Read-only: the monitor never changes a setting. ${
        tune.settled
          ? `Based on ${esc(Math.floor(Number(tune.uptime) / 86400))} days since MariaDB started.`
          : `MariaDB started ${esc(Math.floor(Number(tune.uptime) / 3600))} hours ago: advice from the counters waits for a day of traffic; size advice is shown now.`
      }<br>Apply a change in my.cnf or on this page, then watch the list: <a href="/mariadb">MariaDB tuning</a></p>` +
        table(
          esc,
          ['', 'Setting', 'Now', 'Suggested', 'Why'],
          tune.advice || [],
          (a) =>
            `<tr><td><span class="badge ${a.severity === 'warning' ? 'warn' : ''}">${esc(a.severity)}</span></td><td><code>${esc(a.setting)}</code></td><td>${esc(a.current)}</td><td>${esc(a.suggest)}</td><td class="small" data-i18n>${esc(a.why)}</td></tr>`,
          'No advice: the settings fit the data and the traffic.',
        ),
    );
    body.innerHTML += card(
      'Queries running 2 seconds or more',
      table(
        esc,
        ['User', 'Database', 'Time', 'State', 'Query', ''],
        d.running || [],
        (q) =>
          `<tr><td>${esc(q.user)}</td><td>${esc(q.db)}</td><td><span class="badge ${q.seconds >= 30 ? 'danger' : 'warn'}">${esc(q.seconds)} s</span></td><td class="small">${esc(q.state)}</td><td class="mono small">${esc(q.query)}</td><td><button class="btn sm danger" data-kill="${esc(q.id)}" data-node="${esc(nodeId)}">Stop</button></td></tr>`,
        'None.',
      ),
    );
    if ((d.lockWaits || []).length || (d.idleTransactions || []).length)
      body.innerHTML += card(
        'Locks',
        table(
          esc,
          ['Waiting', 'Blocked by', 'Seconds'],
          d.lockWaits || [],
          (w) =>
            `<tr><td class="mono small">#${esc(w.waitingId)} ${esc(w.waitingQuery)}</td><td class="mono small">#${esc(w.blockingId)} ${esc(w.blockingQuery)}</td><td>${esc(w.seconds)}</td></tr>`,
          'No lock waits.',
        ) +
          table(
            esc,
            ['Open transaction', 'Database', 'Idle', 'Rows locked'],
            d.idleTransactions || [],
            (t) =>
              `<tr><td>${esc(t.user)} #${esc(t.id)}</td><td>${esc(t.db)}</td><td>${esc(t.seconds)} s</td><td>${esc(t.rowsLocked)}</td></tr>`,
            'No idle transactions.',
          ),
      );
    if (ps)
      body.innerHTML +=
        card(
          'Heaviest query shapes',
          `<p class="small muted">Grouped by shape, without values. Hints are suggestions: the panel never changes a customer's tables.</p>` +
            table(
              esc,
              ['Database', 'Query', 'Calls', 'Total', 'Avg', 'Rows read / sent', 'Hints'],
              d.digests || [],
              (q) =>
                `<tr><td>${esc(q.schema)}</td><td class="mono small" style="max-width:420px">${esc(q.digest)}</td><td>${esc(num(q.calls))}</td><td>${esc(ms(q.totalMs))}</td><td>${esc(ms(q.avgMs))}</td><td>${esc(num(q.rowsExamined))} / ${esc(num(q.rowsSent))}</td><td class="small">${(q.hints || []).map((h) => `<div>${esc(h)}</div>`).join('')}</td></tr>`,
              'No statements recorded yet.',
            ),
        ) +
        card(
          'Database time per user',
          table(
            esc,
            ['User', 'Time', 'Statements', 'Rows read'],
            d.userTime || [],
            (u) =>
              `<tr><td>${esc(u.user)}</td><td>${esc(ms(u.totalMs))}</td><td>${esc(num(u.statements))}</td><td>${esc(num(u.rowsExamined))}</td></tr>`,
            'Nothing yet.',
          ),
        );
    else
      body.innerHTML += card(
        'Query statistics are off',
        '<p class="small muted">Turning them on enables performance_schema (statement counters only) and restarts MariaDB once: sites lose their database for a few seconds. It uses about 40 MB of memory (measured). Then the heaviest query shapes, index hints and database time per user show here.</p>',
      );
    body.innerHTML += `<div class="grid cols-2">${card(
      'Largest databases',
      table(
        esc,
        ['Database', 'Size', 'Free', 'Tables'],
        d.schemas || [],
        (s) =>
          `<tr><td>${esc(s.schema)}</td><td>${esc(size(s.bytes))}</td><td>${esc(size(s.free))}</td><td>${esc(s.tables)}</td></tr>`,
        'None.',
      ),
    )}${card(
      'Largest tables',
      table(
        esc,
        ['Table', 'Engine', 'Rows', 'Size'],
        d.bigTables || [],
        (t) =>
          `<tr><td class="small">${esc(t.schema)}.${esc(t.table)}</td><td>${esc(t.engine)}</td><td>${esc(num(t.rows))}</td><td>${esc(size(t.bytes))}</td></tr>`,
        'None.',
      ),
    )}</div>`;
    body.innerHTML += card(
      'Time limits per database user',
      `<p class="small muted">MariaDB stops a statement of this user that runs longer. 0 removes the limit.</p>
      <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap"><label class="small">Database user <input id="sl-user-${nodeId}"></label><label class="small">Seconds <input id="sl-sec-${nodeId}" type="number" min="0" max="3600" value="30" style="width:90px"></label><button class="btn" data-sl="${nodeId}">Set</button></div>` +
        table(
          esc,
          ['User', 'Host', 'Limit'],
          d.statementLimits || [],
          (l) => `<tr><td>${esc(l.user)}</td><td>${esc(l.host)}</td><td>${esc(l.seconds)} s</td></tr>`,
          'No limits set.',
        ),
    );
    if (d.deadlock)
      body.innerHTML += card(
        'Latest deadlock',
        `<pre class="mono small" style="white-space:pre-wrap;max-height:300px;overflow:auto">${esc(d.deadlock)}</pre>`,
      );
  }
  body.querySelectorAll('[data-kill]').forEach((b) => {
    b.onclick = () => {
      if (confirm('Stop this query?'))
        action(ui, 'kill_query', { nodeId: Number(b.dataset.node), id: Number(b.dataset.kill) }, 'Query stopped');
    };
  });
  body.querySelectorAll('[data-ps]').forEach((b) => {
    b.onclick = () => {
      const on = b.dataset.ps === 'on';
      if (
        !confirm(
          `Turn query statistics ${on ? 'on' : 'off'}? MariaDB restarts once; sites lose their database for a few seconds.`,
        )
      )
        return;
      b.disabled = true;
      b.textContent = 'Restarting MariaDB…';
      action(ui, 'perfschema', { nodeId: Number(b.dataset.node), enable: on }, 'Done');
    };
  });
  body.querySelectorAll('[data-sl]').forEach((b) => {
    b.onclick = () =>
      action(
        ui,
        'statement_limit',
        {
          dbUser: document.getElementById(`sl-user-${b.dataset.sl}`).value.trim(),
          seconds: Number(document.getElementById(`sl-sec-${b.dataset.sl}`).value),
        },
        'Limit saved',
      );
  });
}

// ---- PHP errors --------------------------------------------------------------------------
function errors({ ui, esc, data, body }) {
  const byPool = Object.fromEntries(data.sites.map((s) => [s.pool, s]));
  const list = nodeData(data, 'errors')
    .flatMap(([, d]) => d.sites || [])
    .filter((e) => e.size > 0)
    .sort((a, b) => b.size - a.size);
  body.innerHTML =
    checked(esc, data, 'errors') +
    (list
      .map((e) => {
        const site = byPool[e.pool];
        return card(
          `${esc(site ? site.domain : e.pool)} <span class="small muted">log ${esc(size(e.size))}</span>`,
          table(
            esc,
            ['Level', 'Count', 'Last', 'Message'],
            e.groups || [],
            (g) =>
              `<tr><td><span class="badge ${/fatal|parse/i.test(g.level) ? 'danger' : /warning/i.test(g.level) ? 'warn' : ''}">${esc(g.level)}</span></td><td>${esc(num(g.count))}</td><td class="small">${esc(g.last)}</td><td class="mono small">${esc(g.message)}</td></tr>`,
            'No errors in the end of the log.',
          ),
          site && e.size > 1 << 20 ? `<button class="btn sm" data-trunc="${esc(site.id)}">Truncate log</button>` : '',
        );
      })
      .join('') || card('PHP errors', '<p class="muted">No site has a PHP error log with entries.</p>'));
  body.querySelectorAll('[data-trunc]').forEach((b) => {
    b.onclick = () => {
      if (confirm('Keep only the last 2000 lines of this log?'))
        action(ui, 'truncate_log', { siteId: Number(b.dataset.trunc) }, 'Log truncated');
    };
  });
}

// ---- Cron --------------------------------------------------------------------------------
function cron({ esc, data, body }) {
  const issues = nodeData(data, 'cron').flatMap(([, d]) => d.issues || []);
  body.innerHTML =
    checked(esc, data, 'cron') +
    card(
      'Cron jobs that may load the server',
      table(
        esc,
        ['Account', 'Line', 'Schedule', 'Command', 'Why'],
        issues,
        (c) =>
          `<tr><td>${esc(c.user)}</td><td>${esc(c.line)}</td><td class="mono small">${esc(c.schedule)}</td><td class="mono small">${esc(c.command)}</td><td class="small" data-i18n>${esc(c.text)}</td></tr>`,
        'Nothing found.',
      ),
    );
}

// ---- Bots --------------------------------------------------------------------------------
function bots({ ui, esc, data, body }) {
  const byDomain = Object.fromEntries(data.sites.map((s) => [s.domain, s]));
  const list = nodeData(data, 'bots')
    .flatMap(([, d]) => d.sites || [])
    .filter((b) => b.lines > 0)
    .sort((a, b) => b.bots / b.lines - a.bots / a.lines);
  body.innerHTML =
    checked(esc, data, 'bots') +
    `<p class="small muted">From the end of each site's access log. Blocking writes a marked block into the site's .htaccess (Apache and LiteSpeed only). Search engines cannot be blocked here.</p>` +
    (list
      .map((b) => {
        const site = byDomain[b.domain];
        const pct = Math.round((b.bots * 100) / b.lines);
        const btns = (n) =>
          site && site.htaccess
            ? `<button class="btn sm" data-block="${esc(n.name)}" data-site="${esc(site.id)}">Block</button> <button class="btn sm" data-unblock="${esc(n.name)}" data-site="${esc(site.id)}">Unblock</button>`
            : '';
        return card(
          `${esc(b.domain)} <span class="badge ${pct >= 45 ? 'warn' : ''}">${esc(pct)}% bots</span> <span class="small muted">${esc(num(b.lines))} requests</span>`,
          `<div class="grid cols-2"><div>${table(
            esc,
            ['Bot', 'Requests', ''],
            b.botNames || [],
            (n) => `<tr><td>${esc(n.name)}</td><td>${esc(num(n.samples))}</td><td>${btns(n)}</td></tr>`,
            'No bots.',
          )}</div><div>${table(
            esc,
            ['IP', 'Requests'],
            b.topIps || [],
            (n) => `<tr><td class="mono small">${esc(n.name)}</td><td>${esc(num(n.samples))}</td></tr>`,
            'None.',
          )}</div></div>`,
          site ? `<button class="btn sm" data-robots="${esc(site.id)}">Create robots.txt</button>` : '',
        );
      })
      .join('') || card('Bots', '<p class="muted">No access log read yet.</p>'));
  const bind = (attr, name, done) =>
    body.querySelectorAll(`[data-${attr}]`).forEach((b) => {
      b.onclick = () =>
        action(ui, name, { siteId: Number(b.dataset.site || b.dataset.robots), bot: b.dataset[attr] }, done);
    });
  bind('block', 'block_bot', 'Bot blocked');
  bind('unblock', 'unblock_bot', 'Bot unblocked');
  bind('robots', 'create_robots', 'robots.txt created');
}

// ---- Disk --------------------------------------------------------------------------------
async function disk({ ui, esc, data, body, params }) {
  const accounts = [...new Map(data.sites.map((s) => [s.accountId, s.account])).entries()].sort((a, b) =>
    a[1].localeCompare(b[1]),
  );
  const id = Number(params.get('account') || 0);
  body.innerHTML = card(
    'Largest folders and files of an account',
    `<div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap"><label class="small">Account <input id="dk-q" placeholder="Search"> <select id="dk-acc">${accounts.map(([aid, name]) => `<option value="${esc(aid)}" ${aid === id ? 'selected' : ''}>${esc(name)}</option>`).join('')}</select></label><button class="btn" id="dk-go">Scan</button></div><div id="dk-out"></div>`,
  );
  const pick = (v) => go(ui, `/monitor?tab=disk&account=${Number(v)}`);
  ui.selectSearch('dk-q', 'dk-acc', pick);
  document.getElementById('dk-go').onclick = () => pick(document.getElementById('dk-acc').value);
  if (!id) return;
  const out = document.getElementById('dk-out');
  out.innerHTML = '<p class="muted">Scanning…</p>';
  const d = await ui.api(`/api/monitoring/monitor/disk?accountId=${id}`);
  out.innerHTML = `<div class="grid cols-2">${card(
    'Folders',
    table(
      esc,
      ['Folder', 'Size'],
      d.folders || [],
      (f) => `<tr><td class="mono small">${esc(f.path || '/')}</td><td>${esc(size(f.kb * 1024))}</td></tr>`,
      'None.',
    ),
  )}${card(
    'Files over 50 MB',
    table(
      esc,
      ['File', 'Size', 'Changed'],
      d.files || [],
      (f) =>
        `<tr><td class="mono small">${esc(f.path)}</td><td>${esc(size(f.bytes))}</td><td class="small">${esc(when(f.modified * 1000))}</td></tr>`,
      'None.',
    ),
  )}</div>`;
}

// ---- Approvals ---------------------------------------------------------------------------
function approvals({ ui, esc, data, body }) {
  body.innerHTML = card(
    'Rules',
    `<p class="small muted">A rule proposes an action when the checks find its case. Nothing runs until you approve it below.</p>` +
      table(
        esc,
        ['Rule', 'Mode'],
        data.rules,
        (r) =>
          `<tr><td>${esc(r.description)}</td><td><select data-rule="${esc(r.rule)}"><option value="approve" ${r.mode === 'approve' ? 'selected' : ''}>Propose for approval</option><option value="off" ${r.mode === 'off' ? 'selected' : ''}>Off</option></select></td></tr>`,
        '',
      ),
  );
  body.innerHTML += card(
    'Proposed actions',
    table(
      esc,
      ['Proposed', 'Action', 'Status', ''],
      data.approvals,
      (a) =>
        `<tr><td class="small">${esc(when(a.created))}</td><td data-i18n>${esc(a.title)}</td><td><span class="badge ${a.status === 'done' ? 'ok' : a.status === 'failed' ? 'danger' : a.status === 'pending' ? 'warn' : ''}">${esc(a.status)}</span>${a.result && a.result !== 'done' ? `<div class="small muted" data-i18n>${esc(a.result)}</div>` : ''}</td><td>${a.status === 'pending' ? `<button class="btn sm primary" data-approve="${esc(a.id)}">Approve</button> <button class="btn sm" data-reject="${esc(a.id)}">Reject</button>` : ''}</td></tr>`,
      'Nothing proposed.',
    ),
  );
  body.querySelectorAll('[data-rule]').forEach((s) => {
    s.onchange = async () => {
      await ui.api('/api/monitoring/rules', j({ rule: s.dataset.rule, mode: s.value })).then(
        () => ui.toast('Rule saved'),
        (e) => ui.toast(e.message),
      );
      ui.renderPage();
    };
  });
  const decide = (attr, approve) =>
    body.querySelectorAll(`[data-${attr}]`).forEach((b) => {
      b.onclick = async () => {
        b.disabled = true;
        try {
          await ui.api(`/api/monitoring/approvals/${Number(b.dataset[attr])}`, j({ approve }));
          ui.toast(approve ? 'Done' : 'Rejected');
        } catch (e) {
          ui.toast(e.message);
        } finally {
          ui.renderPage();
        }
      };
    });
  decide('approve', true);
  decide('reject', false);
}
