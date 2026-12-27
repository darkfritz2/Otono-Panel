// Metrics of the servers (docs/METRICS.md) and the line chart that other pages use too. Loaded by
// app.js on first use. Names come from users: they go in through textContent or esc().

const NS = 'http://www.w3.org/2000/svg';
const MAX_LINES = 8; // colours that stay apart, also for colour-blind readers

const svgEl = (tag, attributes, text) => {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attributes)) el.setAttribute(k, v);
  if (text !== undefined) el.textContent = text;
  return el;
};

const htmlEl = (tag, className, text) => {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
};

// niceMax: the end of the scale, a round number at or above the highest value.
export const niceMax = (v) => {
  if (!(v > 0)) return 1;
  const unit = 10 ** Math.floor(Math.log10(v));
  return [1, 1.5, 2, 3, 4, 5, 8, 10].map((m) => m * unit).find((m) => m >= v * 0.999);
};

const number = (v) =>
  v >= 100 ? Math.round(v).toLocaleString() : v.toLocaleString(undefined, { maximumFractionDigits: v < 1 ? 2 : 1 });
const niceRate = (kb) => (kb >= 1024 ? niceMax(kb / 1024) * 1024 : niceMax(kb));
const rate = (kb) => (kb >= 1024 ? `${number(kb / 1024)} MB/s` : `${number(kb)} KB/s`);

// lineChart fills el with a chart. times: milliseconds, oldest first. series: {name, color (1-8),
// values} with null where there is no sample: the line has a gap there. opts: title, note, format(value),
// max (end of the scale), warn (a level to mark), day (the times are whole days).
export function lineChart(el, times, series, opts) {
  const format = opts.format || number;
  el.className = 'card chart';
  el.replaceChildren(htmlEl('h2', '', opts.title));
  if (opts.note) el.append(htmlEl('p', 'small muted', opts.note));
  const known = series.filter((s) => s.values.some((v) => v !== null));
  if (!known.length || times.length < 2) {
    el.append(htmlEl('p', 'muted small', 'No samples in this time.'));
    return;
  }
  // The value of now. A silent server has none: its last one would look current.
  const last = (s) => {
    const v = s.values.slice(-3).findLast((x) => x !== null);
    return v === undefined ? 'no sample now' : format(v);
  };
  // The legend names each line and says its newest value, so no value is behind a hover only.
  const legend = htmlEl('ul', 'chart-legend');
  for (const s of known) {
    const item = htmlEl('li');
    const key = htmlEl('span', `chart-key c${s.color}`);
    item.append(key, htmlEl('span', '', s.name), htmlEl('strong', '', last(s)));
    legend.append(item);
  }
  const plot = htmlEl('div', 'chart-plot');
  const tip = htmlEl('div', 'chart-tip');
  tip.hidden = true;
  const stamp = (t, long) => {
    const d = new Date(t);
    if (opts.day) return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' });
    const clock = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    const wide = times.at(-1) - times[0] > 36 * 3600e3;
    return wide || long
      ? `${d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}${wide && !long ? '' : ` ${clock}`}`
      : clock;
  };
  const top =
    opts.max ||
    (opts.nice || niceMax)(Math.max(...known.flatMap((s) => s.values.filter((v) => v !== null)), opts.warn || 0));
  let marker = times.length - 1;
  const draw = () => {
    const width = Math.max(260, plot.clientWidth);
    const height = 210;
    const box = { left: 56, right: 12, top: 10, bottom: 24 };
    const x = (t) => box.left + ((t - times[0]) / (times.at(-1) - times[0])) * (width - box.left - box.right);
    const y = (v) => height - box.bottom - (Math.min(v, top) / top) * (height - box.top - box.bottom);
    const svg = svgEl('svg', {
      viewBox: `0 0 ${width} ${height}`,
      height,
      role: 'img',
      tabindex: 0,
      'aria-label': `${opts.title}. ${known.map((s) => `${s.name}: ${last(s)}`).join(', ')}. Arrow keys move through the times.`,
    });
    for (const part of [0, 0.5, 1]) {
      const at = y(top * part);
      svg.append(
        svgEl('line', { x1: box.left, x2: width - box.right, y1: at, y2: at, class: 'chart-grid' }),
        svgEl('text', { x: box.left - 8, y: at + 4, 'text-anchor': 'end', class: 'chart-axis' }, format(top * part)),
      );
    }
    const ticks = Math.max(2, Math.min(6, Math.floor(width / 120)));
    for (let i = 0; i <= ticks; i++) {
      const t = times[Math.round((i / ticks) * (times.length - 1))];
      const anchor = i === 0 ? 'start' : i === ticks ? 'end' : 'middle';
      svg.append(svgEl('text', { x: x(t), y: height - 6, 'text-anchor': anchor, class: 'chart-axis' }, stamp(t)));
    }
    if (opts.warn && opts.warn < top)
      svg.append(
        svgEl('line', { x1: box.left, x2: width - box.right, y1: y(opts.warn), y2: y(opts.warn), class: 'chart-warn' }),
        svgEl(
          'text',
          { x: width - box.right, y: y(opts.warn) - 5, 'text-anchor': 'end', class: 'chart-axis' },
          `Alert at ${format(opts.warn)}`,
        ),
      );
    for (const s of known) {
      let path = '';
      let area = '';
      let start = null;
      const close = (i) => {
        if (start !== null) area += `L${x(times[i]).toFixed(1)},${y(0)}L${x(times[start]).toFixed(1)},${y(0)}Z`;
        start = null;
      };
      s.values.forEach((v, i) => {
        if (v === null) return close(i - 1);
        const at = `${x(times[i]).toFixed(1)},${y(v).toFixed(1)}`;
        path += (start === null ? 'M' : 'L') + at;
        area += (start === null ? 'M' : 'L') + at;
        if (start === null) start = i;
        // A sample between two gaps would be a line without length.
        if ((i === 0 || s.values[i - 1] === null) && (s.values[i + 1] ?? null) === null) path += 'h0.1';
        return null;
      });
      close(s.values.length - 1);
      if (known.length === 1) svg.append(svgEl('path', { d: area, class: `chart-area c${s.color}` }));
      svg.append(svgEl('path', { d: path, class: `chart-line c${s.color}` }));
    }
    const cross = svgEl('g', { visibility: 'hidden' });
    const hair = svgEl('line', { y1: box.top, y2: height - box.bottom, class: 'chart-cross' });
    const dots = known.map((s) => svgEl('circle', { r: 4, class: `chart-dot c${s.color}` }));
    cross.append(hair, ...dots);
    svg.append(cross);
    const show = (i) => {
      marker = Math.max(0, Math.min(times.length - 1, i));
      const at = x(times[marker]);
      cross.setAttribute('visibility', 'visible');
      hair.setAttribute('x1', at);
      hair.setAttribute('x2', at);
      tip.replaceChildren(htmlEl('div', 'muted', stamp(times[marker], true)));
      known.forEach((s, n) => {
        const v = s.values[marker];
        dots[n].setAttribute('visibility', v === null ? 'hidden' : 'inherit');
        if (v !== null) {
          dots[n].setAttribute('cx', at);
          dots[n].setAttribute('cy', y(v));
        }
        const row = htmlEl('div', 'chart-tip-row');
        row.append(
          htmlEl('span', `chart-key c${s.color}`),
          htmlEl('strong', '', v === null ? 'no sample' : format(v)),
          htmlEl('span', 'muted', s.name),
        );
        tip.append(row);
      });
      tip.hidden = false;
      tip.style.left = `${at > width / 2 ? Math.max(0, at - tip.offsetWidth - 14) : at + 14}px`;
    };
    const hide = () => {
      cross.setAttribute('visibility', 'hidden');
      tip.hidden = true;
    };
    svg.onpointermove = (e) => {
      const rect = svg.getBoundingClientRect();
      const t =
        times[0] +
        (((e.clientX - rect.left) * (width / rect.width) - box.left) / (width - box.left - box.right)) *
          (times.at(-1) - times[0]);
      let i = times.findIndex((v) => v >= t);
      if (i < 0) i = times.length - 1;
      if (i > 0 && t - times[i - 1] < times[i] - t) i--;
      show(i);
    };
    svg.onpointerleave = hide;
    svg.onblur = hide;
    svg.onfocus = () => show(marker);
    svg.onkeydown = (e) => {
      const step = { ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10 }[e.key];
      if (!step) return;
      e.preventDefault();
      show(marker + step);
    };
    plot.replaceChildren(svg, tip);
  };
  el.append(legend, plot);
  draw();
  let drawn = plot.clientWidth;
  const watch = new ResizeObserver(() => {
    if (!el.isConnected) return watch.disconnect();
    if (Math.abs(plot.clientWidth - drawn) < 2) return null;
    drawn = plot.clientWidth;
    return draw();
  });
  watch.observe(plot);
}

// sampleCharts: one chart per measure of one thing (an account, a site) into el. items: newest first,
// each with its time in createdAt or day. charts: [key, title, format].
export function sampleCharts(el, items, charts) {
  const list = items.slice().reverse();
  const day = list.length > 0 && !list[0].createdAt;
  const times = list.map((x) => Date.parse(x.createdAt || x.day));
  for (const [key, title, format] of charts) {
    const box = document.createElement('div');
    el.append(box);
    lineChart(box, times, [{ name: title, color: 1, values: list.map((x) => Number(x[key]) || 0) }], {
      title,
      format,
      day,
    });
  }
}

const percent = (v) => `${number(v)}%`;
const meter = (v, warn, label) =>
  `<div class="meter"><div class="meter-track" aria-hidden="true"><i class="${v >= warn ? 'high' : ''}" style="width:${Math.max(0, Math.min(100, v)).toFixed(0)}%"></i></div><span>${label}${v >= warn ? ' <strong>high</strong>' : ''}</span></div>`;

export async function metrics(content, ui) {
  const { api, esc, badge, field, toast, state } = ui;
  const hours = state.metricsHours || 24;
  const [latest, settings, history] = await Promise.all([
    api('/api/metrics/latest'),
    api('/api/monitoring/settings'),
    api(`/api/metrics/series?hours=${hours}`),
  ]);
  const servers = latest.nodes;
  const chosen = servers.find((n) => n.nodeId === state.metricsNode);
  // A server keeps its colour whichever servers are shown.
  const shown = (chosen ? [chosen] : servers.slice(0, MAX_LINES)).map((n) => ({
    ...n,
    color: (servers.indexOf(n) % MAX_LINES) + 1,
    points: new Map((history.items[n.nodeId] || []).map((p) => [p.t, p])),
  }));
  const open = latest.events.filter((e) => !e.resolvedAt || e.resolvedAt.startsWith('0001'));
  const when = (t) => esc(new Date(t).toLocaleString());
  const spans = [
    [1, '1 hour'],
    [24, '24 hours'],
    [168, '7 days'],
    [720, '30 days'],
  ];
  const sampled = (n) => n.sampledAt && !n.sampledAt.startsWith('0001');
  content.innerHTML =
    ui.head(
      'Metrics',
      'Processor, memory, disk and network of every server, one sample a minute.',
      '<button class="btn" id="collect-metrics">Collect now</button>',
    ) +
    `<div class="chart-filters"><div class="segments" role="group" aria-label="Time shown">${spans
      .map(
        ([h, label]) =>
          `<button type="button" class="btn sm ${h === hours ? 'primary' : ''}" data-hours="${h}" aria-pressed="${h === hours}">${label}</button>`,
      )
      .join('')}</div>${
      servers.length > 1
        ? `<label class="small" for="metrics-node">Server</label><select id="metrics-node"><option value="0">All servers</option>${servers
            .map((n) => `<option value="${Number(n.nodeId)}" ${n === chosen ? 'selected' : ''}>${esc(n.name)}</option>`)
            .join('')}</select>`
        : ''
    }${!chosen && servers.length > MAX_LINES ? `<span class="small muted">The charts show the first ${MAX_LINES}. Choose a server to see another one.</span>` : ''}</div>
    ${
      open.length
        ? `<div class="alert" role="status"><strong>Needs a look now</strong><ul>${open.map((e) => `<li><strong>${esc(e.node)}</strong>: ${esc(e.message)} <span class="small">since ${when(e.createdAt)}</span></li>`).join('')}</ul></div>`
        : ''
    }
    <div class="card"><h2>Servers now</h2><div class="table-wrap"><table><thead><tr><th>Server</th><th>Processor</th><th>Memory</th><th>Disk</th><th>Load</th><th>Running for</th></tr></thead><tbody>${servers
      .map((n) => {
        const name = `<td><strong>${esc(n.name)}</strong> ${badge(n.status)}</td>`;
        if (!sampled(n)) return `<tr>${name}<td colspan="5" class="muted">No sample yet</td></tr>`;
        if (n.status !== 'online')
          return `<tr>${name}<td colspan="5" class="muted">Last sample ${when(n.sampledAt)}</td></tr>`;
        const memory = n.memoryTotalMb ? (100 * n.memoryUsedMb) / n.memoryTotalMb : 0;
        const up =
          n.uptimeSeconds >= 172800
            ? `${Math.floor(n.uptimeSeconds / 86400)} days`
            : `${Math.floor(n.uptimeSeconds / 3600)} h`;
        return `<tr>${name}<td>${meter(n.cpuPct, 90, percent(n.cpuPct))}</td><td>${meter(memory, settings.memoryWarnPct, `${number(n.memoryUsedMb / 1024)} of ${number(n.memoryTotalMb / 1024)} GB`)}</td><td>${meter(n.diskUsedPct, settings.diskWarnPct, `${percent(n.diskUsedPct)}, ${number(n.diskFreeMb / 1024)} GB free`)}</td><td>${number(n.load1)}</td><td>${up}</td></tr>`;
      })
      .join('')}</tbody></table></div></div>
    ${[
      ['Processor', 'cpu'],
      ['Memory and disk', 'space'],
      ['Network', 'network'],
    ]
      .map(([title, id]) => `<h2 class="section-title">${title}</h2><div class="grid cols-2" id="charts-${id}"></div>`)
      .join('')}
    <h2 class="section-title">Events and alerts</h2>
    <div class="card"><h2>Monitoring events</h2><div class="table-wrap" style="max-height:340px;overflow:auto"><table><thead><tr><th>Server</th><th>Severity</th><th>Message</th><th>Began</th><th>Ended</th></tr></thead><tbody>${
      latest.events
        .map(
          (e) =>
            `<tr><td>${esc(e.node)}</td><td>${badge(e.severity)}</td><td class="small" data-i18n>${esc(e.message)}</td><td class="small">${when(e.createdAt)}</td><td class="small" data-i18n>${open.includes(e) ? '<strong>open</strong>' : when(e.resolvedAt)}</td></tr>`,
        )
        .join('') || '<tr><td colspan="5" class="muted">No events.</td></tr>'
    }</tbody></table></div></div>
    <div class="card" id="monitoring-settings" style="margin-top:14px"><h2>Monitoring settings</h2><p class="small muted">A server that does not answer for about 3 minutes, a service that stopped, a full disk or full memory opens an event and sends a message.</p><div class="grid cols-4"><label class="small"><input type="checkbox" id="mon-enabled" ${settings.enabled ? 'checked' : ''}> Enabled</label>${field('mon-disk', 'Disk warn %', settings.diskWarnPct, 'number')}${field('mon-memory', 'Memory warn %', settings.memoryWarnPct, 'number')}${field('mon-retention', 'Retention days', settings.retentionDays, 'number')}</div><div class="grid cols-2" style="margin-top:8px">${field('mon-webhook', 'Alert webhook URL', settings.alertWebhook || '', 'text', false)}${field('mon-email', 'Alert email', settings.alertEmail || '', 'email', false)}</div><button class="btn primary" id="save-monitor">Save settings</button> <button class="btn" id="test-monitor">Send test alert</button></div>`;

  // Every chart has the same times, so a server that was away shows as a gap.
  const times = [];
  for (let t = history.from; t <= history.to; t += history.step) times.push(t * 1000);
  const chart = (where, key, opts) => {
    const box = document.createElement('div');
    content.querySelector(`#charts-${where}`).append(box);
    lineChart(
      box,
      times,
      shown.map((n) => ({
        name: n.name,
        color: n.color,
        values: times.map((t) => n.points.get(t / 1000)?.[key] ?? null),
      })),
      opts,
    );
  };
  chart('cpu', 'cpu', { title: 'Processor use', format: percent, max: 100 });
  chart('cpu', 'load', {
    title: 'Load',
    note: 'Programs that run or wait. Above the number of processor cores, work waits.',
  });
  chart('space', 'memory', { title: 'Memory used', format: percent, max: 100, warn: settings.memoryWarnPct });
  chart('space', 'disk', { title: 'Disk used', format: percent, max: 100, warn: settings.diskWarnPct });
  chart('network', 'received', { title: 'Received', format: rate, nice: niceRate });
  chart('network', 'sent', { title: 'Sent', format: rate, nice: niceRate });

  content.querySelectorAll('[data-hours]').forEach((b) => {
    b.onclick = () => {
      state.metricsHours = Number(b.dataset.hours);
      ui.renderPage();
    };
  });
  content.querySelector('#metrics-node')?.addEventListener('change', (event) => {
    state.metricsNode = Number(event.target.value);
    ui.renderPage();
  });
  content.querySelector('#collect-metrics').onclick = async () => {
    await api('/api/monitoring/collect', { method: 'POST' });
    toast('Metrics collected');
    ui.renderPage();
  };
  content.querySelector('#test-monitor').onclick = async () => {
    await api('/api/monitoring/test-alert', { method: 'POST' });
    toast('Test alert sent');
  };
  const value = (name) => content.querySelector(`[name="${name}"]`).value;
  content.querySelector('#save-monitor').onclick = async () => {
    await api('/api/monitoring/settings', {
      method: 'PATCH',
      body: JSON.stringify({
        enabled: content.querySelector('#mon-enabled').checked,
        diskWarnPct: Number(value('mon-disk')),
        memoryWarnPct: Number(value('mon-memory')),
        retentionDays: Number(value('mon-retention')),
        alertWebhook: value('mon-webhook'),
        alertEmail: value('mon-email'),
      }),
    });
    toast('Monitoring settings saved');
    ui.renderPage();
  };
}
