// The server's logs (docs/SERVER_TOOLS.md), administrators (/serverlogs). Loaded by pages-extra.js on
// first use. Visitors write into these logs: lines go in through textContent only.

const LEVELS = { error: 'Error', warning: 'Warning', note: 'Note', info: 'Info' };

// Each program writes its level in its own way; a line that names none is judged by its words.
const NAMED = [
  // Apache [core:error], NGINX [error], OpenLiteSpeed [ERROR], MariaDB [Note]
  /\[(?:[a-z0-9_]+:)?(emerg|alert|crit|critical|error|warn|warning|notice|note|info|debug|trace\d?)\]/i,
  // PHP-FPM "NOTICE: ", fail2ban " WARNING ", Let's Encrypt ":DEBUG:"
  /(?:^|[\s:\]])(EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFO|DEBUG)(?=[\s:])/,
  // Postfix and Dovecot "warning: ", "Error: "
  /(?:^|[\s:])(panic|fatal|error|warning):\s/i,
];
const LEVEL_OF = { warn: 'warning', warning: 'warning', notice: 'note', note: 'note', info: 'info', debug: 'info' };
const BAD =
  /\b(status=bounced|panic|fatal|segfault|core dumped|out of memory|failed to start|entered failed state|failed with result|main process exited|result 'exit-code'|traceback)\b|uncaught exception/i;
const ODD =
  /\b(status=deferred|failed|failure|failures|denied|refused|reject|rejected|invalid user|timed out|timeout|unable to|cannot|could not|blocked|expired)\b/i;
const EVENT =
  /\b(started|stopped|stopping|starting|reloaded|reloading|restarted|installed|upgraded|removed(?=:)|accepted|ban|unban|status=sent)/i;

// logLevel: 'error', 'warning', 'note' or 'info'. always: the least a line of this log is.
export function logLevel(line, always = 'info') {
  for (const re of NAMED) {
    const word = re.exec(line)?.[1].toLowerCase();
    if (word) return LEVEL_OF[word] || (word.startsWith('trace') ? 'info' : 'error');
  }
  if (always === 'error' || BAD.test(line)) return 'error';
  if (ODD.test(line)) return 'warning';
  return EVENT.test(line) ? 'note' : 'info';
}

const TIME =
  /^(?:\[[^\]]*\d{4}[^\]]*\]|\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d[^\s]*|[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d)/;

export async function serverLogs(content, ui) {
  const { esc } = ui;
  const { sources } = await ui.api('/api/server/logs');
  content.innerHTML =
    ui.head('Server logs', 'The newest lines of each log of one server, the newest first.') +
    `<form class="card" id="sl-form"><div style="display:flex;gap:14px;align-items:end;flex-wrap:wrap">
      <div class="field"><label for="sl-source">Log</label><select id="sl-source">${sources.map((s) => `<option value="${esc(s.key)}">${esc(s.label)}</option>`).join('')}</select></div>
      <div class="field"><label for="sl-search">Search</label><input id="sl-search" type="search" maxlength="200" placeholder="a domain, address or word"></div>
      <div class="field"><label for="sl-lines">Lines</label><select id="sl-lines"><option>200</option><option>500</option><option>2000</option></select></div>
      <button class="btn primary">Show</button></div></form>
    <div class="card" style="margin-top:14px"><div class="log-bar"><p class="small muted" id="sl-from" role="status"></p><div class="log-levels" role="group" aria-label="Show lines of">${Object.entries(
      LEVELS,
    )
      .map(
        ([k, label]) =>
          `<button type="button" class="log-chip ${k}" data-level="${k}" aria-pressed="true">${label} <span>0</span></button>`,
      )
      .join(
        '',
      )}</div></div><ol class="log-lines mono small" id="sl-text" tabindex="0" aria-label="Log lines"></ol></div>
    <p class="small muted">The panel tells the kind of a line from the level the program wrote, or else from its words. The logs of one site are on its account: Metrics, Raw access logs. Who changed what in the panel is in the Audit log.</p>`;
  const [form, source, search, lines, from, text] = ['form', 'source', 'search', 'lines', 'from', 'text'].map((id) =>
    content.querySelector(`#sl-${id}`),
  );
  const chips = [...content.querySelectorAll('[data-level]')];
  const span = (className, value) => {
    const el = document.createElement('span');
    el.className = className;
    el.textContent = value;
    return el;
  };
  // The searched words are marked in the line.
  const withMarks = (el, value, word) => {
    const low = value.toLowerCase();
    let at = 0;
    for (let i; word && (i = low.indexOf(word, at)) >= 0; at = i + word.length) {
      const mark = document.createElement('mark');
      mark.textContent = value.slice(i, i + word.length);
      el.append(value.slice(at, i), mark);
    }
    el.append(value.slice(at));
  };
  const draw = (list, word) => {
    const count = { error: 0, warning: 0, note: 0, info: 0 };
    text.replaceChildren(
      ...list.map((line) => {
        const level = logLevel(line, source.value === 'problems' ? 'error' : 'info');
        count[level]++;
        const item = document.createElement('li');
        item.className = level;
        const time = TIME.exec(line)?.[0] || '';
        const rest = span('log-rest', '');
        if (time) rest.append(span('log-time', time));
        withMarks(rest, line.slice(time.length), word);
        item.append(span('log-tag', LEVELS[level]), rest);
        return item;
      }),
    );
    for (const chip of chips) chip.querySelector('span').textContent = count[chip.dataset.level];
  };
  for (const chip of chips)
    chip.onclick = () => {
      const on = chip.getAttribute('aria-pressed') !== 'true';
      chip.setAttribute('aria-pressed', on);
      text.classList.toggle(`no-${chip.dataset.level}`, !on);
    };
  let asked = 0;
  const show = async () => {
    const turn = ++asked;
    from.textContent = 'Reading the log…';
    try {
      const word = search.value.trim();
      const query = new URLSearchParams({ source: source.value, search: word, lines: lines.value });
      const got = await ui.api(`/api/server/logs?${query}`);
      if (turn !== asked) return; // another log was chosen meanwhile
      draw(got.lines, word.toLowerCase());
      from.textContent = got.lines.length
        ? `${got.lines.length} lines from ${got.from === 'journal' ? 'the system journal' : got.from}`
        : 'No line found.';
    } catch (e) {
      if (turn !== asked) return;
      draw([], '');
      from.textContent = e.message;
    }
  };
  form.onsubmit = (e) => {
    e.preventDefault();
    show();
  };
  source.onchange = show;
  lines.onchange = show;
  if (sources.length) show();
}
