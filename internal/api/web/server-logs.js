// The server's logs (docs/SERVER_TOOLS.md), administrators (/serverlogs). Loaded by pages-extra.js on
// first use. Visitors write into these logs: every line is escaped.

export async function serverLogs(content, ui) {
  const { esc } = ui;
  const { sources } = await ui.api('/api/server/logs');
  content.innerHTML =
    ui.head('Server logs', 'The newest lines of each log of the server, the newest first.') +
    `<form class="card" id="sl-form"><div style="display:flex;gap:14px;align-items:end;flex-wrap:wrap">
      <div class="field"><label for="sl-source">Log</label><select id="sl-source">${sources.map((s) => `<option value="${esc(s.key)}">${esc(s.label)}</option>`).join('')}</select></div>
      <div class="field"><label for="sl-search">Search</label><input id="sl-search" type="search" maxlength="200" placeholder="a domain, address or word"></div>
      <div class="field"><label for="sl-lines">Lines</label><select id="sl-lines"><option>200</option><option>500</option><option>2000</option></select></div>
      <button class="btn primary">Show</button></div></form>
    <div class="card" style="margin-top:14px"><p class="small muted" id="sl-from" role="status"></p><pre class="mono small" id="sl-text" tabindex="0" aria-label="Log lines" style="white-space:pre-wrap;overflow-wrap:anywhere;margin:0"></pre></div>
    <p class="small muted">The logs of one site are on its account: Metrics, Raw access logs. Who changed what in the panel is in the Audit log.</p>`;
  const [form, source, search, lines, from, text] = ['form', 'source', 'search', 'lines', 'from', 'text'].map((id) =>
    content.querySelector(`#sl-${id}`),
  );
  let asked = 0;
  const show = async () => {
    const turn = ++asked;
    from.textContent = 'Reading the log…';
    try {
      const query = new URLSearchParams({ source: source.value, search: search.value.trim(), lines: lines.value });
      const got = await ui.api(`/api/server/logs?${query}`);
      if (turn !== asked) return; // another log was chosen meanwhile
      text.textContent = got.lines.join('\n');
      from.textContent = got.lines.length
        ? `${got.lines.length} lines from ${got.from === 'journal' ? 'the system journal' : got.from}`
        : 'No line found.';
    } catch (e) {
      if (turn !== asked) return;
      text.textContent = '';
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
