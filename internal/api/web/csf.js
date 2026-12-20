// Security › CSF (docs/FIREWALL_2FA.md): CSF's own web interface, the same one its WHM, DirectAdmin
// and Webmin plugins show, in a frame. The panel adds nothing to it. Install, update and the switch
// from firewalld are on the Firewall page.

const card = (title, body) => `<div class="card" style="margin-top:14px"><h2>${title}</h2>${body}</div>`;

export async function csf(content, ui) {
  const { esc } = ui;
  const info = await ui.api('/api/firewall/csf');
  const head = ui.head(
    'CSF',
    `ConfigServer Security & Firewall${info.version ? ` ${info.version}` : ''}, in its own interface.`,
    '<a class="btn" href="/firewall">Install, update or switch firewall</a>',
  );
  if (!info.installed) {
    content.innerHTML =
      head +
      card('CSF is not installed', '<a class="btn primary" href="/firewall">Open the Firewall page to install it</a>');
    return;
  }
  if (!info.uiKey) {
    content.innerHTML =
      head + card('Sign in to the panel', '<p>CSF opens only in a panel session, not with an API token.</p>');
    return;
  }
  const off = info.mode === 'firewalld';
  content.innerHTML = `${head}
    ${off ? '<div class="card"><strong>firewalld is the firewall now.</strong> CSF\'s settings are kept and count once you <a href="/firewall">switch to CSF</a>.</div>' : ''}
    <iframe id="csf-frame" sandbox="allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads" title="ConfigServer Security &amp; Firewall" src="/api/firewall/csf/ui/${esc(encodeURIComponent(info.uiKey))}/index"
      style="display:block;width:100%;height:calc(100vh - 180px);min-height:600px;margin-top:14px;border:1px solid var(--line, #ccc);border-radius:8px;background:#fff"></iframe>`;
}
