// Moving an account to another server (docs/REMOTE_NODES.md), administrators. Loaded by app.js on
// first use.

export async function accountTransfer(a, ui) {
  const { api, esc, field, openModal, toast } = ui;
  const url = `/api/accounts/${a.id}/transfer`;
  const d = await api(url);
  if (d.oldCopy?.away) {
    openModal(
      `Old copy of ${a.domain}`,
      `Its old copy is on ${d.oldCopy.server}, which does not answer.`,
      '<p>If that server is only off for a while, wait for it: the copy can then be deleted, and mail that is kept there is brought over.</p><p>If it is gone for good, the panel can forget the copy. The account can then be moved or deleted again. Should the server come back, the copy is still on it.</p>',
      async () => {
        await api(`${url}?forget=1`, { method: 'DELETE' });
        toast('The panel has forgotten the old copy');
        ui.renderPage();
      },
      'Forget the old copy',
    );
    return;
  }
  if (d.oldCopy) {
    openModal(
      `Old copy of ${a.domain}`,
      `This account moved here on ${new Date(d.oldCopy.movedAt).toLocaleString()}. Its old copy on ${d.oldCopy.server} is suspended; mail that still arrives there is brought over every 10 minutes.`,
      '<p>Delete it once the new addresses are known everywhere, about a day after the move. The files, databases and mail on the old server are then gone, and the account can move again.</p>',
      async () => {
        await api(url, { method: 'DELETE' });
        toast('Deleting the old copy');
        ui.activity.kick();
      },
      'Delete the old copy',
    );
    return;
  }
  const list = (items) => `<ul class="small">${items.map((p) => `<li>${esc(p)}</li>`).join('')}</ul>`;
  const open = d.servers.filter((s) => !s.problems.length);
  const closed = d.servers.filter((s) => s.problems.length);
  const blocked = d.problems.length || !open.length;
  openModal(
    `Move ${a.domain} to another server`,
    'Copies files, databases, mail, certificates, cron jobs and settings.',
    (d.problems.length ? `<p>This account cannot move now:</p>${list(d.problems)}` : '') +
      (d.servers.length ? '' : '<p>The panel has no other server: add one on the Servers page.</p>') +
      (blocked
        ? ''
        : field(
            'nodeId',
            'New server',
            open[0].id,
            'text',
            true,
            open.map((s) => ({ value: s.id, label: `${s.name} (${s.address})` })),
          ) +
          `<label class="small" style="display:flex;gap:7px;align-items:center"><input type="checkbox" name="moveDns" ${d.dnssec ? 'disabled' : ''}> Move its DNS zones too</label>
          <p class="small muted">${d.dnssec ? 'A zone is signed (DNSSEC), so the zones stay. ' : ''}Leave this off when the domains keep their name servers: the zones stay where they are and get the new address.</p>
          <ul class="small"><li>The sites, mailboxes and databases are closed while the account is copied.</li>
          <li>Visitors can reach the old server until the DNS records expire, usually a few hours. They see a page that says so.</li>
          <li>Records at another DNS provider must be changed there by hand.</li>
          <li>If the move fails, the account opens again where it was.</li></ul>`) +
      closed
        .map((s) => `<p class="small"><strong>${esc(s.name)}</strong> cannot take it:</p>${list(s.problems)}`)
        .join(''),
    async (v) => {
      await api(url, {
        method: 'POST',
        body: JSON.stringify({ nodeId: Number(v.nodeId), moveDns: v.moveDns === 'on' }),
      });
      toast('Moving the account');
      ui.activity.kick();
      ui.renderPage();
    },
    'Move account',
  );
  if (blocked) document.querySelector('#modal-form button[type=submit]').disabled = true;
}
