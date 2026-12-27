// Standard pages (docs/WEB_SERVER.md) for the administrator and for resellers, and the picture
// tools of the File Manager (docs/FILE_MANAGER.md). Loaded on first use. Every value is escaped.

const j = (method, body) => ({ method, body: JSON.stringify(body) });

const KINDS = {
  newsite: {
    tab: 'New website',
    what: 'The first page of a new hosting account, until the customer uploads a website.',
    unset: 'Nothing is set: new accounts get a plain page with their domain name.',
    reset: 'New accounts get the plain page with their domain name again.',
    note: 'It is put into accounts created from now on. Pages that existing accounts have do not change.',
  },
  suspended: {
    tab: 'Suspended account',
    what: 'What visitors see on every website of a suspended account.',
    unset: 'Nothing is set: visitors get the web server’s own “Forbidden” page.',
    reset:
      'Sites that show your page now get the standard text. Accounts suspended later show the web server’s own page.',
    note: 'Accounts suspended from now on show it. Visitors and search engines still get the answer “403 Forbidden”.',
  },
  catchall: {
    tab: 'Unknown domain',
    what: 'What visitors see when a domain points to this server, but no website is set up for it.',
    unset: 'Nothing is set: visitors get the web server’s own page.',
    reset: 'Visitors get the web server’s own page again.',
    note: 'It also answers when somebody opens the server’s IP address or its own name. Pictures must come from another address, or be inside the page.',
  },
};

let current = 'newsite'; // the tab stays while the page is drawn again after a save

export async function webPages(content, ui) {
  const { esc } = ui;
  const reseller = ui.state.user.role === 'reseller';
  const base = reseller ? '/api/reseller/web-pages' : '/api/server/web-pages';
  const data = await ui.api(base);
  const page = data.pages.find((p) => p.kind === current) || data.pages[0];
  current = page.kind;
  const kind = KINDS[current];
  const unset = reseller ? 'Nothing is set: your customers get the page of the server’s administrator.' : kind.unset;
  content.innerHTML =
    ui.head(
      'Standard pages',
      reseller
        ? 'The pages your customers’ visitors see when there is no website to show.'
        : 'The pages visitors see when there is no website to show.',
    ) +
    `<div class="tabs" role="tablist">${data.pages.map((p) => `<button class="tab" role="tab" aria-selected="${p.kind === current}" data-wp-tab="${esc(p.kind)}">${esc(KINDS[p.kind].tab)}</button>`).join('')}</div>
    <div class="card" style="margin-top:14px">
      <h2>${esc(kind.tab)}</h2>
      <p>${esc(kind.what)}</p>
      <p class="small muted">${esc(page.set ? 'Your own page is in use.' : unset)} ${esc(kind.note)}</p>
      <form id="wp-form">
        <div class="field"><label for="wp-content">Page (HTML)</label><textarea id="wp-content" class="mono" rows="18" spellcheck="false" required>${esc(page.set ? page.content : page.standard)}</textarea></div>
        <p class="small muted">Write <code>{{domain}}</code> where the domain name belongs and <code>{{contact}}</code> for the contact address below. At most ${Math.round(data.maxBytes / 1024)} KB; PHP and other server code is refused.</p>
        <div class="field"><label for="wp-contact">Contact email address (visitors see it only where the page has {{contact}})</label><input id="wp-contact" type="email" value="${esc(page.contact)}"></div>
        ${
          current === 'suspended' && data.suspendedAccounts
            ? `<label class="small" style="display:block;margin-bottom:12px"><input type="checkbox" id="wp-now"> Also show it on the websites of the ${esc(data.suspendedAccounts)} account(s) suspended now. This writes new web server settings for those websites.</label>`
            : ''
        }
        <button class="btn primary">Save</button>
        <button type="button" class="btn" id="wp-preview">Preview</button>
        <button type="button" class="btn" id="wp-standard">Start from the standard text</button>
        ${page.set ? '<button type="button" class="btn danger" id="wp-reset">Remove my page</button>' : ''}
      </form>
    </div>
    <div class="card" style="margin-top:14px" id="wp-shown" hidden>
      <h2>Preview</h2>
      <p class="small muted">For the domain example.com. Scripts and pictures from other websites do not run or load in the preview.</p>
      <iframe id="wp-frame" title="Preview of the page" sandbox="" referrerpolicy="no-referrer" style="width:100%;height:440px;border:1px solid var(--line);border-radius:6px;background:#fff"></iframe>
    </div>`;
  const $ = (id) => document.getElementById(id);
  const values = () => ({ content: $('wp-content').value, contact: $('wp-contact').value.trim() });
  const changed = () =>
    $('wp-content').value !== $('wp-content').defaultValue || $('wp-contact').value !== $('wp-contact').defaultValue;
  const run = async (button, work) => {
    button.disabled = true;
    try {
      await work();
    } catch (error) {
      ui.toast(error.message);
    }
    button.disabled = false;
  };
  content.querySelectorAll('[data-wp-tab]').forEach((b) => {
    b.onclick = () => {
      if (b.dataset.wpTab === current || (changed() && !confirm('Leave without saving your changes?'))) return;
      current = b.dataset.wpTab;
      ui.renderPage();
    };
  });
  const preview = async () => {
    // The server fills the page in, so the preview is what visitors get. The frame has an empty
    // sandbox: no scripts, no forms, no access to the panel.
    const r = await ui.api(`${base}/preview`, j('POST', { kind: current, ...values() }));
    $('wp-frame').srcdoc = r.html;
    $('wp-shown').hidden = false;
  };
  $('wp-preview').onclick = (e) =>
    run(e.target, async () => {
      await preview();
      $('wp-shown').scrollIntoView({ block: 'nearest' });
    });
  $('wp-standard').onclick = () => {
    if (changed() || page.set) {
      if (!confirm('Replace the text in the editor with the standard text? Nothing is saved yet.')) return;
    }
    $('wp-content').value = page.standard;
  };
  $('wp-form').onsubmit = (e) => {
    e.preventDefault();
    run(e.submitter || e.target.querySelector('.primary'), async () => {
      await ui.api(`${base}/${current}`, j('PUT', { ...values(), showNow: !!$('wp-now')?.checked }));
      ui.toast('Saved');
      ui.renderPage();
    });
  };
  if ($('wp-reset'))
    $('wp-reset').onclick = (e) => {
      const after = reseller ? 'Your customers get the page of the server’s administrator again.' : kind.reset;
      if (!confirm(`Remove your page?\n\n${after}`)) return;
      run(e.target, async () => {
        await ui.api(`${base}/${current}`, { method: 'DELETE' });
        ui.toast('Removed');
        ui.renderPage();
      });
    };
}

const pictureRE = /\.(jpe?g|png|gif|webp)$/i;

// canEditImages: the chosen items of the File Manager are pictures, or one folder.
export const canEditImages = (list) =>
  (list.length === 1 && list[0].type === 'dir') || list.some((f) => f.type === 'file' && pictureRE.test(f.name));

const size = (b) => (b >= 1 << 20 ? `${(b / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1024))} KB`);

// imageTools: the dialog. post is the File Manager's own (it adds the account for an administrator).
export function imageTools(list, post, ui) {
  const { esc, field } = ui;
  const folder = list.length === 1 && list[0].type === 'dir';
  const what = folder ? `all pictures in ${list[0].name}` : list.length === 1 ? list[0].name : `${list.length} files`;
  ui.openModal(
    `Pictures: ${what}`,
    'For JPEG, PNG and GIF. Your original pictures stay, unless you choose to replace them.',
    field('action', 'What to do', 'thumbs', 'select', true, [
      { value: 'thumbs', label: 'Make thumbnails in a subfolder' },
      { value: 'resize', label: 'Make pictures smaller' },
      { value: 'convert', label: 'Change the format' },
    ]) +
      `<div data-img-for="thumbs resize"><div class="grid cols-2">${field('width', 'Maximum width (pixels)', 300, 'number')}${field('height', 'Maximum height (pixels)', 300, 'number')}</div><p class="small muted">The proportions stay, and a picture is never made larger.</p></div>
      <div data-img-for="thumbs">${field('folder', 'Subfolder for the thumbnails', 'thumbnails')}</div>
      <div data-img-for="convert">${field('format', 'New format', 'jpeg', 'select', true, [
        { value: 'jpeg', label: 'JPEG (photos)' },
        { value: 'png', label: 'PNG (drawings, transparent pictures)' },
        { value: 'gif', label: 'GIF (few colours)' },
      ])}</div>
      <div data-img-for="resize convert"><label class="small"><input type="checkbox" name="replace"> Replace my original pictures. This cannot be undone.</label></div>
      <p class="small muted">New pictures do not keep the camera’s details, such as the place and the date.</p>`,
    async (v) => {
      const button = document.querySelector('#modal-form button[type=submit]');
      button.textContent = 'Working…';
      try {
        const r = await post('images', {
          paths: list.map((f) => f.path),
          action: v.action,
          width: Number(v.width) || 0,
          height: Number(v.height) || 0,
          folder: (v.folder || '').trim(),
          format: v.format,
          replace: v.action !== 'thumbs' && !!v.replace,
        });
        ui.renderPage();
        report(r, ui);
      } finally {
        button.textContent = 'Start';
      }
    },
    'Start',
  );
  const form = document.getElementById('modal-form');
  const { action, width, height } = form.elements;
  const show = () => {
    form.querySelectorAll('[data-img-for]').forEach((part) => {
      part.hidden = !part.dataset.imgFor.split(' ').includes(action.value);
      part.querySelectorAll('input').forEach((i) => (i.disabled = part.hidden)); // else a hidden required field blocks the form
    });
    const thumbs = action.value === 'thumbs';
    if (thumbs !== show.thumbs) width.value = height.value = thumbs ? 300 : 1600;
    show.thumbs = thumbs;
  };
  action.onchange = show;
  show.thumbs = true;
  show();
}

// report lists what was done with each picture, or why nothing was.
function report(r, ui) {
  const { esc } = ui;
  const done = r.results.filter((x) => x.output).length;
  ui.openModal(
    done ? `Done: ${done} of ${r.results.length}` : 'No picture was changed',
    r.stopped ? `Stopped early: ${r.stopped}` : '',
    `<div class="table-wrap" style="max-height:50vh;overflow:auto"><table><thead><tr><th>Picture</th><th>Result</th></tr></thead><tbody>${r.results
      .map(
        (x) =>
          `<tr><td>${esc(x.name)}</td><td class="small" data-i18n>${x.output ? `${esc(x.output)}, ${esc(x.width)} × ${esc(x.height)}, ${esc(size(x.before))} → ${esc(size(x.after))}${x.reason ? `; <span data-i18n>${esc(x.reason)}</span>` : ''}` : `Skipped: ${esc(x.reason)}`}</td></tr>`,
      )
      .join('')}</tbody></table></div>`,
    async () => {},
    'Close',
  );
  document.getElementById('cancel').hidden = true;
}
