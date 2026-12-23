// The setup wizard (docs/INSTALLATION.md): shown instead of the panel until the first administrator has
// said what this server is for. api/setup.go checks the answers, worker/job_setup.go does the work.
// Values go through esc().
import { joinDialog } from './nodes.js';

const PAGES = ['Server', 'DNS', 'Name and e-mail', 'Administrators', 'Review'];
const lines = (text) => text.split(/[\s,]+/).filter(Boolean);

export async function setup(app, ui, brand, leave) {
  const { api, esc } = ui;
  let now = await api('/api/setup');
  const c = now.choices || {};
  const a = {
    mode: c.mode || (now.hosting ? 'all' : ''),
    accountServers: c.accountServers || [],
    dns: c.dns || 'accounts',
    dnsServers: c.dnsServers || [],
    hostname: c.hostname || now.hostname || '',
    email: /@localhost(\.|$)|@[^.]*$/.test(now.email || '') ? '' : now.email || '',
    limit: (now.addresses || []).length > 0,
    addresses: now.addresses?.length ? now.addresses : [now.yours].filter(Boolean),
  };
  let page = 0;

  const frame = (title, intro, body, buttons, at = page) => {
    app.innerHTML = `<div class="login"><form class="login-card setup-card" id="setup"><div class="setup-top"><div class="brand" style="color:var(--ink)">${brand}</div><button type="button" class="btn ghost sm" id="setup-out">Sign out</button></div>
      ${at === null ? '' : `<ol class="setup-steps">${PAGES.map((p, i) => `<li${i === at ? ' aria-current="step"' : i < at ? ' class="past"' : ''}>${p}</li>`).join('')}</ol>`}
      <h1 class="login-brand" tabindex="-1" id="setup-title">${title}</h1><p class="login-sub">${intro}</p>
      <div class="alert" id="setup-error" role="alert" hidden></div>${body}<div class="setup-buttons">${buttons}</div></form></div>`;
    document.getElementById('setup-out').onclick = leave.signOut;
    document.getElementById('setup-title').focus();
  };
  const fail = (message) => {
    const box = document.getElementById('setup-error');
    box.textContent = message;
    box.hidden = !message;
    if (message) box.scrollIntoView({ block: 'nearest' });
  };
  const choice = (name, value, checked, title, text) =>
    `<label class="setup-choice"><input type="radio" name="${name}" value="${value}" ${checked ? 'checked' : ''}><span><strong>${title}</strong><small>${text}</small></span></label>`;
  const addressBox = (id, label, list, hint) =>
    `<div class="field" id="${id}-box"><label for="${id}">${label}</label><textarea id="${id}" name="${id}" rows="3" class="mono" spellcheck="false" aria-describedby="${id}-hint">${esc(list.join('\n'))}</textarea><small class="muted" id="${id}-hint">${hint}</small></div>`;
  // The box belongs to one of the two answers above it.
  const follow = (name, value, id) => {
    const show = () => {
      document.getElementById(`${id}-box`).hidden = document.querySelector(`[name=${name}]:checked`)?.value !== value;
    };
    document.querySelectorAll(`[name=${name}]`).forEach((r) => (r.onchange = show));
    show();
  };

  const pages = [
    {
      title: 'What will this server do?',
      intro: 'The panel is installed. Nothing else is, until you press Install on the last page.',
      body: () =>
        choice(
          'mode',
          'all',
          a.mode === 'all',
          'Everything on this server',
          'The panel and the accounts: websites, databases, mail, DNS and FTP. More servers can be added later.',
        ) +
        choice(
          'mode',
          'panel',
          a.mode === 'panel',
          'The panel only',
          'The accounts live on other servers. Each of them gets one command to paste; the panel does the rest.',
        ) +
        addressBox(
          'accountServers',
          'Servers for the accounts',
          a.accountServers,
          'One IP address on each line. Empty, freshly installed machines. You can also add them later.',
        ),
      ready: () => follow('mode', 'panel', 'accountServers'),
      read: (f) => {
        a.mode = f.get('mode') || '';
        a.accountServers = a.mode === 'panel' ? lines(f.get('accountServers')) : [];
        return a.mode ? '' : 'Choose one of the two.';
      },
    },
    {
      title: 'Where should DNS run?',
      intro: 'DNS tells the world which server a domain is on.',
      body: () =>
        choice(
          'dns',
          'accounts',
          a.dns === 'accounts',
          a.mode === 'all' ? 'On this server' : 'On the servers that hold the accounts',
          'Nothing more to set up. The panel opens port 53 there.',
        ) +
        choice(
          'dns',
          'separate',
          a.dns === 'separate',
          'On separate DNS servers',
          'Servers that only answer DNS. They copy the zones by themselves; two are usual.',
        ) +
        addressBox(
          'dnsServers',
          'DNS servers',
          a.dnsServers,
          'One public IP address on each line. The first becomes ns1 of every new domain, the second ns2, and so on.',
        ),
      ready: () => follow('dns', 'separate', 'dnsServers'),
      read: (f) => {
        a.dns = f.get('dns');
        a.dnsServers = a.dns === 'separate' ? lines(f.get('dnsServers')) : [];
        return a.dns === 'separate' && !a.dnsServers.length ? 'Enter the IP address of each DNS server.' : '';
      },
    },
    {
      title: 'Name and e-mail',
      intro: 'How this server is called, and where the panel writes to you.',
      body: () =>
        `<div class="field"><label for="hostname">Host name of this server</label><input id="hostname" name="hostname" value="${esc(a.hostname)}" placeholder="panel.example.com" autocomplete="off" spellcheck="false" aria-describedby="hostname-hint"><small class="muted" id="hostname-hint">A full name that points at this server. When it does already, the panel gets a certificate for it. Left empty, the name stays as it is.</small></div>
         <div class="field"><label for="email">Your e-mail address</label><input id="email" name="email" type="email" value="${esc(a.email)}" placeholder="you@example.com" autocomplete="email" required aria-describedby="email-hint"><small class="muted" id="email-hint">For notices about this server, such as a failed backup.</small></div>`,
      read: (f) => {
        a.hostname = f.get('hostname').trim();
        a.email = f.get('email').trim();
        return '';
      },
    },
    {
      title: 'Where may administrators sign in from?',
      intro: 'This is about administrators only. Resellers and customers sign in from anywhere.',
      body: () =>
        choice(
          'limit',
          'no',
          !a.limit,
          'Anywhere',
          'The password, and two-factor sign-in if you turn it on, protect the panel.',
        ) +
        choice(
          'limit',
          'yes',
          a.limit,
          'Only from these IP addresses',
          'From any other address an administrator is refused, also with the right password.',
        ) +
        addressBox(
          'addresses',
          'Allowed addresses',
          a.addresses,
          `One IP address or network on each line. You are at ${esc(now.yours || '')} now. When your address changes, this command on the server lifts the limit: <code>otono api -X PUT settings/admin-addresses '{"addresses":[]}'</code>`,
        ),
      ready: () => follow('limit', 'yes', 'addresses'),
      read: (f) => {
        a.limit = f.get('limit') === 'yes';
        a.addresses = a.limit ? lines(f.get('addresses')) : a.addresses;
        return a.limit && !a.addresses.length ? 'Enter at least one address, or choose Anywhere.' : '';
      },
    },
    {
      title: 'Review',
      intro: 'Check your answers, then press Install. It takes a few minutes.',
      body: () => {
        const row = (name, value) => `<div><dt>${name}</dt><dd>${esc(value)}</dd></div>`;
        return `<dl class="setup-review">${
          row('This server', a.mode === 'all' ? 'Panel, websites, databases, mail, DNS and FTP' : 'The panel only') +
          (a.mode === 'panel'
            ? row('Servers for the accounts', a.accountServers.join(', ') || 'Added later, on the Servers page')
            : '') +
          row(
            'DNS',
            a.dns === 'separate'
              ? a.dnsServers.join(', ')
              : a.mode === 'all'
                ? 'On this server'
                : 'On the servers that hold the accounts',
          ) +
          row('Host name', a.hostname || 'Stays as it is') +
          row('E-mail', a.email) +
          row('Administrators sign in from', a.limit ? a.addresses.join(', ') : 'Anywhere')
        }</dl>`;
      },
      read: () => '',
    },
  ];
  const show = () => {
    const p = pages[page];
    const last = page === pages.length - 1;
    frame(
      p.title,
      p.intro,
      p.body(),
      `${page ? '<button type="button" class="btn" id="setup-back">Back</button>' : '<span></span>'}<button class="btn primary">${last ? 'Install' : 'Next'}</button>`,
    );
    p.ready?.();
    const read = () => p.read(new FormData(document.getElementById('setup')));
    const back = document.getElementById('setup-back');
    if (back)
      back.onclick = () => {
        read();
        page--;
        show();
      };
    document.getElementById('setup').onsubmit = async (event) => {
      event.preventDefault();
      const wrong = read();
      fail(wrong);
      if (wrong) return;
      if (!last) {
        page++;
        show();
        return;
      }
      const button = event.submitter || document.querySelector('.setup-buttons .primary');
      button.disabled = true;
      try {
        await api('/api/setup', {
          method: 'POST',
          body: JSON.stringify({ ...a, limit: undefined, addresses: a.limit ? a.addresses : [] }),
        });
        progress();
      } catch (error) {
        if (error.shown) return;
        fail(error.message);
        button.disabled = false;
      }
    };
  };

  const MARKS = { done: '✓', failed: '✕', running: '…', waiting: '' };
  const stepList = () =>
    `<ul class="setup-progress">${(now.steps || []).map((s) => `<li class="${esc(s.status)}"><span aria-hidden="true">${MARKS[s.status] || ''}</span><div>${esc(s.label)}<span class="sr-only"> (${esc(s.status)})</span>${s.note ? `<small>${esc(s.note)}</small>` : ''}</div></li>`).join('')}</ul>`;

  // progress: the steps of the job, asked for every two seconds until it ends.
  const progress = async () => {
    let shown = '';
    const draw = () => {
      const list = stepList();
      if (list === shown) return;
      const first = !shown;
      shown = list;
      if (first)
        frame(
          'Installing',
          'You may close this page: the work goes on, and signing in again shows it.',
          `<div id="setup-live" role="status">${list}</div>`,
          '',
          null,
        );
      else document.getElementById('setup-live').innerHTML = list;
    };
    for (;;) {
      try {
        now = await api('/api/setup');
      } catch (error) {
        if (error.shown) return; // signed out: that screen is up
      }
      if (now.status !== 'running') break;
      draw();
      await new Promise((next) => setTimeout(next, 2000));
      if (!document.getElementById('setup')) return;
    }
    if (now.status === 'done') return finished();
    frame(
      'Something did not work',
      'Try again when the reason is gone: what is done already stays done.',
      stepList(),
      '<button type="button" class="btn" id="setup-change">Change my answers</button><button class="btn primary">Try again</button>',
      null,
    );
    document.getElementById('setup-change').onclick = () => {
      page = 0;
      show();
    };
    document.getElementById('setup').onsubmit = async (event) => {
      event.preventDefault();
      page = pages.length - 1;
      show();
      document.getElementById('setup').requestSubmit();
    };
  };

  const finished = () => {
    const others = [
      ...(now.accountServers || []).map((ip) => ({ ip, role: 'hosting', what: 'Accounts' })),
      ...(now.dnsServers || []).map((ip) => ({ ip, role: 'dns', what: 'DNS' })),
    ];
    frame(
      'This server is ready',
      others.length
        ? 'Now connect the other servers: get the command of each and paste it there as root. The Servers page has them too.'
        : 'You can make the first account.',
      stepList() +
        (others.length
          ? `<ul class="setup-others">${others.map((o, i) => `<li><span class="mono">${esc(o.ip)}</span> <span class="muted">${o.what}</span><button type="button" class="btn sm" data-other="${i}">Get command</button></li>`).join('')}</ul>`
          : ''),
      '<span></span><button class="btn primary">Open the panel</button>',
      null,
    );
    document.querySelectorAll('[data-other]').forEach((b) => {
      const o = others[b.dataset.other];
      let id = 0; // a second press makes a new command for the same server
      b.onclick = async () => {
        const made = await joinDialog(
          { ...ui, renderSoon: () => {} },
          id ? { id, role: o.role } : { role: o.role, address: o.ip },
        );
        if (made) id = made;
      };
    });
    document.getElementById('setup').onsubmit = (event) => {
      event.preventDefault();
      leave.open(others.length ? 'nodes' : 'dashboard');
    };
  };

  if (now.status === 'done') return leave.open('dashboard');
  if (now.status === 'open') show();
  else progress();
}
