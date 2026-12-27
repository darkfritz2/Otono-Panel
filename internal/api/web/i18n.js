// Interface translations. The pages are written in English; a language is a map from the exact
// English text to its translation (internal/api/locales). Texts are replaced in the page after it
// is drawn, so no page needs a lookup of its own, and a text without a translation stays English.
// A text with values in it is one entry with a {name} for each: "Delete {name}?" (docs/TRANSLATIONS.md).

const ATTRS = ['placeholder', 'title', 'aria-label', 'label'];
// Names, files and other data are never translated, even when they read like a label.
const DATA = 'code, pre, textarea, script, style, svg, .mono, .CodeMirror, .xterm, [data-no-i18n]';
// A table cell holds data, except its buttons, links styled as buttons, status pills, the line of an
// empty table and what a page marks as the panel's own words (data-i18n).
const CONTROL = 'button, .btn, .badge, label, option, td[colspan].muted, [data-i18n]';
// {name}, but not {{name}}: that one is part of a text.
const VALUE = /(?<!\{)\{(\w+)\}(?!\})/;

let messages = new Map();
let patterns = new Map(); // first word ('' when it holds a value) -> texts with values, the most exact first
let observer = null;
let request = 0;

// setMessages takes the texts of one language: {"English": "translation"}.
export function setMessages(texts) {
  messages = new Map(Object.entries(texts));
  patterns = new Map();
  for (const [key, text] of messages) {
    const parts = key.split(VALUE); // literal, name, literal, name, ..., literal
    const literals = parts.filter((_, i) => i % 2 === 0);
    // A text that is only a placeholder (the name of one, in a form) would match everything.
    if (parts.length < 2 || !/\p{L}/u.test(literals.join(''))) continue;
    const pattern = { literals, names: parts.filter((_, i) => i % 2), size: literals.join('').length, text };
    const word = /^[^\s{]+(?= )/.exec(key)?.[0] || '';
    patterns.set(word, [...(patterns.get(word) || []), pattern]);
  }
  for (const list of patterns.values()) list.sort((a, b) => b.size - a.size);
}

// matchValues returns the values between the literals, each as short as possible, or null. A plain search
// and not a regular expression: a long text of someone else (a mail subject) must not take seconds.
function matchValues(literals, key) {
  const last = literals.length - 1;
  if (!key.startsWith(literals[0]) || !key.endsWith(literals[last])) return null;
  const values = [];
  let at = literals[0].length;
  for (let i = 1; i <= last; i++) {
    const end = i === last ? key.length - literals[i].length : key.indexOf(literals[i], at + 1);
    if (end <= at) return null; // not found, or an empty value
    values.push(key.slice(at, end));
    at = end + literals[i].length;
  }
  return values;
}

// {count} is a number, so "{count} sites" does not take "My sites".
const isCount = (value) => /^\d[\d.,’\s]*$/.test(value);

function lookup(key) {
  const line = key.replace(/\s+/g, ' ');
  const exact = messages.get(line);
  if (exact) return exact;
  if (key.length > 4000) return ''; // command output or a file, not a message
  // As it is first, so the line breaks of a value stay.
  for (const form of line === key ? [key] : [key, line]) {
    for (const word of [form.split(' ', 1)[0], '']) {
      for (const p of patterns.get(word) || []) {
        const found = matchValues(p.literals, form);
        // A value never spans two facts of a line: those are looked up one by one below.
        if (!found || found.some((value) => value.includes(' · '))) continue;
        if (p.names.some((name, i) => /^count\d*$/.test(name) && !isCount(found[i]))) continue;
        // {error}, {error2} are messages of the panel itself; every other value is data and stays as it is.
        const values = p.names.map((name, i) => (/^error\d*$/.test(name) ? translate(found[i]) : found[i]));
        // One pass: a value that reads like {name} is not filled in again.
        return p.text.replace(new RegExp(VALUE, 'g'), (all, name) => values[p.names.indexOf(name)] ?? all);
      }
    }
  }
  // A line of facts ("Installed 1.2 · latest 1.3") is translated fact by fact.
  const facts = key.split(/((?:^|\s)·\s+)/);
  return facts.length > 1 ? facts.map((fact, i) => (i % 2 ? fact : translate(fact))).join('') : '';
}

// translate returns the text in the chosen language, with the spaces around it kept. The result is
// plain text, values included: write it with textContent, or through esc().
export function translate(text) {
  const key = text.trim();
  const found = key && messages.size && lookup(key);
  return found ? text.replace(key, () => found) : text;
}

// The browser's own boxes are outside the page. Each paragraph is a text of its own: names below a
// question stay as they are.
for (const box of ['confirm', 'alert', 'prompt']) {
  const show = globalThis[box]?.bind(globalThis);
  if (show && typeof document !== 'undefined')
    globalThis[box] = (text = '', ...rest) =>
      show(
        String(text)
          .split(/(\n\n)/)
          .map(translate)
          .join(''),
        ...rest,
      );
}

// pickLanguage: the first of the browser's languages that the panel has (codes), else English.
export function pickLanguage(wanted, codes) {
  for (const tag of wanted) {
    let l;
    try {
      l = new Intl.Locale(tag).maximize();
    } catch {
      continue;
    }
    const base = { no: 'nb', nn: 'nb' }[l.language] || l.language;
    const chinese = base === 'zh' ? [l.script === 'Hant' ? 'zh-TW' : 'zh-CN'] : [];
    const code = [`${base}-${l.region}`, ...chinese, base].find((c) => c === 'en' || codes.includes(c));
    if (code) return code;
  }
  return 'en';
}

// browserLanguage: the language of the sign-in page, before the panel knows the user.
export async function browserLanguage() {
  try {
    const list = await (await fetch('/api/i18n')).json();
    return pickLanguage(
      navigator.languages,
      list.languages.map((l) => l.code),
    );
  } catch {
    return 'en';
  }
}

const skipped = (el) => !el || el.closest(DATA) || (el.closest('td') && !el.closest(CONTROL));

function textNode(node) {
  const el = node.parentElement;
  if (skipped(el)) return;
  const out = translate(node.nodeValue);
  if (out === node.nodeValue) return;
  // An option without a value is sent as its text: keep sending the English one.
  if (el.tagName === 'OPTION' && !el.hasAttribute('value')) el.setAttribute('value', el.text);
  node.nodeValue = out;
}

function attributes(el) {
  if (el.closest(DATA) && !el.matches('textarea')) return;
  for (const name of ATTRS) {
    const value = el.getAttribute(name);
    if (!value) continue;
    const out = translate(value);
    if (out !== value) el.setAttribute(name, out);
  }
}

function walk(root) {
  if (root.nodeType === Node.TEXT_NODE) return textNode(root);
  if (root.nodeType !== Node.ELEMENT_NODE) return;
  attributes(root);
  root.querySelectorAll(ATTRS.map((a) => `[${a}]`).join(',')).forEach(attributes);
  const texts = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) textNode(texts.currentNode);
}

// setLanguage loads a language and translates the page from now on. A page already drawn in
// another language needs a reload. On any error the page stays English.
export async function setLanguage(code) {
  observer?.disconnect();
  observer = null;
  const mine = ++request;
  setMessages({});
  document.documentElement.lang = 'en';
  if (!/^[a-z]{2,3}(-[A-Z]{2})?$/.test(code || '') || code === 'en') return;
  try {
    const res = await fetch(`/api/i18n/${code}`, { credentials: 'same-origin' });
    if (!res.ok) return;
    const texts = (await res.json()).messages || {};
    if (mine !== request) return; // the user signed in meanwhile, with a language of their own
    setMessages(texts);
  } catch {
    return;
  }
  if (!messages.size) return;
  document.documentElement.lang = code;
  walk(document.body);
  observer = new MutationObserver((changes) => {
    for (const c of changes) {
      if (c.type === 'characterData') textNode(c.target);
      else if (c.type === 'attributes') attributes(c.target);
      else c.addedNodes.forEach(walk);
    }
    observer?.takeRecords(); // our own replacements
  });
  observer.observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: ATTRS,
  });
}
