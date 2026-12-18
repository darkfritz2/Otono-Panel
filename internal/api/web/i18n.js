// Interface translations. The pages are written in English; a language is a map from the exact
// English text to its translation (internal/api/locales). Texts are replaced in the page after it
// is drawn, so no page needs a lookup of its own, and a text without a translation stays English.

const ATTRS = ['placeholder', 'title', 'aria-label'];
// Names, files and other data are never translated, even when they read like a label.
const DATA = 'code, pre, textarea, script, style, svg, .mono, .CodeMirror, [data-no-i18n]';
// A table cell holds data, except its buttons, links styled as buttons and status pills.
const CONTROL = 'button, .btn, .badge, label, option';

let messages = new Map();
let observer = null;

// translate returns the text in the chosen language, with the spaces around it kept.
export function translate(text) {
  const key = text.trim();
  const found = key && messages.get(key.replace(/\s+/g, ' '));
  return found ? text.replace(key, () => found) : text;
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
  messages = new Map();
  document.documentElement.lang = 'en';
  if (!/^[a-z]{2,3}(-[A-Z]{2})?$/.test(code || '') || code === 'en') return;
  try {
    const res = await fetch(`/api/i18n/${code}`, { credentials: 'same-origin' });
    if (!res.ok) return;
    messages = new Map(Object.entries((await res.json()).messages || {}));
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
