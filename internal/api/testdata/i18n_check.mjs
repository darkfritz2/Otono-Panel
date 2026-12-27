// Checks the text lookup of web/i18n.js: node internal/api/testdata/i18n_check.mjs
// Not in web/: every file there is served by the panel.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { pickLanguage, setMessages, translate } from '../web/i18n.js';

let checks = 0;
const is = (text, want) => {
  assert.equal(translate(text), want);
  checks++;
};

setMessages({
  Save: 'Speichern',
  'Not found': 'Nicht gefunden',
  'Delete {name}?': '{name} löschen?',
  'Delete {count} files?': '{count} Dateien löschen?',
  'Move {name} to {server}': 'Auf {server} kommt {name}',
  '{name} is not a domain': '{name} ist keine Domain',
  'Started: {error}': 'Gestartet: {error}',
  'installed {version}': 'installiert {version}',
  'latest {version}': 'neueste {version}',
  'No key for {{contact}} yet': 'Noch kein Schlüssel für {{contact}}',
  '{ip}': '{ip}',
});

is('Save', 'Speichern');
is('\n  Save ', '\n  Speichern ');
is('Not\n   found', 'Nicht gefunden');
is('Something else', 'Something else'); // unknown: as it is
is('', '');

is('Delete a.txt?', 'a.txt löschen?');
is('Delete\n  a.txt?', 'a.txt löschen?');
is('Delete ?', 'Delete ?'); // an empty value is no match
is('Delete 3 files?', '3 Dateien löschen?'); // the most exact text wins
is('Delete 1,204 files?', '1,204 Dateien löschen?');
is('Delete old files?', 'old files löschen?'); // {count} takes a number only
is('Move a to b', 'Auf b kommt a'); // another order in the translation

// A value is data: it is not translated, not filled in again, and markup in it is left to esc().
is('Delete Save?', 'Save löschen?');
is('Delete {name}?', '{name} löschen?');
is('Move {server} to {name}', 'Auf {name} kommt {server}');
is("Delete $& $1 $'?", "$& $1 $' löschen?");
is('Delete <img src=x onerror=alert(1)>?', '<img src=x onerror=alert(1)> löschen?');
is('Delete a\n- b?', 'a\n- b löschen?'); // its line breaks stay

// Only {error} is a text of the panel, at any depth.
is('Started: Not found', 'Gestartet: Nicht gefunden');
is('Started: x is not a domain', 'Gestartet: x ist keine Domain');
is('Started: exit status 1', 'Gestartet: exit status 1');

is('installed 1.2 · latest 1.3 · odd', 'installiert 1.2 · neueste 1.3 · odd'); // facts, one by one
is('· Save', '· Speichern');
is('No key for {{contact}} yet', 'Noch kein Schlüssel für {{contact}}');

// A long text of someone else must not hold up the page.
const start = performance.now();
translate(`Move ${' to is not a domain'.repeat(20000)} x`);
translate('Started: '.repeat(440)); // {error} in {error} in ...
translate('Started: '.repeat(100000));
assert.ok(performance.now() - start < 2000, 'the lookup is slow on a long text');
checks++;

const codes = ['de', 'nb', 'pt-BR', 'pt-PT', 'zh-CN', 'zh-TW', 'ro'];
for (const [wanted, want] of [
  [['de-AT', 'en'], 'de'],
  [['pt-BR'], 'pt-BR'],
  [['pt-PT'], 'pt-PT'],
  [['zh-HK'], 'zh-TW'],
  [['zh'], 'zh-CN'],
  [['nn-NO'], 'nb'],
  [['xx', 'ro-RO'], 'ro'],
  [['en-GB', 'de'], 'en'], // English comes first for this person
  [['not a tag', 'ro'], 'ro'],
  [[], 'en'],
]) {
  assert.equal(pickLanguage(wanted, codes), want, wanted.join());
  checks++;
}

// Every text with values in the real files comes back as its own translation.
const dir = new URL('../locales/', import.meta.url);
for (const file of readdirSync(dir)) {
  const { messages } = JSON.parse(readFileSync(new URL(file, dir), 'utf8'));
  setMessages(messages);
  for (const [key, text] of Object.entries(messages)) {
    if (!/(?<!\{)\{\w+\}(?!\})/.test(key)) continue;
    const fill = (s) => s.replace(/(?<!\{)\{(\w+)\}(?!\})/g, (_, name) => (/^count/.test(name) ? '12' : `q-${name}-z`));
    is(fill(key), fill(text));
  }
}
console.log(`i18n: ${checks} checks passed`);
