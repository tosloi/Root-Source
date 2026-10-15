const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { JSDOM } = require('../build/report-test/node_modules/jsdom');
const html = fs.readFileSync('assets/webui/index.html', 'utf8');
const script = fs.readFileSync('assets/webui/app.js', 'utf8');
const dom = new JSDOM(html);
const d = dom.window.document;
let animations = 0, resizes = 0;
dom.window.Element.prototype.animate = () => { ++animations; return { cancel() {} }; };
const context = {
  window: {}, document: d, translations: { en: { searching: 'Searching for javaw.exe' } },
  activeLanguage: 'en', islandSearch: d.querySelector('#island-search'),
  islandCopyLayer: d.querySelector('#island-copy-layer'), islandState: 'searching',
  scanAnnouncement: d.querySelector('#scan-announcement'),
  resizeIsland: () => ++resizes, matchMedia: () => ({ matches: false }),
};
context.islandCopyLayer.dataset.message = 'searching';
vm.runInNewContext(script.slice(script.indexOf('window.rootSetStatus ='), script.indexOf('window.rootScanComplete =')), context);
const status = context.window.rootSetStatus;
status('Memory signatures: 0 / 2691 MB');
const label = context.islandSearch.firstChild;
const current = context.islandSearch.querySelector('[data-memory-current]');
const total = context.islandSearch.querySelector('[data-memory-total]');
assert.ok(current && total);
const enteredAnimations = animations, enteredResizes = resizes;
for (const value of [1, 64, 999, 2184, 2691]) {
  status(`Memory signatures: ${value} / 2691 MB`);
  assert.equal(context.islandSearch.firstChild, label, 'label node must stay in place');
  assert.equal(context.islandSearch.querySelector('[data-memory-current]'), current);
  assert.equal(context.islandSearch.querySelector('[data-memory-total]'), total);
  assert.equal(current.textContent, String(value));
  assert.equal(label.textContent, 'Memory signatures: ');
  assert.equal(animations, enteredAnimations, 'numeric ticks must not animate the whole text');
  assert.equal(resizes, enteredResizes, 'numeric ticks must not resize the pill');
}
status('Checking Java launch settings...');
assert.equal(context.islandSearch.textContent, 'Checking Java launch settings...');
assert.equal(context.islandSearch.querySelector('[data-memory-current]'), null);
assert.ok(animations > enteredAnimations, 'stage changes retain the normal transition');
const links = [...d.querySelectorAll('#socials-links a')];
assert.equal(links.length, 2);
assert.equal(links.find(a => a.dataset.nativeAction === 'website').href, 'https://github.com/tosloi/Root');
assert.equal(links.find(a => a.dataset.nativeAction === 'discord').href, 'https://discord.gg/rootscanner');
assert.equal(d.querySelector('[aria-label="TikTok"]'), null);
assert.ok(links.every(a => a.rel.includes('noopener') && !a.hasAttribute('aria-disabled')));
process.stdout.write('PASS stable memory-stage label/numeric nodes, no per-tick text animation or resizing, next-stage transition, fixed external links and TikTok removal\n');

const dropdownContext = {
  window: {}, document: d, CustomEvent: dom.window.CustomEvent,
  matchMedia: () => ({ matches: true }), requestAnimationFrame: () => 0, cancelAnimationFrame: () => {},
};
vm.runInNewContext(script.slice(0,script.indexOf('const socialMenu ='))+';window.createDropdown=createIconDropdown;',dropdownContext);
const socials = d.querySelector('#socials');
const socialDropdown = dropdownContext.window.createDropdown(socials);
socialDropdown.setOpen(true);
assert.equal(socials.querySelector('.socials-surface').style.height,'136px','two links must use exactly two rows plus padding');
assert.equal(socials.querySelector('.socials-links').style.clipPath,'inset(0 0 0px)');
socialDropdown.setOpen(false);
assert.equal(socials.querySelector('.socials-surface').style.height,'44px');
const languages=d.querySelector('#languages');
const languageDropdown=dropdownContext.window.createDropdown(languages);
languageDropdown.setOpen(true);
assert.equal(languages.querySelector('.socials-surface').style.height,'178px','three language choices retain their own height');
process.stdout.write('PASS social dropdown height follows two remaining links, closes cleanly, and preserves three-choice language menu\n');
