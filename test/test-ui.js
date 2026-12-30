// UI rendering + static page structure (no browser). Passes on current main.
'use strict';
const fs = require('fs');
const path = require('path');
const { loadModules, makeAssert, mockEl, ROOT } = require('./helpers');
loadModules();
const { Bytes, Psbt, Analysis, UI } = globalThis;
const { eq, ok, exit } = makeAssert();

const fx = require('./fixtures.json');

function decodeFixture(name) {
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx[name])), 'psbt', 'mainnet');
  return { model: m, analysis: Analysis.analyze(m) };
}

// Verdict / stats / checks / inputs / outputs render without throwing
{
  const { model, analysis } = decodeFixture('p2wpkh_unsigned');
  const verdict = mockEl(), stats = mockEl(), flow = mockEl(), money = mockEl(), checks = mockEl();
  const inputs = mockEl(), outputs = mockEl(), scripts = mockEl();
  const hexlegend = mockEl(), hexinfo = mockEl(), hexview = mockEl(), psbtfields = mockEl();
  UI.renderVerdict(verdict, model, analysis);
  UI.renderStats(stats, model, analysis);
  UI.renderFlow(flow, model, analysis);
  UI.renderMoneyBar(money, model, analysis);
  UI.renderChecks(checks, analysis);
  UI.renderInputs(inputs, model);
  UI.renderOutputs(outputs, model);
  // renderScripts touches document.getElementById('n-scripts'); stub a minimal document.
  globalThis.document = { getElementById: () => mockEl() };
  UI.renderScripts(scripts, model);
  UI.renderHex(hexlegend, hexinfo, hexview, model);
  UI.renderPsbtFields(psbtfields, model);
  ok('verdict html', /verdict/.test(verdict.innerHTML) && /No structural problems/.test(verdict.innerHTML));
  ok('stats fee', /Fee/.test(stats.innerHTML));
  ok('flow svg', /<svg/.test(flow.innerHTML));
  const list = flow.innerHTML.slice(flow.innerHTML.indexOf('class="flow-list"'));
  ok('phone list names every input and output in full',
    [...model.inputs, ...model.outputs].every(x => x.address && list.includes(x.address)));
  eq('phone list rows: inputs, outputs and the fee', (list.match(/<li /g) || []).length, model.inputs.length + model.outputs.length + 1);
  ok('checks rows', /class="check/.test(checks.innerHTML));
  ok('input card', /class="card"/.test(inputs.innerHTML));
  ok('output change chip', /chip blue">change/.test(outputs.innerHTML));
  ok('json export', typeof UI.toJSON(model, analysis) === 'string' && UI.toJSON(model, analysis).includes('"status"'));
}

// Signed fixture shows unverified signed chip
{
  const { model, analysis } = decodeFixture('p2wpkh_signed');
  const verdict = mockEl();
  UI.renderVerdict(verdict, model, analysis);
  ok('signed chip', /chip green">Signed</.test(verdict.innerHTML) || />Signed</.test(verdict.innerHTML));
}

// Danger trap paints danger verdict
{
  const { model, analysis } = decodeFixture('trap_hugefee_sighashnone');
  const verdict = mockEl();
  UI.renderVerdict(verdict, model, analysis);
  ok('danger class', /verdict danger/.test(verdict.innerHTML));
  ok('do not sign', /Do not sign/.test(verdict.innerHTML));
}

// Escaping: hostile strings in analysis titles must not inject HTML
{
  const { model } = decodeFixture('p2wpkh_unsigned');
  const a = {
    verdict: 'caution', verdictTitle: '<script>alert(1)</script>', verdictDetail: 'a&b<"\'',
    checks: [{ level: 'warn', title: '<img onerror=1>', detail: 'x"y' }],
    external: 0n, change: 0n, opret: 0n, externalCount: 0, changeCount: 0,
  };
  const verdict = mockEl(), checks = mockEl();
  UI.renderVerdict(verdict, model, a);
  UI.renderChecks(checks, a);
  ok('verdict escaped', !/<script>/.test(verdict.innerHTML) && /&lt;script&gt;/.test(verdict.innerHTML));
  ok('checks escaped', !/<img onerror/.test(checks.innerHTML) && /&lt;img/.test(checks.innerHTML));
}

// Static page: relative assets (byteapps.com /psbt-decoder/ and dustpan.byteapps.com/psbt-decoder/)
{
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const cssLinks = [...html.matchAll(/href="([^"]+\.css)"/g)].map(m => m[1]);
  const scripts = [...html.matchAll(/src="([^"]+\.js)"/g)].map(m => m[1]);
  ok('has stylesheet', cssLinks.includes('css/style.css'));
  ok('css is relative', cssLinks.every(h => !h.startsWith('/') && !h.startsWith('http')));
  ok('scripts relative', scripts.every(s => !s.startsWith('/') && !s.startsWith('http')));
  const order = ['crypto', 'bytes', 'encoding', 'script', 'tx', 'psbt', 'analysis', 'ui', 'app'];
  const got = scripts.map(s => s.replace(/^js\//, '').replace(/\.js$/, ''));
  eq('script order', got.join(','), order.join(','));
  ok('utxo panel markup', html.includes('id="utxo-panel"') && html.includes('id="fetchprev"'));
  ok('network select', html.includes('id="network"'));
  ok('no CSP unsafe-eval', !/unsafe-eval/.test(html));
  ok('no meta CSP (Dustpan srcdoc inlines CSS/JS)', !/Content-Security-Policy/.test(html));
  ok('no frame-ancestors meta (host controls framing)', !/frame-ancestors/.test(html));
  ok('footer points at ByteApps repo', /href="https:\/\/github\.com\/ByteApps\/psbt-decoder"/.test(html));
  ok('no ObjSal repo link in HTML', !/github\.com\/ObjSal\//.test(html));
  ok('no CNAME (org Pages inherit byteapps.com)', !fs.existsSync(path.join(ROOT, 'CNAME')));
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  ok('README live URL is byteapps.com/psbt-decoder/', /https:\/\/byteapps\.com\/psbt-decoder\//.test(readme));
  ok('README has no objsal.github.io live URL', !/objsal\.github\.io/.test(readme));
  ok('README mentions dustpan.byteapps.com embed', /dustpan\.byteapps\.com/.test(readme));
}

// Embed CSS hides chrome and the optional UTXO/mempool panel (Dustpan embeds).
{
  const css = fs.readFileSync(path.join(ROOT, 'css/style.css'), 'utf8');
  ok('embed hides header', /body\.embed header/.test(css));
  ok('embed hides details', /body\.embed #details-panel/.test(css));
  ok('embed checks collapse', /body\.embed #checks-panel/.test(css));
  ok('embed hides utxo-panel', /body\.embed #utxo-panel/.test(css));
}

exit();
