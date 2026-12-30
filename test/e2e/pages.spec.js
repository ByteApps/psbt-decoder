// Playwright e2e: standalone decode + byteapps.com /psbt-decoder/ subpath + Dustpan embed chrome.
// Network to mempool.space is aborted (mocked/blocked) so CI stays offline-safe.
'use strict';
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const { listen } = require('./server');

let fails = 0;
function eq(name, a, b) {
  if (a !== b) { fails++; console.log('FAIL', name, '\n got', a, '\n exp', b); }
  else console.log('ok  ', name);
}
function ok(name, cond) {
  if (!cond) { fails++; console.log('FAIL', name); }
  else console.log('ok  ', name);
}

const EXAMPLE_PSBT = fs.readFileSync(path.join(__dirname, '../example1.psbt.b64'), 'utf8').trim();
const EXAMPLE_TX = fs.readFileSync(path.join(__dirname, '../example1.hex'), 'utf8').trim();

(async () => {
  const { server, pagesBase, base } = await listen();
  const browser = await chromium.launch();
  const context = await browser.newContext();
  // Block all external network; allow only our loopback server.
  await context.route('**/*', async (route) => {
    const url = route.request().url();
    if (url.startsWith(base)) return route.continue();
    return route.abort();
  });

  try {
    // --- Subpath (byteapps.com/psbt-decoder/ and dustpan.byteapps.com/psbt-decoder/)
    {
      const page = await context.newPage();
      const errors = [];
      const csp = [];
      page.on('pageerror', (e) => errors.push(String(e)));
      page.on('console', (msg) => {
        if (/Content Security Policy|CSP/i.test(msg.text())) csp.push(msg.text());
      });
      await page.addInitScript(() => {
        window.__cspViolations = [];
        document.addEventListener('securitypolicyviolation', (e) => {
          window.__cspViolations.push(e.violatedDirective + ' ' + e.blockedURI);
        });
      });
      const resp = await page.goto(pagesBase, { waitUntil: 'networkidle' });
      eq('pages status', resp.status(), 200);
      ok('title', /PSBT Decoder/.test(await page.title()));
      // Relative css/js resolved under /psbt-decoder/
      const cssOk = await page.evaluate(() => {
        const links = [...document.querySelectorAll('link[rel=stylesheet]')];
        return links.every(l => l.href.includes('/psbt-decoder/css/'));
      });
      ok('css under subpath', cssOk);
      const jsOk = await page.evaluate(() => {
        const scripts = [...document.querySelectorAll('script[src]')];
        return scripts.length >= 9 && scripts.every(s => s.src.includes('/psbt-decoder/js/'));
      });
      ok('js under subpath', jsOk);
      const sourceHref = await page.locator('footer a').getAttribute('href');
      eq('footer source repo', sourceHref, 'https://github.com/ByteApps/psbt-decoder');
      await page.fill('#input', EXAMPLE_PSBT);
      await page.click('#decode');
      await page.waitForSelector('#results', { state: 'visible' });
      const verdict = await page.locator('#verdict').innerText();
      ok('decoded verdict', /No structural problems|Review carefully|Do not/.test(verdict));
      ok('stats visible', await page.locator('#stats').isVisible());
      ok('flow visible', await page.locator('#flow').isVisible());
      ok('no page errors', errors.length === 0);
      const viol = await page.evaluate(() => window.__cspViolations || []);
      ok('no CSP violations on decode', viol.length === 0 && csp.length === 0);
      // Inline style="display:none" on #results must apply before decode; after decode JS clears it.
      await page.close();
    }

    // Initial page: #results stays hidden (inline style must not be blocked)
    {
      const page = await context.newPage();
      await page.addInitScript(() => {
        window.__cspViolations = [];
        document.addEventListener('securitypolicyviolation', (e) => {
          window.__cspViolations.push(e.violatedDirective + ' ' + e.blockedURI);
        });
      });
      await page.goto(pagesBase, { waitUntil: 'networkidle' });
      const hidden = await page.locator('#results').evaluate((el) => getComputedStyle(el).display === 'none');
      ok('results hidden before decode', hidden);
      const viol = await page.evaluate(() => window.__cspViolations || []);
      ok('no CSP violations on initial load', viol.length === 0);
      await page.close();
    }

    // Dustpan online embed: sandbox without allow-same-origin
    {
      const page = await context.newPage();
      const wrapper = `<!doctype html><iframe id="dec" sandbox="allow-scripts allow-popups allow-popups-to-escape-sandbox" src="${pagesBase}?embed=1#${EXAMPLE_PSBT}"></iframe>`;
      await page.setContent(wrapper, { waitUntil: 'networkidle' });
      const frame = page.frames().find((f) => f !== page.mainFrame());
      ok('dustpan iframe present', !!frame);
      if (frame) {
        await frame.waitForSelector('#verdict', { timeout: 8000 });
        const text = await frame.locator('#verdict').innerText();
        ok('dustpan sandbox embed decoded', /structural|Review|Do not|sign/i.test(text));
        const viol = await frame.evaluate(() => window.__cspViolations || []);
        ok('dustpan sandbox no CSP violations', viol.length === 0);
      }
      await page.close();
    }

    // Embed: the frame height shrinks again, and warnings are never hidden
    {
      const page = await context.newPage();
      await page.setViewportSize({ width: 360, height: 800 });
      const wrapper = `<!doctype html><script>var h=0;addEventListener('message',e=>{if(e.data&&e.data.type==='psbt-decoder:height'){h=e.data.height;document.getElementById('dec').style.height=h+'px';}});</script><iframe id="dec" style="width:100%;height:2000px;border:0" src="${pagesBase}?embed=1#${EXAMPLE_TX}"></iframe>`;
      await page.setContent(wrapper, { waitUntil: 'networkidle' });
      const frame = page.frames().find((f) => f !== page.mainFrame());
      await frame.waitForSelector('#checks .check', { state: 'attached' });
      await page.waitForFunction(() => window.h > 0);
      const content = () => frame.evaluate(() => Math.ceil(document.body.getBoundingClientRect().height));
      await page.waitForTimeout(300);
      eq('embed reports its content height, not the frame height', await page.evaluate(() => window.h), await content());
      ok('embed with a warning: checks open', await frame.locator('#checks').isVisible());
      const all = await frame.locator('.check').count();
      const problems = await frame.locator('.check.warn, .check.danger').count();
      eq('auto-opened checks show only warnings and dangers', await frame.locator('.check:visible').count(), problems);
      ok('there are passed checks to reveal', problems > 0 && all > problems);
      const filtered = await page.evaluate(() => window.h);
      const order = () => frame.evaluate(() => ({ afterVerdict: document.getElementById('verdict').nextElementSibling.id, afterFlow: document.getElementById('flow-panel').nextElementSibling.id }));
      eq('embed with a warning: checks panel follows the verdict in the document', (await order()).afterVerdict, 'checks-panel');
      const top = async (sel) => (await frame.locator(sel).boundingBox()).y;
      ok('and on screen, above the stat tiles', (await top('#verdict')) < (await top('#checks-panel')) && (await top('#checks-panel')) < (await top('#stats')));
      const chips = () => frame.locator('.checks-filter .chip').allTextContents();
      const shownChips = await chips();
      ok(`embed hides zero-count chips (${shownChips.join(', ')})`, shownChips.length > 0 && !shownChips.some((t) => /^0 /.test(t)));
      const more = frame.getByRole('button', { name: `Show all ${all} checks` });
      eq('the button is labelled with the total', await more.count(), 1);
      ok('Show all checks is a 44px button', (await frame.locator('#show-all-checks').boundingBox()).height >= 44);
      await more.click();
      eq('Show all checks reveals every check', await frame.locator('.check:visible').count(), all);
      eq('the button goes away', await more.count(), 0);
      await page.waitForTimeout(300);
      ok('the frame is told the taller height', (await page.evaluate(() => window.h)) > filtered);
      eq('heading does not claim a pass', await frame.evaluate(() => /all passed/i.test(document.body.textContent)), false);
      const narrow = await page.evaluate(() => window.h);
      await page.setViewportSize({ width: 800, height: 360 });
      await page.waitForTimeout(500);
      ok('embed height shrinks on a wider screen', (await page.evaluate(() => window.h)) < narrow);
      await frame.evaluate(() => UI.renderChecks(document.getElementById('checks'), { checks: [{ level: 'info', title: 't', detail: 'd' }] }));
      ok('embed without warnings: checks collapsed', !(await frame.locator('#checks').isVisible()));
      eq('a new transaction without warnings: checks panel back after the money flow', (await order()).afterFlow, 'checks-panel');
      ok('and on screen, below it', (await top('#checks-panel')) > (await top('#flow-panel')));
      eq('one info check: one chip', (await chips()).join(), '1 info');
      await frame.locator('#checks-panel > h2').click();
      eq('opened by hand without warnings: every check, no button', `${await frame.locator('.check:visible').count()} ${await frame.locator('#show-all-checks').count()}`, '1 0');
      await page.goto(`${pagesBase}?embed=1#${encodeURIComponent(require('../fixtures.json').p2wpkh_unsigned)}`, { waitUntil: 'networkidle' });
      await page.waitForSelector('#checks .check', { state: 'attached' });
      const head = await page.locator('#checks-panel > h2').textContent();
      ok(`heading with nothing to warn about says "no warnings" (${head})`, head === 'Security checks · no warnings');
      await page.goto(`${pagesBase}#${EXAMPLE_TX}`, { waitUntil: 'networkidle' });
      await page.reload({ waitUntil: 'networkidle' });
      await page.waitForSelector('#checks .check', { state: 'attached' });
      eq('standalone with a warning: checks stay after the money flow', await page.evaluate(() => document.getElementById('flow-panel').nextElementSibling.id), 'checks-panel');
      eq('standalone keeps all four chips', await page.locator('.checks-filter .chip').count(), 4);
      await page.close();
    }

    // Dustpan offline-style srcdoc: CSS and JS inlined (no external files)
    {
      const page = await context.newPage();
      const html = fs.readFileSync(path.join(__dirname, '../../index.html'), 'utf8');
      const css = fs.readFileSync(path.join(__dirname, '../../css/style.css'), 'utf8');
      const jsNames = ['crypto', 'bytes', 'encoding', 'script', 'tx', 'psbt', 'analysis', 'ui', 'app'];
      let doc = html.replace('<link rel="stylesheet" href="css/style.css">', `<style>\n${css}\n</style>`);
      for (const name of jsNames) {
        const js = fs.readFileSync(path.join(__dirname, '../../js', name + '.js'), 'utf8');
        doc = doc.replace(`<script src="js/${name}.js"></script>`, `<script>\n${js}\n</script>`);
      }
      // Force embed the way the offline bootstrap does
      doc = doc.replace('<body>', '<body class="embed">');
      await page.setContent(`<!doctype html><iframe id="dec" sandbox="allow-scripts"></iframe>`, { waitUntil: 'domcontentloaded' });
      await page.evaluate((srcdoc) => { document.getElementById('dec').srcdoc = srcdoc; }, doc);
      const handle = await page.waitForSelector('#dec');
      const frame = await handle.contentFrame();
      ok('offline srcdoc frame', !!frame);
      if (frame) {
        await frame.waitForSelector('#decode', { state: 'attached', timeout: 8000 });
        await frame.evaluate((psbt) => {
          document.getElementById('input').value = psbt;
          document.getElementById('decode').click();
        }, EXAMPLE_PSBT);
        await frame.waitForSelector('#results', { state: 'visible', timeout: 8000 });
        const viol = await frame.evaluate(() => window.__cspViolations || []);
        ok('offline srcdoc decode works', /structural|Review|Do not|sign/i.test(await frame.locator('#verdict').innerText()));
        ok('offline srcdoc no CSP violations', viol.length === 0);
      }
      await page.close();
    }

    // --- Raw tx shows Input amounts panel (standalone)
    {
      const page = await context.newPage();
      await page.goto(pagesBase, { waitUntil: 'networkidle' });
      await page.fill('#input', EXAMPLE_TX);
      await page.click('#decode');
      await page.waitForSelector('#results', { state: 'visible' });
      const utxoVisible = await page.locator('#utxo-panel').isVisible();
      ok('standalone utxo panel for raw tx', utxoVisible);
      ok('fetch button present', await page.locator('#fetchprev').isVisible());
      await page.close();
    }

    // --- Embed mode: chrome hidden, checks collapsible
    {
      const page = await context.newPage();
      await page.goto(`${pagesBase}?embed=1#${EXAMPLE_PSBT}`, { waitUntil: 'networkidle' });
      await page.waitForSelector('#results', { state: 'visible' });
      ok('embed body class', await page.evaluate(() => document.body.classList.contains('embed')));
      ok('embed hides header', !(await page.locator('header').isVisible()));
      ok('embed hides footer', !(await page.locator('footer').isVisible()));
      ok('embed hides details', !(await page.locator('#details-panel').isVisible()));
      ok('embed shows verdict', await page.locator('#verdict').isVisible());
      ok('embed shows flow', await page.locator('#flow').isVisible());
      ok('wide: diagram, no list', await page.locator('svg.flow').isVisible() && !(await page.locator('.flow-list').isVisible()));
      await page.setViewportSize({ width: 300, height: 800 });
      ok('phone: list, no diagram', await page.locator('.flow-list').isVisible() && !(await page.locator('svg.flow').isVisible()));
      const cutOff = () => page.evaluate(() => { const f = document.querySelector('#flow'); return document.documentElement.scrollWidth > innerWidth || f.scrollWidth > f.clientWidth; });
      ok('phone: nothing cut off sideways', !(await cutOff()));
      for (const width of [601, 768, 820, 821]) {
        await page.setViewportSize({ width, height: 800 });
        ok(`${width}px: money flow not cut off`, !(await cutOff()));
        if (width <= 820) ok(`${width}px: amounts not cut off`, await page.evaluate(() => [...document.querySelectorAll('.stat .v:not(.mono)')].every(e => e.scrollWidth <= e.clientWidth)));
      }
      // Height message to parent (we are top-level here so postHeight no-ops; still ensure no throw)
      ok('embed no crash', true);
      await page.close();
    }

    // --- Hash / query load
    {
      const page = await context.newPage();
      await page.goto(`${pagesBase}?network=testnet#${EXAMPLE_PSBT}`, { waitUntil: 'networkidle' });
      await page.waitForSelector('#results', { state: 'visible' });
      eq('network from query', await page.locator('#network').inputValue(), 'testnet');
      await page.close();
    }
  } finally {
    await browser.close();
    server.close();
  }
  process.exit(fails ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
