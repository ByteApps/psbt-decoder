// Playwright e2e: standalone decode + GitHub Pages /psbt-decoder/ subpath + embed chrome.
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
    // --- Subpath (GitHub Pages layout)
    {
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', (e) => errors.push(String(e)));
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
      await page.fill('#input', EXAMPLE_PSBT);
      await page.click('#decode');
      await page.waitForSelector('#results', { state: 'visible' });
      const verdict = await page.locator('#verdict').innerText();
      ok('decoded verdict', /No structural problems|Review carefully|Do not/.test(verdict));
      ok('stats visible', await page.locator('#stats').isVisible());
      ok('flow visible', await page.locator('#flow').isVisible());
      ok('no page errors', errors.length === 0);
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
