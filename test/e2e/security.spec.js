// Security e2e: embed must not expose the UTXO / mempool fetch panel.
'use strict';
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const { listen } = require('./server');

let fails = 0;
function ok(name, cond) {
  if (!cond) { fails++; console.log('FAIL', name); }
  else console.log('ok  ', name);
}

const EXAMPLE_TX = fs.readFileSync(path.join(__dirname, '../example1.hex'), 'utf8').trim();

(async () => {
  const { server, pagesBase, base } = await listen();
  const browser = await chromium.launch();
  const context = await browser.newContext();
  await context.route('**/*', async (route) => {
    const url = route.request().url();
    if (url.startsWith(base)) return route.continue();
    return route.abort();
  });

  try {
    {
      const page = await context.newPage();
      await page.goto(`${pagesBase}?embed=1#${EXAMPLE_TX}`, { waitUntil: 'networkidle' });
      await page.waitForSelector('#results', { state: 'visible' });
      const utxoVisible = await page.locator('#utxo-panel').isVisible();
      ok('embed hides utxo-panel for raw tx', !utxoVisible);
      const display = await page.locator('#utxo-panel').evaluate((el) => getComputedStyle(el).display);
      ok('embed utxo computed display none', display === 'none');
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
