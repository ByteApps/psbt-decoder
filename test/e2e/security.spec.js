// Security e2e: embed must not expose UTXO fetch; postMessage loads only from parent.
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
const EXAMPLE_PSBT = fs.readFileSync(path.join(__dirname, '../example1.psbt.b64'), 'utf8').trim();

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
    // Embed + raw tx: Input amounts / mempool fetch must not be shown
    {
      const page = await context.newPage();
      await page.goto(`${pagesBase}?embed=1#${EXAMPLE_TX}`, { waitUntil: 'networkidle' });
      await page.waitForSelector('#results', { state: 'visible' });
      const utxoVisible = await page.locator('#utxo-panel').isVisible();
      ok('embed hides utxo-panel for raw tx', !utxoVisible);
      // Even if display were toggled by JS, CSS !important must win — check computed style
      const display = await page.locator('#utxo-panel').evaluate((el) => getComputedStyle(el).display);
      ok('embed utxo computed display none', display === 'none');
      await page.close();
    }

    // postMessage: only window.parent may load
    {
      const page = await context.newPage();
      // Open embed without hash data so results start hidden
      await page.goto(`${pagesBase}?embed=1`, { waitUntil: 'networkidle' });
      // Simulate a hostile same-page MessageEvent (source !== parent). In a real
      // iframe, parent === embedder; here we are top-level so parent === window,
      // so we dispatch with an explicit non-parent source via an iframe child.
      const loadedFromHostile = await page.evaluate(async (hex) => {
        return await new Promise((resolve) => {
          const iframe = document.createElement('iframe');
          iframe.sandbox = 'allow-scripts';
          // Child frame posts psbt-decoder:load to us — must be ignored (source !== parent of *this* page's listener... 
          // Our listener is on the embed page; e.source would be the child iframe, not window.parent.
          iframe.srcdoc = `<script>
            parent.postMessage({ type: 'psbt-decoder:load', hex: '${hex}', network: 'mainnet' }, '*');
          </script>`;
          document.body.appendChild(iframe);
          setTimeout(() => {
            const results = document.getElementById('results');
            const shown = results && results.style.display !== 'none' && getComputedStyle(results).display !== 'none';
            // Also check input was not filled
            const input = document.getElementById('input');
            resolve(!!(shown && input && input.value === hex));
          }, 400);
        });
      }, EXAMPLE_PSBT);
      ok('rejects load from non-parent frame', !loadedFromHostile);
      await page.close();
    }

    // postMessage from parent accepted (Dustpan offline path)
    {
      // Same-origin wrapper so CSP frame-ancestors 'self' allows the embed.
      const page = await context.newPage();
      const url = `${base}/embed-wrapper.html?network=mainnet&hex=${encodeURIComponent(EXAMPLE_PSBT)}`;
      await page.goto(url, { waitUntil: 'networkidle' });
      const frame = page.frameLocator('#dec');
      await frame.locator('#results').waitFor({ state: 'visible', timeout: 8000 });
      ok('accepts load from embedding parent', true);
      const hasVerdict = await frame.locator('#verdict').innerText();
      ok('parent load decoded', /structural|Review|Do not|sign/i.test(hasVerdict));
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
