// Tiny static file server for e2e. Serves the repo under /psbt-decoder/ (GitHub Pages layout)
// and also at / for convenience. No directory listing.
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const ROOT = path.join(__dirname, '../..');
const PREFIX = '/psbt-decoder';

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.b64': 'text/plain',
  '.hex': 'text/plain',
};

function safeJoin(root, rel) {
  const p = path.normalize(path.join(root, rel));
  if (!p.startsWith(root)) return null;
  return p;
}

function mapUrl(pathname) {
  let rel = pathname;
  if (rel === '/' || rel === '') rel = '/index.html';
  // E2E-only same-origin wrapper for postMessage parent-load tests
  if (rel === '/embed-wrapper.html') return path.join('test', 'e2e', 'embed-wrapper.html');
  if (rel === PREFIX || rel === PREFIX + '/') return 'index.html';
  if (rel.startsWith(PREFIX + '/')) return rel.slice(PREFIX.length + 1) || 'index.html';
  if (rel.startsWith('/')) return rel.slice(1);
  return rel;
}

function createServer() {
  return http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const rel = mapUrl(u.pathname);
    const file = safeJoin(ROOT, rel);
    if (!file) {
      res.writeHead(403); res.end('forbidden'); return;
    }
    fs.readFile(file, (err, data) => {
      if (err) {
        res.writeHead(err.code === 'ENOENT' ? 404 : 500);
        res.end(err.code === 'ENOENT' ? 'not found' : 'error');
        return;
      }
      const ext = path.extname(file);
      res.writeHead(200, {
        'Content-Type': TYPES[ext] || 'application/octet-stream',
        'Cache-Control': 'no-store',
      });
      res.end(data);
    });
  });
}

async function listen(port = 0) {
  const server = createServer();
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  const addr = server.address();
  return { server, port: addr.port, base: `http://127.0.0.1:${addr.port}`, pagesBase: `http://127.0.0.1:${addr.port}${PREFIX}/` };
}

if (require.main === module) {
  listen(Number(process.env.PORT) || 8765).then(({ port, pagesBase }) => {
    console.log(`serving ${ROOT} at http://127.0.0.1:${port}/ and ${pagesBase}`);
  });
}

module.exports = { listen, PREFIX, ROOT };
