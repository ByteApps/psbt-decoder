#!/usr/bin/env node
// Run every test/test-*.js file (excluding helpers) and fail if any fail.
'use strict';
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const dir = __dirname;
const files = fs.readdirSync(dir)
  .filter(f => /^test-.*\.js$/.test(f))
  .sort();

let failed = 0;
for (const f of files) {
  const p = path.join(dir, f);
  console.log(`\n======== ${f} ========`);
  const r = spawnSync(process.execPath, [p], { stdio: 'inherit' });
  if (r.status !== 0) {
    failed++;
    console.log(`FAILED ${f} (exit ${r.status})`);
  } else {
    console.log(`PASSED ${f}`);
  }
}

if (failed) {
  console.log(`\n${failed} of ${files.length} unit suite(s) failed`);
  process.exit(1);
}
console.log(`\nAll ${files.length} unit suite(s) passed`);
