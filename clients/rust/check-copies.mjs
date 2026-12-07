// SPDX-License-Identifier: MIT
// Checks that vendored copies of pevv-client/src/lib.rs are identical to the canonical one
// (each copy has exactly one extra first line). Usage: node check-copies.mjs <copy> [<copy>...]
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const canonical = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'pevv-client', 'src', 'lib.rs'), 'utf8').replace(/\r\n/g, '\n');
let bad = 0;
for (const p of process.argv.slice(2)) {
  const copy = readFileSync(p, 'utf8').replace(/\r\n/g, '\n');
  const body = copy.slice(copy.indexOf('\n') + 1);
  const same = body === canonical;
  console.log(`${same ? 'same  ' : 'DIFFER'} ${p}`);
  if (!same) bad++;
}
process.exit(bad ? 1 : 0);
