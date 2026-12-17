#!/usr/bin/env node
/**
 * Build the headless PEVV program to one Node file: dist-headless/pevv-headless.mjs
 *
 *   npm run build:headless
 *   node dist-headless/pevv-headless.mjs --help
 *
 * One bundle (Argon2id WebAssembly included) so a machine that only runs the vault needs Node 20+ and this file, not the
 * repository or node_modules. Also builds dist-headless/pevv-fixture.mjs, a test tool that makes a vault of made-up values (other projects' tests use it).
 * Exports `buildHeadless(outfile, kind)` for the tests.
 */
import { build } from 'esbuild';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

/** `kind` 'fixture' builds the test tool (src/pevv/headless/fixture.ts) instead of the program. */
export async function buildHeadless(outfile = fileURLToPath(new URL('../dist-headless/pevv-headless.mjs', import.meta.url)), kind = 'program') {
  await build({
    entryPoints: [`${root}src/pevv/headless/${kind === 'fixture' ? 'fixture' : 'node'}.ts`],
    outfile,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    minify: false,
    logLevel: 'warning',
    alias: { '@': `${root}src` },
  });
  return outfile;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(`built ${await buildHeadless()}`);
  console.log(`built ${await buildHeadless(fileURLToPath(new URL('../dist-headless/pevv-fixture.mjs', import.meta.url)), 'fixture')} (test tool)`);
}
