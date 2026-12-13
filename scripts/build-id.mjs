#!/usr/bin/env node
/**
 * Build PEVV ID:
 *   dist-id/pevv-id.mjs          the server, one file (needs Node 24.7+ and nothing else)
 *   dist-id/pevv-id-client.mjs   the TypeScript client, one file, for other projects to copy
 *   dist-id/ui/                  the account pages the server serves
 *
 *   npm run build:id            everything
 *   npm run build:id -- --no-ui the two programs only
 */
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

/** `kind` is `server` or `client`. Exported so the tests build the program they run. */
export async function buildId(outfile, kind = 'server') {
  await build({
    entryPoints: [`${root}src/pevv/id/${kind === 'client' ? 'client/index' : 'server/main'}.ts`],
    outfile,
    bundle: true,
    platform: kind === 'client' ? 'neutral' : 'node',
    format: 'esm',
    target: 'es2022',
    mainFields: ['module', 'main'],
    conditions: ['import'],
    minify: false,
    logLevel: 'warning',
    alias: { '@': `${root}src` },
    // Some dependencies are CommonJS and call require() for Node's own modules.
    banner: kind === 'client' ? {} : { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
  });
  return outfile;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(`built ${await buildId(`${root}dist-id/pevv-id.mjs`)}`);
  console.log(`built ${await buildId(`${root}dist-id/pevv-id-client.mjs`, 'client')}`);
  if (!process.argv.includes('--no-ui')) {
    execFileSync(process.execPath, [`${root}node_modules/vite/bin/vite.js`, 'build', '-c', `${root}vite.account.config.ts`], { cwd: root, stdio: 'inherit' });
  }
}
