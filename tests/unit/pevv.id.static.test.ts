// @vitest-environment node
/** The account UI's files: only files listed at start-up are served, so no request can reach a file outside the UI folder. */
import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { uiFiles } from '@/pevv/id/server/server';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pevv-id-ui-'));
const ui = path.join(root, 'ui');
fs.mkdirSync(path.join(ui, 'assets', 'fonts'), { recursive: true });
fs.writeFileSync(path.join(ui, 'account.html'), '<!doctype html>');
fs.writeFileSync(path.join(ui, 'assets', 'app.js'), '');
fs.writeFileSync(path.join(ui, 'assets', 'fonts', 'a.woff2'), '');
fs.writeFileSync(path.join(ui, 'secret.json'), '{}');
fs.writeFileSync(path.join(root, 'keys.json'), '{}');

afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

describe('uiFiles', () => {
  const files = uiFiles(ui);

  it('lists the page and every file under assets, nested folders included', () => {
    expect([...files.keys()].sort()).toEqual(['/account.html', '/assets/app.js', '/assets/fonts/a.woff2']);
    expect(files.get('/assets/fonts/a.woff2')).toBe(path.join(path.resolve(ui), 'assets', 'fonts', 'a.woff2'));
  });

  it('has no entry for a file outside assets or for any traversal', () => {
    for (const p of ['/secret.json', '/assets/../secret.json', '/assets/../../keys.json', '/assets/%2e%2e/secret.json', '/assets/', '/assets']) {
      expect(files.has(p)).toBe(false);
    }
  });

  it('is empty but for the page when there is no assets folder', () => {
    const bare = path.join(root, 'bare');
    fs.mkdirSync(bare);
    expect([...uiFiles(bare).keys()]).toEqual(['/account.html']);
  });
});
