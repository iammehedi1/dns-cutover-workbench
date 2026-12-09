// Builds the static Pages demo into site/. All paths are relative, so it works under /dns-cutover-workbench/.
import { build } from 'esbuild';
import { cpSync, mkdirSync, rmSync } from 'node:fs';

rmSync('site', { recursive: true, force: true });
mkdirSync('site');
cpSync('web/index.html', 'site/index.html');
cpSync('web/styles.css', 'site/styles.css');
cpSync('web/fonts', 'site/fonts', { recursive: true });
cpSync('test/snapshots/sample-report.md', 'site/sample-report.md');
cpSync('test/snapshots/sample-report.json', 'site/sample-report.json');
await build({ entryPoints: ['web/app.ts'], bundle: true, format: 'esm', target: 'es2022', minify: true, outfile: 'site/app.js' });
console.log('Built site/');
