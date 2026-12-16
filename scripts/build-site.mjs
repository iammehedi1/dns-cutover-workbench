// Builds the static Pages workbench into site/. All paths are relative, so it works under /dns-cutover-workbench/.
// Sample reports come from test/snapshots, which the test suite and the CLI smoke test both check against the code.
import { build } from 'esbuild';
import { cpSync, mkdirSync, readdirSync, rmSync } from 'node:fs';

rmSync('site', { recursive: true, force: true });
mkdirSync('site/samples', { recursive: true });
for (const f of ['index.html', 'styles.css']) cpSync(`web/${f}`, `site/${f}`);
cpSync('web/fonts', 'site/fonts', { recursive: true });
for (const f of readdirSync('test/snapshots')) cpSync(`test/snapshots/${f}`, `site/samples/${f}`);
cpSync('fixtures/sample-cutover.json', 'site/samples/sample-run.json');
await build({ entryPoints: ['web/app.ts'], bundle: true, format: 'esm', target: 'es2022', minify: true, sourcemap: false, outfile: 'site/app.js', logLevel: 'warning' });
console.log('Built site/');
