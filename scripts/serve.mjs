// Serves site/ under the GitHub Pages base path, on loopback only. Anything outside the base path is a 404.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';

const BASE = '/dns-cutover-workbench/';
const PORT = Number(process.env.PORT ?? 10200);
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.json': 'application/json', '.md': 'text/markdown; charset=utf-8', '.txt': 'text/plain; charset=utf-8' };

createServer(async (req, res) => {
  let path;
  try {
    path = decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname);
  } catch {
    return res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' }).end('Bad request');
  }
  if (path === BASE.slice(0, -1)) return res.writeHead(301, { location: BASE }).end();
  if (!path.startsWith(BASE)) return res.writeHead(404).end('Not found');
  const rel = normalize(path.slice(BASE.length) || 'index.html').replace(/^(\.\.[/\\])+/, '');
  try {
    const body = await readFile(join('site', rel.endsWith('/') ? rel + 'index.html' : rel));
    res.writeHead(200, { 'content-type': TYPES[extname(rel)] ?? 'application/octet-stream' }).end(body);
  } catch {
    res.writeHead(404).end('Not found');
  }
}).listen(PORT, '127.0.0.1', () => console.log(`http://127.0.0.1:${PORT}${BASE}`));
