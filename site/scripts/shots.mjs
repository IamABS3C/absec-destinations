#!/usr/bin/env node
// Screenshots of key wiki pages at 1440 and 720 px wide (dark theme), served from the built site.
//   node scripts/shots.mjs --dist dist --base /absec-destinations --out DIR
// scripts/build-wiki.sh --shots DIR in the source repository runs it after the build.
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { homedir } from 'node:os';

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.mjs': 'text/javascript',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.woff2': 'font/woff2',
  '.pdf': 'application/pdf', '.txt': 'text/plain' };
const PAGES = [
  ['home', ''],
  ['sentinel-walkthrough', 'microsoft-sentinel/walkthrough/'],
  ['sentinel-routes', 'microsoft-sentinel/routes/'],
  ['defender', 'microsoft-defender/'],
  ['m365-apps', 'microsoft-365/graph-and-m365-apps/'],
  ['status', 'status/'],
];
const WIDTHS = [1440, 720];

const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, all) => (v.startsWith('--') ? [...a, [v.slice(2), all[i + 1]]] : a), []));
const dist = resolve(args.dist || 'dist');
const base = '/' + (args.base || '/absec-destinations').replace(/^\/+|\/+$/g, '');
const out = resolve(args.out || 'shots');
mkdirSync(out, { recursive: true });

function chromiumPath() {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  for (const dir of [join(homedir(), 'Library/Caches/ms-playwright'), join(homedir(), '.cache/ms-playwright')]) {
    if (!existsSync(dir)) continue;
    for (const d of readdirSync(dir).filter((x) => x.startsWith('chromium-')).sort().reverse()) {
      for (const exe of ['chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
        'chrome-mac/Chromium.app/Contents/MacOS/Chromium', 'chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
        'chrome-linux/chrome', 'chrome-linux64/chrome']) {
        const p = join(dir, d, exe);
        if (existsSync(p)) return p;
      }
    }
  }
  return undefined;
}

const root = resolve(dist);
const server = createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (!p.startsWith(base)) { res.writeHead(404); return res.end(); }
  p = resolve(dist, '.' + p.slice(base.length));
  if (p !== root && !p.startsWith(root + sep)) { res.writeHead(404); return res.end(); }   // never serve outside dist
  if (existsSync(p) && statSync(p).isDirectory()) p = join(p, 'index.html');
  if (!existsSync(p)) { res.writeHead(404); return res.end('not found'); }
  res.writeHead(200, { 'content-type': MIME[extname(p)] || 'application/octet-stream' });
  res.end(readFileSync(p));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const origin = `http://127.0.0.1:${server.address().port}`;

const { chromium } = await import('playwright');
const browser = await chromium.launch({ executablePath: chromiumPath() });
let n = 0;
try {
  for (const width of WIDTHS) {
    const ctx = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: 'dark' });
    const page = await ctx.newPage();
    for (const [name, path] of PAGES) {
      await page.goto(`${origin}${base}/${path}`, { waitUntil: 'networkidle' });
      await page.waitForTimeout(400);
      const file = join(out, `${name}-${width}.png`);
      await page.screenshot({ path: file, fullPage: false });
      n++;
      console.log(`shot: ${file}`);
    }
    await ctx.close();
  }
} finally {
  await browser.close();
  server.close();
}
console.log(`shots: ${n} screenshots in ${out}`);
