#!/usr/bin/env node
// Renders one ready-made PDF per deployment method from /microsoft-sentinel/build-guide/
// using Playwright Chromium print-to-PDF and writes them into --out.
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, resolve, sep } from 'node:path';
import { homedir } from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.woff2': 'font/woff2',
  '.pdf': 'application/pdf',
  '.txt': 'text/plain; charset=utf-8',
};

const METHODS = ['portal', 'installer', 'bicep', 'manual'];

function parseArgs(argv) {
  const out = { dist: 'site/dist', base: '/absec-destinations', outDir: 'artifacts/sentinel-guides-pdf' };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--dist' && argv[i + 1]) out.dist = argv[++i];
    else if (argv[i] === '--base' && argv[i + 1]) out.base = argv[++i];
    else if (argv[i] === '--out' && argv[i + 1]) out.outDir = argv[++i];
  }
  out.base = '/' + out.base.replace(/^\/+|\/+$/g, '');
  if (out.base === '/') out.base = '';
  return out;
}

async function loadPlaywright() {
  try {
    return await import('playwright');
  } catch {
    const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
    const candidate = resolve(repoRoot, 'site/node_modules/playwright/index.mjs');
    return await import(pathToFileURL(candidate).href);
  }
}

function findCachedChromium(pwExecutable) {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (pwExecutable && existsSync(pwExecutable)) return pwExecutable;
  const cacheDirs = [
    join(homedir(), 'Library/Caches/ms-playwright'),
    join(homedir(), '.cache/ms-playwright'),
  ];
  for (const dir of cacheDirs) {
    if (!existsSync(dir)) continue;
    const entries = readdirSync(dir).filter((n) => n.startsWith('chromium-')).sort().reverse();
    for (const e of entries) {
      const macBin = join(dir, e, 'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing');
      const macX64 = join(dir, e, 'chrome-mac/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing');
      const linBin = join(dir, e, 'chrome-linux/chrome');
      for (const b of [macBin, macX64, linBin]) {
        if (existsSync(b)) return b;
      }
    }
  }
  return undefined;
}

function serveDist(distDir, base) {
  return new Promise((resolvePromise) => {
    const server = createServer((req, res) => {
      const urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
      let relPath = urlPath;
      if (base && relPath.startsWith(base)) relPath = relPath.slice(base.length) || '/';
      const root = resolve(distDir);
      let filePath = resolve(root, '.' + (relPath.startsWith('/') ? relPath : '/' + relPath));
      if (filePath !== root && !filePath.startsWith(root + sep)) {   // never serve outside dist
        res.statusCode = 404;
        res.end('Not found');
        return;
      }
      if (existsSync(filePath) && statSync(filePath).isDirectory()) {
        filePath = join(filePath, 'index.html');
      }
      if (!existsSync(filePath) || !statSync(filePath).isFile()) {
        res.statusCode = 404;
        res.end('Not found');
        return;
      }
      res.setHeader('Content-Type', MIME[extname(filePath).toLowerCase()] || 'application/octet-stream');
      res.end(readFileSync(filePath));
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolvePromise({ server, port: addr.port });
    });
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const distDir = resolve(args.dist);
  const outDir = resolve(args.outDir);
  mkdirSync(outDir, { recursive: true });

  const guideHtml = join(distDir, 'microsoft-sentinel/build-guide/index.html');
  if (!existsSync(guideHtml)) {
    console.error(`Missing ${guideHtml}`);
    process.exit(1);
  }

  const { chromium } = await loadPlaywright();
  const executablePath = findCachedChromium(chromium.executablePath());
  const { server, port } = await serveDist(distDir, args.base);
  const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });

  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    await context.route(/^https:\/\/fonts\.(?:googleapis|gstatic)\.com\//, (route) => route.abort());
    const page = await context.newPage();

    for (const method of METHODS) {
      const url = `http://127.0.0.1:${port}${args.base}/microsoft-sentinel/build-guide/?method=${method}&sections=all`;
      await page.goto(url, { waitUntil: 'networkidle' });
      await page.evaluate(async () => { await document.fonts.ready; });

      const visibleMethods = await page.evaluate(() =>
        [...document.querySelectorAll('[data-method]')].filter((el) => !el.hidden).map((el) => el.getAttribute('data-method'))
      );
      if (visibleMethods.length !== 1 || visibleMethods[0] !== method) {
        throw new Error(`Expected visible method [${method}], got [${visibleMethods.join(', ')}]`);
      }

      const pdfPath = join(outDir, `abstract-sentinel-guide-${method}.pdf`);
      await page.pdf({
        path: pdfPath,
        format: 'Letter',
        printBackground: true,
        preferCSSPageSize: true,
      });

      const bytes = readFileSync(pdfPath);
      if (!bytes.subarray(0, 5).equals(Buffer.from('%PDF-')) || bytes.length < 10000) {
        throw new Error(`Invalid PDF generated at ${pdfPath} (${bytes.length} bytes)`);
      }
      console.log(`built PDF: ${pdfPath} (${bytes.length} bytes)`);
    }
    await context.close();
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
