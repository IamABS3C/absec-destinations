#!/usr/bin/env node
// Checks every built Starlight page at 1024, 1280 and 1440 px wide, in light and dark mode:
// verifies the header and logo elements are visible, loaded, unclipped against both the viewport
// and every clipping ancestor, and do not overlap. Saves screenshots into --out.
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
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

const WIDTHS = [1024, 1280, 1440];
const THEMES = ['dark', 'light'];
const HEIGHT = 900;
const SKIP_DIRS = new Set(['sentinel-walkthrough', 'sentinel-discovery', 'pagefind', '_astro']);

function parseArgs(argv) {
  const out = { dist: 'site/dist', base: '/absec-destinations', outDir: 'artifacts/header-screenshots' };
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

function discoverPages(distDir) {
  const pages = [];
  function walk(dir) {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name);
      const rel = relative(distDir, full).replace(/\\/g, '/');
      const top = rel.split('/')[0];
      if (SKIP_DIRS.has(top)) continue;
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (name === 'index.html') {
        const route = rel === 'index.html' ? '/' : '/' + rel.slice(0, -'index.html'.length);
        pages.push(route);
      }
    }
  }
  walk(distDir);
  return pages;
}

function serveDist(distDir, base) {
  return new Promise((resolvePromise) => {
    const server = createServer((req, res) => {
      const urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
      let relPath = urlPath;
      if (base && relPath.startsWith(base)) relPath = relPath.slice(base.length) || '/';
      let filePath = join(distDir, relPath.replace(/^\/+/, ''));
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

function slugOf(route) {
  if (route === '/') return 'home';
  return route.replace(/^\/+|\/+$/g, '').replace(/\//g, '__');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const distDir = resolve(args.dist);
  const outDir = resolve(args.outDir);
  mkdirSync(outDir, { recursive: true });

  const pages = discoverPages(distDir);
  if (!pages.length) {
    console.error(`No built HTML pages found in ${distDir}`);
    process.exit(1);
  }

  const { chromium } = await loadPlaywright();
  const executablePath = findCachedChromium(chromium.executablePath());
  const { server, port } = await serveDist(distDir, args.base);
  const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });

  const failures = [];
  let checks = 0;

  const runCombo = async (theme, width) => {
    const localFailures = [];
    let localChecks = 0;
    const context = await browser.newContext({ viewport: { width, height: HEIGHT } });
    try {
      await context.route(/^https:\/\/fonts\.(?:googleapis|gstatic)\.com\//, (route) => route.abort());
      await context.addInitScript((t) => {
        localStorage.setItem('starlight-theme', t);
        document.documentElement.dataset.theme = t;
      }, theme);
      const page = await context.newPage();

      for (const route of pages) {
        const url = `http://127.0.0.1:${port}${args.base}${route}`;
        await page.goto(url, { waitUntil: 'load' });
        await page.evaluate(async (t) => {
          document.documentElement.dataset.theme = t;
          await document.fonts.ready;
        }, theme);

        const result = await page.evaluate(() => {
          const vw = window.innerWidth;
          const vh = window.innerHeight;
          const tol = 0.5;
          const header = document.querySelector('header.header');
          if (!header) return { errors: ['missing header.header'] };
          const hRect = header.getBoundingClientRect();
          const errors = [];

          const checkBox = (name, el) => {
            if (!el) return;
            const style = getComputedStyle(el);
            if (style.display === 'none' || style.visibility === 'hidden') return;
            const r = el.getBoundingClientRect();
            if (r.width <= 0 || r.height <= 0) {
              errors.push(`${name}: zero size (${r.width.toFixed(1)}x${r.height.toFixed(1)})`);
              return;
            }
            if (r.left < -tol || r.top < -tol || r.right > vw + tol || r.bottom > vh + tol) {
              errors.push(`${name}: outside viewport (${r.left.toFixed(1)},${r.top.toFixed(1)}..${r.right.toFixed(1)},${r.bottom.toFixed(1)} vs ${vw}x${vh})`);
            }
            if (r.left < hRect.left - tol || r.top < hRect.top - tol || r.right > hRect.right + tol || r.bottom > hRect.bottom + tol) {
              errors.push(`${name}: clipped by header (${r.left.toFixed(1)},${r.top.toFixed(1)}..${r.right.toFixed(1)},${r.bottom.toFixed(1)} vs header ${hRect.left.toFixed(1)},${hRect.top.toFixed(1)}..${hRect.right.toFixed(1)},${hRect.bottom.toFixed(1)})`);
            }
            let cur = el;
            while (cur) {
              const cs = getComputedStyle(cur);
              if (cs.clipPath && cs.clipPath !== 'none') {
                errors.push(`${name}: cropped by clip-path (${cs.clipPath}) on <${cur.tagName.toLowerCase()}>`);
              }
              if (cs.webkitClipPath && cs.webkitClipPath !== 'none') {
                errors.push(`${name}: cropped by -webkit-clip-path (${cs.webkitClipPath}) on <${cur.tagName.toLowerCase()}>`);
              }
              if (cs.clip && cs.clip !== 'auto') {
                errors.push(`${name}: cropped by clip (${cs.clip}) on <${cur.tagName.toLowerCase()}>`);
              }
              if (cs.maskImage && cs.maskImage !== 'none') {
                errors.push(`${name}: cropped by mask-image (${cs.maskImage}) on <${cur.tagName.toLowerCase()}>`);
              }
              if (cs.webkitMaskImage && cs.webkitMaskImage !== 'none') {
                errors.push(`${name}: cropped by -webkit-mask-image (${cs.webkitMaskImage}) on <${cur.tagName.toLowerCase()}>`);
              }
              if (cur !== el) {
                const clipsOverflow = ['hidden', 'clip', 'scroll', 'auto'].some((v) => cs.overflowX === v || cs.overflowY === v);
                const clipsContain = /\b(paint|strict|content)\b/.test(cs.contain || '');
                if (clipsOverflow || clipsContain) {
                  const pr = cur.getBoundingClientRect();
                  if (r.left < pr.left - tol || r.top < pr.top - tol || r.right > pr.right + tol || r.bottom > pr.bottom + tol) {
                    errors.push(`${name}: clipped by ancestor <${cur.tagName.toLowerCase()}.${cur.className}> (${r.left.toFixed(1)},${r.top.toFixed(1)}..${r.right.toFixed(1)},${r.bottom.toFixed(1)} vs ${pr.left.toFixed(1)},${pr.top.toFixed(1)}..${pr.right.toFixed(1)},${pr.bottom.toFixed(1)})`);
                  }
                }
              }
              cur = cur.parentElement;
            }
            if (el.tagName === 'IMG') {
              if (!el.complete || el.naturalWidth === 0) {
                errors.push(`${name}: image failed to load (${el.getAttribute('src')})`);
              } else if (el.naturalHeight > 0) {
                const natRatio = el.naturalWidth / el.naturalHeight;
                const renRatio = r.width / r.height;
                if (style.objectFit === 'cover' || Math.abs(renRatio - natRatio) / natRatio > 0.05) {
                  errors.push(`${name}: aspect ratio cropped or distorted (${renRatio.toFixed(2)} vs natural ${natRatio.toFixed(2)}, object-fit ${style.objectFit})`);
                }
              }
            }
          };

          checkBox('header', header);
          checkBox('.title-wrapper', header.querySelector('.title-wrapper'));
          checkBox('.site-title', header.querySelector('.site-title'));
          const imgs = [...header.querySelectorAll('.site-title img')];
          const visibleImgs = imgs.filter((img) => getComputedStyle(img).display !== 'none');
          if (visibleImgs.length !== 1) {
            errors.push(`expected 1 visible logo img, got ${visibleImgs.length}`);
          }
          for (const img of visibleImgs) checkBox('logo img', img);

          const label = header.querySelector('.abs-site-label');
          checkBox('.abs-site-label', label);
          if (label && label.scrollWidth > label.clientWidth + 1) {
            errors.push(`.abs-site-label truncated (scrollWidth ${label.scrollWidth} > clientWidth ${label.clientWidth})`);
          }
          const siteTitle = header.querySelector('.site-title');
          if (siteTitle && siteTitle.scrollWidth > siteTitle.clientWidth + 1) {
            errors.push(`.site-title truncated (scrollWidth ${siteTitle.scrollWidth} > clientWidth ${siteTitle.clientWidth})`);
          }

          const searchBtn = header.querySelector('site-search button');
          checkBox('search button', searchBtn);
          const rightGroup = header.querySelector('.right-group');
          checkBox('.right-group', rightGroup);
          for (const el of header.querySelectorAll('.social-icons a, starlight-theme-select select')) {
            checkBox(el.tagName.toLowerCase(), el);
          }

          // Ensure title-wrapper, search button, and right-group do not overlap horizontally.
          const tw = header.querySelector('.title-wrapper')?.getBoundingClientRect();
          const sb = searchBtn?.getBoundingClientRect();
          const rg = rightGroup?.getBoundingClientRect();
          if (tw && sb && tw.right > sb.left + tol) {
            errors.push(`.title-wrapper (${tw.right.toFixed(1)}) overlaps search (${sb.left.toFixed(1)})`);
          }
          if (sb && rg && sb.right > rg.left + tol) {
            errors.push(`search (${sb.right.toFixed(1)}) overlaps .right-group (${rg.left.toFixed(1)})`);
          }

          return { errors };
        });

        localChecks += 1;
        const slug = slugOf(route);
        if (width === 1280 || result.errors.length > 0) {
          await page.screenshot({ path: join(outDir, `${slug}-${width}-${theme}.png`), fullPage: false });
        } else if (route === '/') {
          await page.screenshot({ path: join(outDir, `${slug}-${width}-${theme}.png`), fullPage: false });
        }

        if (result.errors.length > 0) {
          for (const e of result.errors) localFailures.push(`${route} [${width}px ${theme}]: ${e}`);
        }
      }
    } finally {
      await context.close();
    }
    return { localFailures, localChecks };
  };

  try {
    const combos = THEMES.flatMap((theme) => WIDTHS.map((width) => [theme, width]));
    const results = await Promise.all(combos.map(([theme, width]) => runCombo(theme, width)));
    for (const r of results) {
      checks += r.localChecks;
      failures.push(...r.localFailures);
    }
    failures.sort();
  } finally {
    await browser.close();
    server.close();
  }

  if (failures.length > 0) {
    for (const f of failures) console.error(`  FAIL ${f}`);
    console.error(`checked ${checks} page/viewport/theme combinations; ${failures.length} clipping failure(s)`);
    process.exit(1);
  }
  console.log(`header check passed: ${checks} combinations (${pages.length} pages x ${WIDTHS.length} widths x ${THEMES.length} themes), 0 clipping failures`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
