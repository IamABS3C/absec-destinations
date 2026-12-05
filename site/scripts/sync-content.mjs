// Copies what the site serves as-is into public/ before a build: the two guides (byte for byte, unchanged), the brand
// files, the icons and the banner. Generated pages read destinations/catalog.json and the pieces catalogs directly.
import { cpSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const site = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repo = resolve(site, '..');
const copies = [
  ['destinations/microsoft-sentinel/guides/sentinel-walkthrough', 'public/sentinel-walkthrough'],
  ['destinations/microsoft-sentinel/guides/sentinel-discovery', 'public/sentinel-discovery'],
  ['shared/brand', 'public/brand'],
  ['shared/site-kit/icons', 'public/icons'],
  ['shared/site-kit/fonts', 'public/fonts'],
  ['assets/banner', 'public/banner'],
];
for (const [from, to] of copies) {
  const src = resolve(repo, from);
  const dst = resolve(site, to);
  if (!existsSync(src)) { console.error(`sync: missing ${from}`); process.exit(1); }
  rmSync(dst, { recursive: true, force: true });
  mkdirSync(dirname(dst), { recursive: true });
  cpSync(src, dst, { recursive: true });
  console.log(`sync: ${from} -> site/${to}`);
}
