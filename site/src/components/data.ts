// Build-time readers for what the publisher writes: destinations/catalog.json (every template, its links and presets)
// and each _pieces/<template>/catalog.json (every piece as its own Deploy to Azure template). Nothing here is typed by
// hand; a page shows what the files say.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const repo = resolve(process.cwd(), '..');
const read = (p: string) => JSON.parse(readFileSync(resolve(repo, p), 'utf-8'));

export type Template = {
  id: string; title: string; summary: string; vendor: string; role: string; scope: string; formats: string[];
  folder: string; for_customers: boolean; site_guide?: string | null;
  links: { repo: string; deploy_to_azure?: string };
  presets: { id: string; label: string; deploy_to_azure: string }[];
};
export type Piece = { id: string; group: string; label: string; what: string; needs: string; template: string; form: string; button: string };

export const catalog = read('destinations/catalog.json') as { repo: string; branch: string; templates: Template[] };
export const templatesFor = (vendor: string) => catalog.templates.filter((t) => t.vendor === vendor);
export const template = (id: string) => {
  const t = catalog.templates.find((x) => x.id === id);
  if (!t) throw new Error(`no template ${id} in destinations/catalog.json`);
  return t;
};
const PIECES = 'destinations/microsoft-sentinel/templates/_pieces';
export const pieces = (templateId: string) =>
  read(`${PIECES}/${templateId}/catalog.json`) as { description: string; groups?: Record<string, unknown> | unknown[]; pieces: Piece[] };
export const readme = (t: Template) => `${t.links.repo.replace('/tree/', '/blob/')}/README.md`;
