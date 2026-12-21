// @ts-check
import { defineConfig, passthroughImageService } from 'astro/config';
import starlight from '@astrojs/starlight';
import { readFileSync } from 'node:fs';

const sidebar = JSON.parse(readFileSync(new URL('./src/wiki/sidebar.generated.json', import.meta.url), 'utf-8'));
// The look is one file: swap this theme for a new one (docs/WIKI-IA.md, Theme).
const THEME = '../shared/site-kit/theme/abstract-starlight.css';

// A GitHub Pages project site: every page and asset lives under /absec-destinations/.
export default defineConfig({
  site: 'https://iamabs3c.github.io',
  base: '/absec-destinations',
  trailingSlash: 'always',
  image: { service: passthroughImageService() },
  integrations: [
    starlight({
      title: 'Abstract Security destinations',
      description: 'The wiki for the Abstract Security cloud onboarding kit: Microsoft Sentinel, Microsoft 365, Defender, Event Hubs, Azure Monitor and Azure Policy.',
      logo: {
        light: '../shared/site-kit/icons/abstract-logo-black.svg',
        dark: '../shared/site-kit/icons/abstract-logo-white.svg',
        replacesTitle: false,
        alt: 'Abstract Security',
      },
      favicon: '/icons/abstract-logo-mark.svg',
      components: {
        SiteTitle: './src/components/SiteTitle.astro',
        PageTitle: './src/components/PageTitle.astro',
      },
      customCss: [THEME, './src/styles/site.css', './src/styles/wiki.css'],
      head: [
        { tag: 'link', attrs: { rel: 'preconnect', href: 'https://fonts.googleapis.com' } },
        { tag: 'link', attrs: { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossorigin: true } },
        { tag: 'link', attrs: { rel: 'stylesheet', href: 'https://fonts.googleapis.com/css2?family=Barlow:wght@400;500;600;700&family=Barlow+Semi+Condensed:wght@600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap' } },
      ],
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/IamABS3C/absec-destinations' }],
      lastUpdated: false,
      pagefind: true,
      // Generated from wiki.yml by python -m tools.wiki generate (docs/WIKI-IA.md). Edit wiki.yml, never this list.
      sidebar,
    }),
  ],
});
