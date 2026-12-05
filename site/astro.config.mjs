// @ts-check
import { defineConfig, passthroughImageService } from 'astro/config';
import starlight from '@astrojs/starlight';

// A GitHub Pages project site: every page and asset lives under /absec-destinations/.
export default defineConfig({
  site: 'https://iamabs3c.github.io',
  base: '/absec-destinations',
  trailingSlash: 'always',
  image: { service: passthroughImageService() },
  integrations: [
    starlight({
      title: 'Abstract Security destinations',
      description: 'Templates, guides and installers for the receiving side of an Abstract Security destination.',
      logo: {
        light: '../shared/site-kit/icons/abstract-logo-black.svg',
        dark: '../shared/site-kit/icons/abstract-logo-white.svg',
        replacesTitle: false,
        alt: 'Abstract Security',
      },
      favicon: '/icons/abstract-logo-mark.svg',
      customCss: ['../shared/site-kit/theme/abstract-starlight.css'],
      head: [
        { tag: 'link', attrs: { rel: 'preconnect', href: 'https://fonts.googleapis.com' } },
        { tag: 'link', attrs: { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossorigin: true } },
        { tag: 'link', attrs: { rel: 'stylesheet', href: 'https://fonts.googleapis.com/css2?family=Barlow:wght@400;500;600;700&family=Barlow+Semi+Condensed:wght@600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap' } },
      ],
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/IamABS3C/absec-destinations' }],
      editLink: { baseUrl: 'https://github.com/IamABS3C/absec-destinations/edit/main/site/' },
      lastUpdated: false,
      pagefind: true,
      sidebar: [
        { label: 'Overview', link: '/' },
        {
          label: 'Microsoft Sentinel',
          items: [
            { label: 'Overview', link: '/microsoft-sentinel/' },
            { label: 'Setup walkthrough', link: '/microsoft-sentinel/walkthrough/' },
            { label: 'Sentinel Discovery', link: '/microsoft-sentinel/discovery/' },
            { label: 'Guided installer', link: '/microsoft-sentinel/installer/' },
            { label: 'Templates', link: '/microsoft-sentinel/templates/' },
            { label: 'Deploy to Azure', link: '/microsoft-sentinel/deploy/' },
            { label: 'Workbooks', link: '/microsoft-sentinel/workbooks/' },
            { label: 'ASIM routes', link: '/microsoft-sentinel/asim/' },
          ],
        },
        {
          label: 'Azure Event Hubs',
          items: [{ label: 'Overview', link: '/azure-event-hubs/' }],
        },
        {
          label: 'Coming next',
          items: [
            { label: 'Splunk', link: '/coming-next/#splunk', badge: { text: 'planned', variant: 'note' } },
            { label: 'Elastic', link: '/coming-next/#elastic', badge: { text: 'planned', variant: 'note' } },
            { label: 'Cortex XSIAM', link: '/coming-next/#cortex-xsiam', badge: { text: 'planned', variant: 'note' } },
            { label: 'OpenSearch', link: '/coming-next/#opensearch', badge: { text: 'planned', variant: 'note' } },
            { label: 'CrowdStrike', link: '/coming-next/#crowdstrike', badge: { text: 'planned', variant: 'note' } },
          ],
        },
        {
          label: 'Repository',
          items: [
            { label: 'Security', link: '/security/' },
            { label: 'Changelog', link: '/changelog/' },
          ],
        },
      ],
    }),
  ],
});
