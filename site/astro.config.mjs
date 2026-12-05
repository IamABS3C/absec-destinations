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
      components: {
        SiteTitle: './src/components/SiteTitle.astro',
      },
      customCss: ['../shared/site-kit/theme/abstract-starlight.css', './src/styles/site.css'],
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
            { label: 'Deploy methods', link: '/microsoft-sentinel/deploy/' },
            { label: 'Guided installer', link: '/microsoft-sentinel/installer/' },
            { label: 'Templates', link: '/microsoft-sentinel/templates/' },
            { label: 'Workbooks', link: '/microsoft-sentinel/workbooks/' },
            { label: 'Guides', link: '/microsoft-sentinel/guides/' },
            { label: 'Build your guide', link: '/microsoft-sentinel/build-guide/' },
            { label: 'Setup walkthrough', link: '/microsoft-sentinel/walkthrough/' },
            { label: 'Sentinel Discovery', link: '/microsoft-sentinel/discovery/' },
            { label: 'ASIM routes', link: '/microsoft-sentinel/asim/' },
            { label: 'PDFs', link: '/microsoft-sentinel/pdfs/' },
            { label: 'Troubleshooting', link: '/microsoft-sentinel/troubleshooting/' },
          ],
        },
        {
          label: 'Azure Event Hubs',
          items: [
            { label: 'Overview', link: '/azure-event-hubs/' },
            { label: 'Deploy methods', link: '/azure-event-hubs/deploy/' },
            { label: 'Templates', link: '/azure-event-hubs/templates/' },
            { label: 'Dashboards', link: '/azure-event-hubs/dashboards/' },
            { label: 'Guides', link: '/azure-event-hubs/guides/' },
            { label: 'PDFs', link: '/azure-event-hubs/pdfs/' },
            { label: 'Troubleshooting', link: '/azure-event-hubs/troubleshooting/' },
          ],
        },
        {
          label: 'Planned destinations',
          items: [
            { label: 'CrowdStrike', link: '/crowdstrike/', badge: { text: 'planned', variant: 'note' } },
            { label: 'Palo Alto Cortex XSIAM', link: '/cortex-xsiam/', badge: { text: 'planned', variant: 'note' } },
            { label: 'Splunk', link: '/splunk/', badge: { text: 'planned', variant: 'note' } },
            { label: 'Elastic', link: '/elastic/', badge: { text: 'planned', variant: 'note' } },
            { label: 'OpenSearch', link: '/opensearch/', badge: { text: 'planned', variant: 'note' } },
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
