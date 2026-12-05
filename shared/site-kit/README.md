# Site kit

The pieces another kit repository (for example the onboarding templates repository) copies to get the same site, README
banner and checks. Nothing here names this repository except the example configs.

| Piece | Path | How to reuse |
|---|---|---|
| Starlight theme, light and dark | `theme/abstract-starlight.css` | Add to `customCss` in `astro.config.mjs`; load the fonts with the `head` entries in `theme/fonts.html` |
| Fonts (SIL OFL) | `fonts/` | Embedded by the banner generator; the site loads the same families from Google Fonts |
| Logos and icons | `icons/` | `abstract-logo-*.svg` are the official files, byte for byte (never redraw them). The Microsoft icons are Microsoft's Azure architecture icons |
| Banner generator | `banner/make_banner.py` | Write a `banner.json` (title, one line, sources, destinations with an icon and `available` or `planned`), then run it twice: once plain, once with `--light`. See `assets/banner/banner.json` at the repository root |
| Tree checks | `ci/check_tree.py` | JSON, relative links, Deploy to Azure targets and raw links against the tree; `--site-dist` for the built site; `--online` for HTTP 200 and CORS on every raw URL |
| ARM-TTK runner | `ci/arm_ttk.py` | Every folder with a `template.yml` whose formats include `arm`, with the source repository's skips |
| Reusable workflow | `../../.github/workflows/kit-ci.yml` | `uses: IamABS3C/absec-destinations/.github/workflows/kit-ci.yml@main` with `repo`, `site-base` and, if different, `templates-root` and `site-dir` |

Folder convention for a kit repository: `<area>/<vendor or cloud>/{templates,installer,guides}`, plus `shared/`, `site/`,
`.github/`, `SECURITY.md`, `LICENSE` and `CHANGELOG.md`.
