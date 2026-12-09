# boxe website

The project website, built with [Hugo](https://gohugo.io/) and the [Docsy](https://www.docsy.dev/) theme, and published to GitHub Pages by `.github/workflows/site.yaml`. The structure is a slimmed-down fork of [Agent Substrate's site](https://github.com/agent-substrate/substrate/tree/main/site).

## Build locally

You need Hugo extended (at least `module.hugoVersion.min` in `hugo.yaml`), Go (Hugo fetches Docsy as a Hugo module), and Node.js with npm (Docsy runs PostCSS; `npm ci` in `site/` installs it).

```shell
(cd site && npm ci)
hack/site.sh serve   # live-reloading dev server at http://localhost:1313/boxe/
hack/site.sh build   # production build into site/public/
```

## How docs get onto the site

No Markdown is checked in under `site/content/`. The docs stay where they are in the repository, and `tools/site-content` generates a stub page for each one before Hugo runs. Each stub names its file in `repo_source`, and the `include-file` shortcode renders that file in place: its leading `# Heading` becomes the page title, and relative links are rewritten so that a link to a published doc goes to its page, a link under `docs/assets/` to the static copy, and anything else to the file on GitHub.

Which file goes where is the `sources` table in `tools/site-content/main.go`:

| Section | From |
|---|---|
| Get started | `docs/overview.md`, `docs/quickstart.md`, `docs/install.md` |
| Guides | `docs/guides/*.md` |
| Reference | `docs/reference/*.md`, `docs/security.md`, `GLOSSARY.md` |
| Develop | `docs/dev/*.md`, `docs/dev/contracts/*.md` |

`docs/README.md` is the index for reading on GitHub and sets `docsite: false`. Any other Markdown under `docs/` must be in the table or set `docsite: false` in its front matter, or the generator fails, so a new doc is never silently left out. Front matter in a doc (`title`, `linkTitle`, `weight`, `description`, `estimated_time`) is used as is; otherwise the title comes from the leading heading and the description from the first paragraph.

## Theme and UI

`assets/scss/_variables_project.scss` and `assets/scss/_styles_project.scss` define the Ringside Editorial design system — matte boxing-canvas paper (light) and matte obsidian (dark), heavy structural ink rules, Barlow Condensed display headings, IBM Plex prose/mono typography, and knockout crimson accents taken from the logo in `docs/assets/`. The logo files are mounted, not copied: `boxe-mark.svg` is the navbar mark and favicon.

Custom layouts and interactive enhancements live under `site/`:

- **Home page & chrome**: `layouts/_shortcodes/home.html` (fight-card broadsheet, architectural Ring Boundary diagram, Tale of the Tape comparison, Round-by-Round request scorecard, and tabbed `boxectl` terminal), `layouts/_partials/navbar.html`, and `layouts/_partials/footer.html`.
- **Documentation shell**: `layouts/docs/baseof.html`, `layouts/docs/list.html` (including the `/docs/` hub), `layouts/_td-content.html`, `layouts/_partials/bx-doc-meta.html` (with "Tale of the Tape" spec headers on Reference pages), `layouts/_partials/section-index.html`, `layouts/_partials/toc.html`, and `layouts/_partials/bx-prev-next.html`.
- **Render hooks**: `layouts/_markup/render-codeblock.html` (language header + copy button), `layouts/_markup/render-table.html` (responsive scrollable tables), `layouts/_markup/render-heading.html` (permalink anchors), `layouts/_markup/render-blockquote.html` (GitHub alerts), and `layouts/_markup/render-codeblock-mermaid.html` + `layouts/_partials/scripts/mermaid.html` (themed Mermaid diagrams with zoom lightbox).
- **Command-palette search**: `assets/json/bx-search-index.json`, `layouts/_partials/bx-search-modal.html`, and `assets/js/bx-site.js` (`⌘K` / `Ctrl+K` / `/`).
