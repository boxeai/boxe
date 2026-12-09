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
| Develop | `docs/dev/*.md` |

`docs/README.md` is the index for reading on GitHub and sets `docsite: false`. Any other Markdown under `docs/` must be in the table or set `docsite: false` in its front matter, or the generator fails, so a new doc is never silently left out. Front matter in a doc (`title`, `linkTitle`, `weight`, `description`, `estimated_time`) is used as is; otherwise the title comes from the leading heading and the description from the first paragraph.

## Theme and UI

The theme is Docsy with project overrides. `assets/scss/_variables_project.scss` and `assets/scss/_styles_project.scss` hold the colours (light paper and dark obsidian, with the logo's red as accent) and the typography (Barlow Condensed headings, IBM Plex text and code). The logo files in `docs/assets/` are mounted, not copied: `boxe-mark.svg` is the navbar mark and the favicon.

| What | Files |
|---|---|
| Home page | `layouts/_shortcodes/home.html` |
| Chrome | `layouts/_partials/navbar.html`, `footer.html`, `favicons.html` |
| Docs pages | `layouts/docs/baseof.html`, `layouts/docs/list.html` (also the `/docs/` hub), `layouts/_td-content.html`, `layouts/_partials/bx-doc-meta.html` (summary strip on reference pages), `section-index.html`, `toc.html`, `bx-prev-next.html`, `page-meta-links.html` |
| Repository docs | `layouts/_shortcodes/include-file.html`, `layouts/_partials/repo-doc.html`, `rewrite-repo-links.html` |
| Render hooks | `layouts/_markup/`: code blocks with a copy button, scrollable tables, heading anchors, GitHub alerts, Mermaid (with `layouts/_partials/scripts/mermaid.html`) |
| Search | `assets/json/bx-search-index.json`, `layouts/_partials/search-input.html`, `bx-search-modal.html`, `assets/js/bx-site.js` (<kbd>⌘K</kbd>, <kbd>Ctrl+K</kbd> or <kbd>/</kbd>); `layouts/_partials/hooks/body-end.html` loads the modal, the diagram lightbox and the script |
