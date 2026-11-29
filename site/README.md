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
| Get started | `docs/get-started/*.md` |
| Concepts | `docs/concepts/*.md`, `docs/architecture.md` |
| Guides | `docs/guides/*.md` |
| Reference | `docs/boxectl.md`, `GLOSSARY.md`, `docs/contracts/` |
| Decisions | `docs/adr/` |

`docs/plan/`, `docs/findings/` and `docs/decisions/` are for contributors and stay off the site. Any other Markdown under `docs/` must be in the table or set `docsite: false` in its front matter, or the generator fails, so a new doc is never silently left out. Front matter in a doc (`title`, `linkTitle`, `weight`, `description`, `estimated_time`) is used as is; otherwise the title comes from the leading heading and the description from the first paragraph.

## Theme

`assets/scss/_variables_project.scss` sets the palette, taken from the logo in `docs/assets/`. The logo files are mounted, not copied: `boxe-mark.svg` is the navbar logo and favicon. The home page is `layouts/_shortcodes/home.html`, styled in `assets/scss/_styles_project.scss`.
