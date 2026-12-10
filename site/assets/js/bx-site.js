/* boxe documentation UI enhancements:
 * - Instant Cmd+K / Ctrl+K command-palette search
 * - High-contrast code block copy buttons
 * - Heading permalink copy feedback
 * - Right-rail TOC scroll-spy
 * - Mermaid diagram zoom/expand lightbox
 * - Theme switcher aria-label sync
 * - Home terminal tabs
 */
(function () {
  "use strict";

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function highlight(text, tokens) {
    if (!tokens.length || !text) return escapeHtml(text || "");
    var safe = escapeHtml(text);
    var pattern = tokens
      .filter(function (t) { return t.length >= 2; })
      .sort(function (a, b) { return b.length - a.length; })
      .map(escapeRegExp)
      .join("|");
    if (!pattern) return safe;
    return safe.replace(new RegExp("(" + pattern + ")", "gi"), "<mark>$1</mark>");
  }

  // Update Cmd glyph on non-Apple platforms.
  var isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");
  if (!isMac) {
    document.querySelectorAll(".bx-kbd-mod").forEach(function (el) {
      el.textContent = "Ctrl ";
    });
  }

  // ------------------------------------------------------------------ Search
  (function initSearch() {
    var modal = document.getElementById("bx-search-modal");
    var input = document.getElementById("bx-search-input");
    var resultsEl = document.getElementById("bx-search-results");
    var initialEl = resultsEl ? resultsEl.querySelector("[data-bx-search-initial]") : null;
    if (!modal || !input || !resultsEl) return;

    var initialHtml = initialEl ? initialEl.outerHTML : "";
    var indexUrl = "";
    var trigger = document.querySelector("[data-bx-search-index]");
    if (trigger) indexUrl = trigger.getAttribute("data-bx-search-index") || "";

    var docs = null;
    var loading = null;
    var activeIdx = -1;
    var lastFocused = null;

    function loadIndex() {
      if (docs) return Promise.resolve(docs);
      if (loading) return loading;
      if (!indexUrl) return Promise.resolve([]);
      loading = fetch(indexUrl)
        .then(function (r) { return r.json(); })
        .then(function (data) {
          docs = (Array.isArray(data) ? data : []).map(function (d) {
            var headings = Array.isArray(d.headings) ? d.headings : [];
            return {
              ref: d.ref || "",
              title: d.title || "",
              titleL: (d.title || "").toLowerCase(),
              section: d.section || "",
              sectionL: (d.section || "").toLowerCase(),
              description: d.description || "",
              descL: (d.description || "").toLowerCase(),
              headings: headings.map(function (h) {
                return { t: h.t || "", id: h.id || "", l: (h.t || "").toLowerCase() };
              }),
              body: d.body || "",
              bodyL: (d.body || "").toLowerCase(),
              refL: (d.ref || "").toLowerCase()
            };
          });
          return docs;
        })
        .catch(function () {
          docs = [];
          return docs;
        });
      return loading;
    }

    function scoreDoc(doc, queryL, tokens) {
      // Every token must match somewhere in the document.
      for (var i = 0; i < tokens.length; i++) {
        var tok = tokens[i];
        var inHeading = false;
        for (var h = 0; h < doc.headings.length; h++) {
          if (doc.headings[h].l.indexOf(tok) !== -1) {
            inHeading = true;
            break;
          }
        }
        if (
          doc.titleL.indexOf(tok) === -1 &&
          doc.descL.indexOf(tok) === -1 &&
          doc.refL.indexOf(tok) === -1 &&
          doc.bodyL.indexOf(tok) === -1 &&
          !inHeading
        ) {
          return null;
        }
      }

      var score = 0;
      var matchedHeading = null;

      if (doc.titleL === queryL) score += 1200;
      else if (doc.titleL.indexOf(queryL) === 0) score += 600;
      else if (doc.titleL.indexOf(queryL) !== -1) score += 350;

      var titleHits = 0;
      for (var i = 0; i < tokens.length; i++) {
        var tok = tokens[i];
        if (doc.titleL.indexOf(tok) !== -1) {
          titleHits++;
          score += 90;
        }
        if (doc.refL.indexOf(tok) !== -1) score += 45;
        if (doc.descL.indexOf(tok) !== -1) score += 50;
        if (doc.sectionL.indexOf(tok) !== -1) score += 15;
      }
      if (titleHits === tokens.length && tokens.length > 1) score += 180;

      // Heading matches
      for (var h = 0; h < doc.headings.length; h++) {
        var hd = doc.headings[h];
        if (hd.l === queryL) {
          score += 240;
          if (!matchedHeading) matchedHeading = hd;
        } else if (hd.l.indexOf(queryL) !== -1) {
          score += 140;
          if (!matchedHeading) matchedHeading = hd;
        } else {
          var allInHd = tokens.every(function (t) { return hd.l.indexOf(t) !== -1; });
          if (allInHd) {
            score += 110;
            if (!matchedHeading) matchedHeading = hd;
          }
        }
      }

      // Phrase match in description or body
      if (doc.descL.indexOf(queryL) !== -1) score += 80;
      if (doc.bodyL.indexOf(queryL) !== -1) score += 45;

      // Small capped body match bonus
      var bodyPos = -1;
      for (var i = 0; i < tokens.length; i++) {
        var pos = doc.bodyL.indexOf(tokens[i]);
        if (pos !== -1) {
          score += 12;
          if (bodyPos === -1 || pos < bodyPos) bodyPos = pos;
        }
      }

      // Slight boost for user-facing docs over internal contract pages on tie
      if (doc.sectionL.indexOf("develop") !== 0) score += 10;

      return {
        doc: doc,
        score: score,
        heading: matchedHeading,
        bodyPos: bodyPos
      };
    }

    function buildSnippet(doc, bodyPos, tokens) {
      if (doc.description) {
        var descMatches = tokens.some(function (t) { return doc.descL.indexOf(t) !== -1; });
        if (descMatches || bodyPos === -1) {
          return highlight(doc.description.slice(0, 160), tokens);
        }
      }
      if (bodyPos === -1) return "";
      var start = Math.max(0, bodyPos - 48);
      var end = Math.min(doc.body.length, bodyPos + 120);
      var slice = doc.body.slice(start, end).replace(/\s+/g, " ").trim();
      if (start > 0) slice = "…" + slice;
      if (end < doc.body.length) slice = slice + "…";
      return highlight(slice, tokens);
    }

    function setActive(index) {
      var items = resultsEl.querySelectorAll("a.bx-search-result");
      if (!items.length) {
        activeIdx = -1;
        return;
      }
      activeIdx = ((index % items.length) + items.length) % items.length;
      items.forEach(function (item, idx) {
        var isCurrent = idx === activeIdx;
        item.classList.toggle("is-active", isCurrent);
        item.setAttribute("aria-selected", isCurrent ? "true" : "false");
        if (isCurrent) {
          item.scrollIntoView({ block: "nearest" });
        }
      });
    }

    function renderResults(rawQuery) {
      var query = (rawQuery || "").trim();
      if (!query) {
        resultsEl.innerHTML = initialHtml;
        activeIdx = -1;
        return;
      }
      var queryL = query.toLowerCase();
      var tokens = queryL.split(/\s+/).filter(Boolean);
      if (!tokens.length) {
        resultsEl.innerHTML = initialHtml;
        return;
      }

      loadIndex().then(function (list) {
        var scored = [];
        for (var i = 0; i < list.length; i++) {
          var res = scoreDoc(list[i], queryL, tokens);
          if (res) scored.push(res);
        }
        scored.sort(function (a, b) { return b.score - a.score; });
        var top = scored.slice(0, 12);

        if (!top.length) {
          resultsEl.innerHTML =
            '<div class="bx-search-modal__none">' +
            '<i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i>' +
            "<p>No docs matched <strong>" + escapeHtml(query) + "</strong>.</p>" +
            '<p class="bx-search-modal__hint">Try searching for <code>EgressPolicy</code>, <code>Sandbox</code>, <code>SandboxClass</code>, or <code>boxectl</code>.</p>' +
            "</div>";
          activeIdx = -1;
          return;
        }

        var html = '<div class="bx-search-list">';
        top.forEach(function (item) {
          var d = item.doc;
          var href = d.ref;
          var headingHtml = "";
          if (item.heading && item.heading.id && d.titleL.indexOf(queryL) === -1) {
            href = d.ref + "#" + item.heading.id;
            headingHtml =
              '<span class="bx-search-result__heading"># ' +
              highlight(item.heading.t, tokens) +
              "</span>";
          }
          var badge = d.section
            ? '<span class="bx-search-result__badge">' + escapeHtml(d.section) + "</span>"
            : "";
          var snippet = buildSnippet(d, item.bodyPos, tokens);
          html +=
            '<a class="bx-search-result" href="' + escapeHtml(href) + '" role="option">' +
            '<span class="bx-search-result__top">' +
            badge +
            '<span class="bx-search-result__title">' + highlight(d.title, tokens) + "</span>" +
            headingHtml +
            "</span>" +
            (snippet ? '<span class="bx-search-result__desc">' + snippet + "</span>" : "") +
            "</a>";
        });
        html += "</div>";
        resultsEl.innerHTML = html;
        setActive(0);
      });
    }

    function openModal() {
      lastFocused = document.activeElement;
      modal.hidden = false;
      document.body.classList.add("bx-modal-open");
      loadIndex();
      input.focus();
      input.select();
    }

    function closeModal() {
      if (modal.hidden) return;
      modal.hidden = true;
      document.body.classList.remove("bx-modal-open");
      if (lastFocused && typeof lastFocused.focus === "function") {
        lastFocused.focus();
      }
    }

    document.querySelectorAll("[data-bx-search-open]").forEach(function (btn) {
      btn.addEventListener("click", openModal);
      btn.addEventListener("mouseenter", loadIndex, { once: true });
    });

    modal.querySelectorAll("[data-bx-search-close]").forEach(function (btn) {
      btn.addEventListener("click", closeModal);
    });

    input.addEventListener("input", function () {
      renderResults(input.value);
    });

    input.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActive(activeIdx + 1);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActive(activeIdx - 1);
      } else if (e.key === "Enter") {
        var active = resultsEl.querySelector("a.bx-search-result.is-active");
        if (active) {
          e.preventDefault();
          window.location.href = active.getAttribute("href");
          closeModal();
        }
      }
    });

    document.addEventListener("keydown", function (e) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (modal.hidden) openModal();
        else closeModal();
        return;
      }
      if (e.key === "Escape" && !modal.hidden) {
        e.preventDefault();
        closeModal();
        return;
      }
      if (
        e.key === "/" &&
        modal.hidden &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey
      ) {
        var tag = (e.target && e.target.tagName) || "";
        if (tag !== "INPUT" && tag !== "TEXTAREA" && !(e.target && e.target.isContentEditable)) {
          e.preventDefault();
          openModal();
        }
      }
    });
  })();

  // ------------------------------------------------------------------ Code Copy
  (function initCodeCopy() {
    function copyText(text) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(text);
      }
      return new Promise(function (resolve, reject) {
        try {
          var ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
          resolve();
        } catch (err) {
          reject(err);
        }
      });
    }

    document.addEventListener("click", function (e) {
      var btn = e.target.closest("[data-bx-copy]");
      if (!btn) return;
      var wrapper = btn.closest(".bx-code, .bx-term, [data-bx-cmd]");
      if (!wrapper) return;
      var codeEl = wrapper.querySelector(".bx-term__pane:not([hidden]) code, pre code, code");
      if (!codeEl) return;

      var raw = codeEl.textContent || "";
      copyText(raw).then(function () {
        var label = btn.querySelector(".bx-code__copy-label");
        btn.classList.add("is-copied");
        if (label) label.textContent = "Copied";
        window.setTimeout(function () {
          btn.classList.remove("is-copied");
          if (label) label.textContent = "Copy";
        }, 1800);
      });
    });

    // Heading permalink click-to-copy
    document.addEventListener("click", function (e) {
      var anchor = e.target.closest(".bx-heading-anchor");
      if (!anchor) return;
      var url = window.location.origin + window.location.pathname + anchor.getAttribute("href");
      copyText(url).catch(function () {});
      anchor.classList.add("is-copied");
      window.setTimeout(function () {
        anchor.classList.remove("is-copied");
      }, 1500);
    });
  })();

  // ------------------------------------------------------------------ TOC Scroll Spy
  (function initTocScrollSpy() {
    var toc = document.querySelector(".bx-toc #TableOfContents");
    if (!toc) return;
    var links = Array.prototype.slice.call(toc.querySelectorAll('a[href^="#"]'));
    if (!links.length) return;

    var pairs = [];
    links.forEach(function (link) {
      var id = decodeURIComponent(link.getAttribute("href").slice(1));
      var heading = document.getElementById(id);
      if (heading) pairs.push({ link: link, heading: heading });
    });
    if (!pairs.length) return;

    var activeLink = null;
    function setCurrent(link) {
      if (activeLink === link) return;
      if (activeLink) activeLink.classList.remove("is-active");
      activeLink = link;
      if (activeLink) {
        activeLink.classList.add("is-active");
      }
    }

    var ticking = false;
    function update() {
      ticking = false;
      var scrollTop = window.scrollY || document.documentElement.scrollTop;
      var offset = 112;
      var current = pairs[0].link;
      for (var i = 0; i < pairs.length; i++) {
        var top = pairs[i].heading.getBoundingClientRect().top + scrollTop;
        if (top - offset <= scrollTop) {
          current = pairs[i].link;
        } else {
          break;
        }
      }
      if (window.innerHeight + scrollTop >= document.documentElement.scrollHeight - 24) {
        current = pairs[pairs.length - 1].link;
      }
      setCurrent(current);
    }

    window.addEventListener(
      "scroll",
      function () {
        if (!ticking) {
          ticking = true;
          window.requestAnimationFrame(update);
        }
      },
      { passive: true }
    );
    update();
  })();

  // ------------------------------------------------------------------ Mermaid Lightbox
  (function initMermaidLightbox() {
    var box = document.getElementById("bx-mermaid-lightbox");
    var stage = box ? box.querySelector(".bx-lightbox__stage") : null;
    if (!box || !stage) return;

    var scale = 1;
    function applyScale() {
      var svg = stage.querySelector("svg");
      if (svg) {
        svg.style.transform = "scale(" + scale + ")";
        svg.style.transformOrigin = "top center";
      }
      var readout = box.querySelector("[data-bx-zoom-readout]");
      if (readout) readout.textContent = Math.round(scale * 100) + "%";
    }

    function openLightbox(container) {
      var svg = container.querySelector("svg");
      if (!svg) return;
      stage.innerHTML = "";
      var clone = svg.cloneNode(true);
      clone.removeAttribute("style");
      clone.style.maxWidth = "none";
      clone.style.height = "auto";
      var vb = clone.getAttribute("viewBox");
      if (vb) {
        var parts = vb.split(/[\s,]+/).map(Number);
        if (parts.length === 4 && parts[2] > 0) {
          clone.style.width = Math.min(Math.max(parts[2], 900), 1600) + "px";
        }
      }
      stage.appendChild(clone);
      scale = 1;
      applyScale();
      box.hidden = false;
      document.body.classList.add("bx-modal-open");
    }

    function closeLightbox() {
      if (box.hidden) return;
      box.hidden = true;
      document.body.classList.remove("bx-modal-open");
    }

    document.addEventListener("click", function (e) {
      var expandBtn = e.target.closest("[data-bx-mermaid-expand]");
      if (expandBtn) {
        var wrap = expandBtn.closest(".bx-mermaid");
        if (wrap) openLightbox(wrap);
        return;
      }
      if (e.target.closest("[data-bx-lightbox-close]")) {
        closeLightbox();
        return;
      }
      var zoomBtn = e.target.closest("[data-bx-zoom]");
      if (zoomBtn) {
        var action = zoomBtn.getAttribute("data-bx-zoom");
        if (action === "in") scale = Math.min(2.4, +(scale + 0.2).toFixed(2));
        else if (action === "out") scale = Math.max(0.5, +(scale - 0.2).toFixed(2));
        else scale = 1;
        applyScale();
      }
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !box.hidden) {
        closeLightbox();
      }
    });
  })();

  // ------------------------------------------------------------------ Table scroll cues
  (function initTables() {
    document.querySelectorAll(".bx-table-wrap").forEach(function (wrap) {
      function check() {
        var canScroll = wrap.scrollWidth > wrap.clientWidth + 2;
        var atEnd = wrap.scrollLeft + wrap.clientWidth >= wrap.scrollWidth - 2;
        wrap.classList.toggle("has-overflow", canScroll && !atEnd);
      }
      wrap.addEventListener("scroll", check, { passive: true });
      window.addEventListener("resize", check, { passive: true });
      check();
    });
  })();

  // ------------------------------------------------------------------ Theme Toggle ARIA sync
  (function initThemeAriaSync() {
    var btn = document.getElementById("bd-theme");
    if (!btn) return;
    function sync() {
      var stored = "";
      try { stored = localStorage.getItem("td-color-theme") || ""; } catch (e) {}
      var active = stored || "auto";
      btn.setAttribute("aria-label", "Toggle theme (" + active + ")");
    }
    sync();
    document.querySelectorAll("[data-bs-theme-value]").forEach(function (item) {
      item.addEventListener("click", function () {
        var val = item.getAttribute("data-bs-theme-value") || "auto";
        btn.setAttribute("aria-label", "Toggle theme (" + val + ")");
      });
    });
  })();

  // ------------------------------------------------------------------ Home Terminal Tabs
  (function initHomeTabs() {
    document.querySelectorAll("[data-bx-tabs]").forEach(function (group) {
      var tabs = Array.prototype.slice.call(group.querySelectorAll('[role="tab"]'));
      var panes = Array.prototype.slice.call(group.querySelectorAll('[role="tabpanel"]'));
      tabs.forEach(function (tab) {
        tab.addEventListener("click", function () {
          var target = tab.getAttribute("aria-controls");
          tabs.forEach(function (t) {
            var active = t === tab;
            t.setAttribute("aria-selected", active ? "true" : "false");
            t.classList.toggle("is-active", active);
          });
          panes.forEach(function (p) {
            p.hidden = p.id !== target;
          });
        });
      });
    });
  })();
})();
