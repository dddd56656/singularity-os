"""Zero-CDN, XSS-safe, searchable static HTML report and knowledge-site exporter.

Distilled from ``doc-forge-verifier/docforge/site_builder.py`` and
``truth-harness/truth_harness/reporter.py``:
- Strictly zero external ``<script>``, ``<link>``, ``<img>``, ``<iframe>``, or ``@import``.
- Dark/light theme toggle persisted in ``localStorage`` with OS preference fallback.
- Quality status badges (``VERIFIED`` / ``WARN`` / ``BLOCKED``) and SHA-256 stamps.
- Live client-side search constructed solely via ``document.createElement`` / ``textContent``.
- Markdown rendering escapes all raw HTML and blocks ``javascript:`` / ``data:`` / ``vbscript:`` URLs.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import html
import json
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

# Detects external asset loads (not plain hyperlinks inside documentation).
_EXTERNAL_ASSET_RE = re.compile(
    r"""<(?:script|iframe|embed|object)\b[^>]*\bsrc\s*=\s*["']?https?://"""
    r"""|<link\b[^>]*\bhref\s*=\s*["']?https?://"""
    r"""|<img\b[^>]*\bsrc\s*=\s*["']?https?://"""
    r"""|@import\s+(?:url\(\s*)?["']?https?://""",
    re.IGNORECASE,
)

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_HR_RE = re.compile(r"^\s*(?:---+|\*\*\*+|___+)\s*$")
_UL_RE = re.compile(r"^(\s*)[-*+]\s+(.*)$")
_OL_RE = re.compile(r"^(\s*)\d+[.)]\s+(.*)$")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$")
_INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")
_MD_IMG_RE = re.compile(r"!\[([^\]]*)\]\((<[^>]+>|[^()\s]+(?:\([^()]*\)[^()\s]*)*)\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((<[^>]+>|[^()\s]+(?:\([^()]*\)[^()\s]*)*)\)")
_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
_ITALIC_RE = re.compile(r"(?<!\*)\*([^*\n]+?)\*(?!\*)")
_STRIKE_RE = re.compile(r"~~(.+?)~~")
_SAFE_SCHEMES = {"http", "https", "mailto"}
_UNSAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9\u4e00-\u9fff_-]+")


def assert_zero_cdn(html_text: str) -> str:
    """Raise ``RuntimeError`` if *html_text* loads any external CDN asset."""
    m = _EXTERNAL_ASSET_RE.search(html_text)
    if m:
        raise RuntimeError(f"Zero-CDN policy violation detected: {m.group(0)[:80]!r}")
    return html_text


def _safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for embedding inside an inline ``<script>`` tag."""
    raw = json.dumps(data, ensure_ascii=False)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _sanitize_url(raw_url: str, *, allow_mailto: bool = True) -> tuple[str, bool]:
    url = raw_url.strip()
    if url.startswith("<") and url.endswith(">"):
        url = url[1:-1].strip()
    if not url:
        return "#blocked-unsafe-url", False
    cleaned = re.sub(r"[\x00-\x20\x7f]+", "", url)
    if cleaned.startswith("#"):
        return url, True
    if cleaned.startswith("//"):
        return "#blocked-unsafe-url", False
    parsed = urlsplit(cleaned)
    if parsed.scheme:
        allowed = _SAFE_SCHEMES if allow_mailto else {"http", "https"}
        if parsed.scheme.lower() not in allowed:
            return "#blocked-unsafe-url", False
    return url, True


def _slugify(text: str, used: set[str]) -> str:
    base = _UNSAFE_SLUG_RE.sub("-", text.strip().lower()).strip("-") or "section"
    candidate = base
    idx = 2
    while candidate in used:
        candidate = f"{base}-{idx}"
        idx += 1
    used.add(candidate)
    return candidate


def _split_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(stripped):
        ch = stripped[i]
        if ch == "\\" and i + 1 < len(stripped) and stripped[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    cells.append("".join(cur).strip())
    return cells


def _render_inline(text: str, *, md_to_html_map: Mapping[str, str] | None = None, current_rel: str = "") -> str:
    text = text.replace("\x00", "")
    tokens: list[str] = []

    def stash(frag: str) -> str:
        idx = len(tokens)
        tokens.append(frag)
        return f"\x00T{idx}T\x00"

    def repl_code(m: re.Match[str]) -> str:
        return stash(f"<code>{html.escape(m.group(2), quote=True)}</code>")

    working = _INLINE_CODE_RE.sub(repl_code, text)

    def repl_img(m: re.Match[str]) -> str:
        alt = html.escape(m.group(1), quote=True)
        src, ok = _sanitize_url(m.group(2), allow_mailto=False)
        if not ok or src.startswith(("http://", "https://")):
            # Do not emit external <img> tags in zero-CDN exports.
            return stash(f'<span class="img-placeholder">[image: {alt}]</span>')
        return stash(f'<img class="doc-img" src="{html.escape(src, quote=True)}" alt="{alt}">')

    working = _MD_IMG_RE.sub(repl_img, working)

    def repl_link(m: re.Match[str]) -> str:
        label = html.escape(m.group(1), quote=True)
        href, ok = _sanitize_url(m.group(2), allow_mailto=True)
        if ok and md_to_html_map and not href.startswith(("#", "http://", "https://", "mailto:")):
            parts = urlsplit(href)
            if parts.path:
                cur_dir = Path(current_rel).parent.as_posix() if current_rel else "."
                norm = os.path.normpath(os.path.join(cur_dir, parts.path)).replace("\\", "/")
                if norm in md_to_html_map:
                    href = md_to_html_map[norm] + (f"#{parts.fragment}" if parts.fragment else "")
        extra = ' target="_blank" rel="noopener noreferrer"' if href.startswith(("http://", "https://")) else ""
        return stash(f'<a href="{html.escape(href, quote=True)}"{extra}>{label}</a>')

    working = _MD_LINK_RE.sub(repl_link, working)
    escaped = html.escape(working, quote=True)
    escaped = _BOLD_RE.sub(r"<strong>\1</strong>", escaped)
    escaped = _ITALIC_RE.sub(r"<em>\1</em>", escaped)
    escaped = _STRIKE_RE.sub(r"<del>\1</del>", escaped)
    return re.sub(r"\x00T(\d+)T\x00", lambda m: tokens[int(m.group(1))], escaped)


def render_markdown_html(
    md_text: str,
    *,
    md_to_html_map: Mapping[str, str] | None = None,
    current_rel: str = "",
) -> tuple[str, list[dict[str, Any]]]:
    """Render Markdown to strictly XSS-safe HTML and return ``(html_body, toc)``."""
    lines = md_text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").split("\n")
    used_slugs: set[str] = set()
    toc: list[dict[str, Any]] = []
    out: list[str] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        fm = re.match(r"^( *)(\x60{3,}|~{3,})(.*)$", line)
        if fm and not (fm.group(2)[0] == "`" and "`" in fm.group(3)):
            f_char = fm.group(2)[0]
            f_len = len(fm.group(2))
            lang = fm.group(3).strip().split()[0] if fm.group(3).strip() else "text"
            code_lines: list[str] = []
            i += 1
            while i < n:
                close_m = re.match(r"^( *)(\x60{3,}|~{3,})\s*$", lines[i])
                if close_m and close_m.group(2)[0] == f_char and len(close_m.group(2)) >= f_len:
                    i += 1
                    break
                code_lines.append(lines[i])
                i += 1
            safe_lang = html.escape(re.sub(r"[^a-zA-Z0-9_+#.-]", "", lang)[:32] or "text", quote=True)
            safe_code = html.escape("\n".join(code_lines), quote=False)
            out.append(
                f'<div class="code-wrap"><div class="code-bar"><span>{safe_lang}</span>'
                f'<button type="button" class="copy-btn" data-copy="1">复制</button></div>'
                f'<pre><code class="lang-{safe_lang}">{safe_code}</code></pre></div>'
            )
            continue

        if _HR_RE.match(line):
            out.append("<hr>")
            i += 1
            continue

        hm = _HEADING_RE.match(line)
        if hm:
            lvl = len(hm.group(1))
            title = hm.group(2).strip()
            slug = _slugify(title, used_slugs)
            if 2 <= lvl <= 3:
                toc.append({"level": lvl, "title": title, "id": slug})
            inner = _render_inline(title, md_to_html_map=md_to_html_map, current_rel=current_rel)
            out.append(f'<h{lvl} id="{slug}">{inner}</h{lvl}>')
            i += 1
            continue

        if re.match(r"^ {0,3}>", line):
            bq_lines: list[str] = []
            while i < n and re.match(r"^ {0,3}>", lines[i]):
                bq_lines.append(re.sub(r"^ {0,3}> ?", "", lines[i], count=1))
                i += 1
            inner_html, _ = render_markdown_html(
                "\n".join(bq_lines),
                md_to_html_map=md_to_html_map,
                current_rel=current_rel,
            )
            out.append(f'<blockquote class="quote-block">{inner_html}</blockquote>')
            continue

        if "|" in line and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]):
            headers = _split_table_row(line)
            i += 2
            rows_html: list[str] = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                cells = _split_table_row(lines[i])
                tds = "".join(
                    f"<td>{_render_inline(c, md_to_html_map=md_to_html_map, current_rel=current_rel)}</td>"
                    for c in cells
                )
                rows_html.append(f"<tr>{tds}</tr>")
                i += 1
            ths = "".join(
                f"<th>{_render_inline(h, md_to_html_map=md_to_html_map, current_rel=current_rel)}</th>"
                for h in headers
            )
            out.append(f'<div class="table-wrap"><table><thead><tr>{ths}</tr></thead><tbody>{"".join(rows_html)}</tbody></table></div>')
            continue

        if _UL_RE.match(line):
            items: list[str] = []
            while i < n and _UL_RE.match(lines[i]):
                m = _UL_RE.match(lines[i])
                assert m is not None
                items.append(f"<li>{_render_inline(m.group(2).strip(), md_to_html_map=md_to_html_map, current_rel=current_rel)}</li>")
                i += 1
            out.append(f"<ul>{''.join(items)}</ul>")
            continue

        if _OL_RE.match(line):
            items = []
            while i < n and _OL_RE.match(lines[i]):
                m = _OL_RE.match(lines[i])
                assert m is not None
                items.append(f"<li>{_render_inline(m.group(2).strip(), md_to_html_map=md_to_html_map, current_rel=current_rel)}</li>")
                i += 1
            out.append(f"<ol>{''.join(items)}</ol>")
            continue

        para_lines: list[str] = []
        while i < n:
            cur = lines[i]
            if not cur.strip():
                break
            if (
                _HEADING_RE.match(cur)
                or _HR_RE.match(cur)
                or re.match(r"^ {0,3}>", cur)
                or _UL_RE.match(cur)
                or _OL_RE.match(cur)
                or re.match(r"^( *)(\x60{3,}|~{3,})", cur)
                or ("|" in cur and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]))
            ):
                break
            para_lines.append(cur.strip())
            i += 1
        body = "<br>".join(
            _render_inline(p, md_to_html_map=md_to_html_map, current_rel=current_rel) for p in para_lines
        )
        out.append(f"<p>{body}</p>")

    return "\n".join(out), toc


def _badge_html(status: str) -> str:
    st = status.upper()
    if st in ("VERIFIED", "PASS", "INTACT", "OK"):
        cls = "badge-ok"
    elif st == "WARN":
        cls = "badge-warn"
    else:
        cls = "badge-bad"
    return f'<span class="badge {cls}">{html.escape(st, quote=True)}</span>'


_SITE_CSS = """\
:root {
  --bg: #f8fafc; --surface: #ffffff; --surface-alt: #f1f5f9;
  --text: #0f172a; --muted: #475569; --border: #cbd5e1;
  --accent: #0284c7; --accent-soft: #e0f2fe;
  --ok: #059669; --ok-bg: #d1fae5; --warn: #b45309; --warn-bg: #fef3c7;
  --bad: #dc2626; --bad-bg: #fee2e2;
  --code-bg: #0f172a; --code-fg: #e2e8f0;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
}
[data-theme="dark"] {
  --bg: #0b1120; --surface: #111827; --surface-alt: #1f2937;
  --text: #e2e8f0; --muted: #94a3b8; --border: #334155;
  --accent: #38bdf8; --accent-soft: rgba(56,189,248,.14);
  --ok: #34d399; --ok-bg: rgba(16,185,129,.18); --warn: #fbbf24; --warn-bg: rgba(245,158,11,.18);
  --bad: #f87171; --bad-bg: rgba(239,68,68,.18);
}
* { box-sizing: border-box; }
body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.6; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar {
  position: sticky; top: 0; z-index: 30; display: flex; align-items: center; gap: 12px;
  padding: 10px 18px; background: var(--surface); border-bottom: 1px solid var(--border);
}
.brand { font-weight: 700; font-size: 15px; white-space: nowrap; color: var(--text); }
.search-wrap { position: relative; flex: 1; max-width: 460px; margin-left: auto; }
.search-input {
  width: 100%; padding: 7px 12px; border: 1px solid var(--border); border-radius: 8px;
  background: var(--surface-alt); color: var(--text); font-size: 13px;
}
.search-results {
  display: none; position: absolute; left: 0; right: 0; top: 38px; max-height: 360px; overflow-y: auto;
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  box-shadow: 0 12px 28px rgba(0,0,0,.22); z-index: 40;
}
.search-results.open { display: block; }
.search-item { display: block; padding: 9px 12px; border-bottom: 1px solid var(--border); color: var(--text); font-size: 12.5px; }
.search-item:hover { background: var(--accent-soft); text-decoration: none; }
.search-item-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; font-weight: 600; }
.search-item-snip { color: var(--muted); margin-top: 2px; }
.btn {
  padding: 6px 11px; border: 1px solid var(--border); border-radius: 8px;
  background: var(--surface-alt); color: var(--text); cursor: pointer; font-size: 12.5px; white-space: nowrap;
}
.btn:hover { border-color: var(--accent); }
.layout { display: grid; grid-template-columns: 260px minmax(0, 1fr); min-height: calc(100vh - 54px); }
.sidebar { background: var(--surface); border-right: 1px solid var(--border); padding: 14px; overflow-y: auto; }
.nav-title { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 8px 0 6px; }
.nav-link {
  display: flex; justify-content: space-between; align-items: center; gap: 6px;
  padding: 6px 9px; border-radius: 7px; color: var(--text); font-size: 13px; margin-bottom: 3px;
}
.nav-link:hover, .nav-link.active { background: var(--accent-soft); text-decoration: none; }
.main { padding: 22px 26px 56px; max-width: 1120px; width: 100%; }
.hero {
  background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
  padding: 20px 22px; margin-bottom: 18px;
}
.hero h1 { margin: 0 0 8px; font-size: 22px; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-top: 14px; }
.kpi { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; }
.kpi-label { font-size: 11.5px; color: var(--muted); }
.kpi-val { font-size: 19px; font-weight: 700; font-family: var(--mono); }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }
.gate-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
.gate-card { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
.gate-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; font-weight: 600; font-size: 13.5px; }
.bar { height: 6px; background: var(--border); border-radius: 99px; overflow: hidden; margin: 8px 0 6px; }
.bar-fill { height: 100%; background: var(--ok); }
.bar-fill.warn { background: var(--warn); }
.bar-fill.bad { background: var(--bad); }
.badge { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 700; font-family: var(--mono); }
.badge-ok { background: var(--ok-bg); color: var(--ok); }
.badge-warn { background: var(--warn-bg); color: var(--warn); }
.badge-bad { background: var(--bad-bg); color: var(--bad); }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12.8px; }
th, td { border: 1px solid var(--border); padding: 7px 9px; text-align: left; vertical-align: top; }
th { background: var(--surface-alt); font-weight: 600; }
code, .mono { font-family: var(--mono); font-size: .9em; }
.code-wrap { margin: 12px 0; border-radius: 9px; overflow: hidden; border: 1px solid var(--border); }
.code-bar { display: flex; justify-content: space-between; align-items: center; padding: 4px 10px; background: #1e293b; color: #cbd5e1; font-size: 11.5px; }
.copy-btn { background: transparent; color: #cbd5e1; border: 1px solid #475569; border-radius: 5px; padding: 2px 7px; cursor: pointer; font-size: 11px; }
pre { margin: 0; padding: 12px; background: var(--code-bg); color: var(--code-fg); overflow-x: auto; font-size: 12.5px; }
.quote-block { margin: 10px 0; padding: 8px 12px; border-left: 4px solid var(--accent); background: var(--accent-soft); border-radius: 0 8px 8px 0; }
.muted { color: var(--muted); font-size: 12.5px; }
.hidden { display: none !important; }
@media (max-width: 860px) { .layout { grid-template-columns: 1fr; } .sidebar { border-right: none; border-bottom: 1px solid var(--border); } }
@media print { .topbar, .sidebar, .copy-btn { display: none !important; } .layout { display: block; } }
"""

_SITE_JS = """\
(function () {
  "use strict";
  var root = document.documentElement;
  var themeBtn = document.getElementById("theme-toggle");
  function applyTheme(t) {
    root.setAttribute("data-theme", t);
    try { localStorage.setItem("sing-truth-theme", t); } catch (_) {}
  }
  var saved = null;
  try { saved = localStorage.getItem("sing-truth-theme"); } catch (_) {}
  if (saved === "dark" || saved === "light") { applyTheme(saved); }
  else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) { applyTheme("dark"); }
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      applyTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark");
    });
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest("[data-copy]") : null;
    if (btn) {
      var code = btn.closest(".code-wrap") && btn.closest(".code-wrap").querySelector("code");
      if (code && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(code.textContent || "").then(function () {
          btn.textContent = "已复制";
          setTimeout(function () { btn.textContent = "复制"; }, 1200);
        }).catch(function () {});
      }
    }
  });
  var input = document.getElementById("search-input");
  var box = document.getElementById("search-results");
  var rows = document.querySelectorAll("[data-search-text]");
  function renderDropdown(q) {
    if (!box) return;
    while (box.firstChild) box.removeChild(box.firstChild);
    var index = Array.isArray(window.__TRUTH_SEARCH__) ? window.__TRUTH_SEARCH__ : [];
    var needle = q.trim().toLowerCase();
    if (!needle) { box.classList.remove("open"); return; }
    var hits = [];
    for (var i = 0; i < index.length; i++) {
      var it = index[i];
      var hay = ((it.title || "") + " " + (it.status || "") + " " + (it.text || "")).toLowerCase();
      if (hay.indexOf(needle) !== -1) { hits.push(it); if (hits.length >= 25) break; }
    }
    if (!hits.length) {
      var empty = document.createElement("div");
      empty.className = "search-item";
      empty.textContent = "未找到匹配：" + q;
      box.appendChild(empty);
    } else {
      for (var j = 0; j < hits.length; j++) {
        var h = hits[j];
        var el = document.createElement(h.url ? "a" : "div");
        el.className = "search-item";
        if (h.url) el.href = h.url;
        var head = document.createElement("div");
        head.className = "search-item-head";
        var t = document.createElement("span");
        t.textContent = h.title || "";
        var b = document.createElement("span");
        var st = (h.status || "").toUpperCase();
        b.className = "badge " + (st === "VERIFIED" || st === "PASS" || st === "OK" ? "badge-ok" : (st === "WARN" ? "badge-warn" : "badge-bad"));
        b.textContent = st || "INFO";
        head.appendChild(t);
        head.appendChild(b);
        var sn = document.createElement("div");
        sn.className = "search-item-snip";
        sn.textContent = h.snippet || "";
        el.appendChild(head);
        el.appendChild(sn);
        box.appendChild(el);
      }
    }
    box.classList.add("open");
  }
  function filterRows(q) {
    var needle = q.trim().toLowerCase();
    for (var i = 0; i < rows.length; i++) {
      var hay = (rows[i].getAttribute("data-search-text") || "").toLowerCase();
      if (!needle || hay.indexOf(needle) !== -1) rows[i].classList.remove("hidden");
      else rows[i].classList.add("hidden");
    }
  }
  if (input) {
    input.addEventListener("input", function () {
      renderDropdown(input.value);
      filterRows(input.value);
    });
    document.addEventListener("keydown", function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        input.focus();
      } else if (ev.key === "Escape" && box) {
        box.classList.remove("open");
      }
    });
    document.addEventListener("click", function (ev) {
      if (box && !ev.target.closest(".search-wrap")) box.classList.remove("open");
    });
  }
})();
"""


def _shell_page(
    *,
    title: str,
    brand: str,
    overall_status: str,
    sidebar_html: str,
    main_html: str,
    search_index: Sequence[Mapping[str, Any]],
) -> str:
    safe_title = html.escape(title, quote=True)
    safe_brand = html.escape(brand, quote=True)
    idx_json = _safe_json_for_script(list(search_index))
    page = f"""<!DOCTYPE html>
<html lang="zh-CN" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>{safe_title}</title>
<style>{_SITE_CSS}</style>
</head>
<body>
<header class="topbar">
  <span class="brand">{safe_brand}</span>
  {_badge_html(overall_status)}
  <div class="search-wrap">
    <input id="search-input" class="search-input" type="search" placeholder="搜索门禁、发现项、文档或 SHA… (Ctrl+K)" aria-label="Search">
    <div id="search-results" class="search-results"></div>
  </div>
  <button type="button" id="theme-toggle" class="btn">明 / 暗</button>
</header>
<div class="layout">
  <aside class="sidebar">{sidebar_html}</aside>
  <main class="main">{main_html}</main>
</div>
<script>window.__TRUTH_SEARCH__ = {idx_json};</script>
<script>{_SITE_JS}</script>
</body>
</html>
"""
    return assert_zero_cdn(page)


def _as_report_dict(report: Any) -> dict[str, Any]:
    if hasattr(report, "to_dict"):
        return dict(report.to_dict())
    if isinstance(report, Mapping):
        return dict(report)
    raise TypeError(f"Expected BundleReport/SelfCertificate/dict, got {type(report).__name__}")


def export_report_html(report: Any, out_path: str | Path | None = None, *, title: str | None = None) -> str:
    """Render a single-file zero-CDN searchable HTML report for a BundleReport or SelfCertificate."""
    data = _as_report_dict(report)
    verdict = str(data.get("verdict", "VERIFIED")).upper()
    name = str(data.get("bundle_name") or data.get("run_id") or "singularity-truth-report")
    page_title = title or f"Singularity Truth · {name}"
    summary = dict(data.get("summary") or {})
    gates = list(data.get("gates") or data.get("checks") or [])
    ledger_head = str(data.get("ledger_head_hash") or "")
    ledger_valid = bool(data.get("ledger_valid", True))
    ledger_entries = list(data.get("ledger_entries") or [])

    search_index: list[dict[str, str]] = []
    sidebar_parts = ['<div class="nav-title">报告导航</div>']
    sidebar_parts.append('<a class="nav-link" href="#overview"><span>总览与锚点</span></a>')
    sidebar_parts.append('<a class="nav-link" href="#gates"><span>门禁矩阵</span></a>')
    sidebar_parts.append('<a class="nav-link" href="#findings"><span>拦截与告警</span></a>')
    if ledger_entries:
        sidebar_parts.append('<a class="nav-link" href="#ledger"><span>SHA-256 账本</span></a>')
    sidebar_parts.append('<div class="nav-title">检查项</div>')

    gate_cards: list[str] = []
    finding_rows: list[str] = []
    for g in gates:
        gid = str(g.get("gate") or g.get("check") or "gate")
        gtitle = str(g.get("title") or gid)
        gst = str(g.get("status") or "VERIFIED").upper()
        score = float(g.get("score", 1.0 if gst == "VERIFIED" else 0.0))
        blk = int(g.get("block_count", 0))
        wrn = int(g.get("warn_count", 0))
        sha = str(g.get("evidence_sha256") or "")
        pct = max(0.0, min(100.0, score * 100.0))
        fill_cls = "bar-fill" if gst == "VERIFIED" else ("bar-fill warn" if gst == "WARN" else "bar-fill bad")
        anchor = f"gate-{re.sub(r'[^a-zA-Z0-9_-]', '-', gid)}"
        sidebar_parts.append(
            f'<a class="nav-link" href="#{anchor}"><span>{html.escape(gid, quote=True)}</span>{_badge_html(gst)}</a>'
        )
        gate_cards.append(
            f'<div id="{anchor}" class="gate-card" data-search-text="{html.escape(gid + " " + gtitle + " " + gst + " " + sha, quote=True)}">'
            f'<div class="gate-head"><span>{html.escape(gid, quote=True)}</span>{_badge_html(gst)}</div>'
            f'<div class="muted">{html.escape(gtitle, quote=True)}</div>'
            f'<div class="bar"><div class="{fill_cls}" style="width:{pct:.1f}%"></div></div>'
            f'<div class="muted mono">score={pct:.1f}% · blk={blk} · wrn={wrn} · sha={html.escape(sha[:12], quote=True)}</div>'
            f"</div>"
        )
        search_index.append(
            {
                "title": f"{gid} · {gtitle}",
                "status": gst,
                "url": f"#{anchor}",
                "text": f"{gid} {gtitle} {sha}",
                "snippet": f"score={pct:.1f}% blk={blk} wrn={wrn}",
            }
        )
        for f in list(g.get("findings") or []):
            sev = str(f.get("severity", "INFO")).upper()
            code = str(f.get("code", ""))
            tgt = str(f.get("target", ""))
            ln = f.get("line")
            loc = f"{tgt}:{ln}" if ln else tgt
            msg = str(f.get("message", ""))
            fsha = str(f.get("evidence_sha256", ""))
            st = "VERIFIED" if sev == "INFO" else ("WARN" if sev == "WARN" else "BLOCKED")
            hay = f"{gid} {sev} {code} {loc} {msg} {fsha}"
            finding_rows.append(
                f'<tr data-search-text="{html.escape(hay, quote=True)}">'
                f"<td><code>{html.escape(gid, quote=True)}</code></td>"
                f"<td>{_badge_html(st)}</td>"
                f"<td><code>{html.escape(code, quote=True)}</code></td>"
                f"<td><code>{html.escape(loc, quote=True)}</code></td>"
                f"<td>{html.escape(msg, quote=True)}</td>"
                f"<td><code>{html.escape(fsha[:10], quote=True)}</code></td>"
                f"</tr>"
            )
            search_index.append(
                {
                    "title": f"{gid} · {code}",
                    "status": st,
                    "url": "#findings",
                    "text": hay,
                    "snippet": f"{loc} — {msg[:120]}",
                }
            )

    findings_html = (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Gate</th><th>状态</th><th>代码</th><th>目标</th><th>说明</th><th>SHA</th>"
        f"</tr></thead><tbody>{''.join(finding_rows)}</tbody></table></div>"
        if finding_rows
        else '<p class="muted">零阻断、零告警 — 所有已检查项均已通过。</p>'
    )

    ledger_html = ""
    if ledger_entries:
        lrows: list[str] = []
        for row in ledger_entries:
            seq = html.escape(str(row.get("seq", "")), quote=True)
            kind = html.escape(str(row.get("kind", "")), quote=True)
            subj = html.escape(str(row.get("subject_id", "")), quote=True)
            verd = str(row.get("verdict", "RECORDED"))
            eh = html.escape(str(row.get("entry_hash", ""))[:16], quote=True)
            ph = html.escape(str(row.get("prev_hash", ""))[:16], quote=True)
            lrows.append(
                f'<tr data-search-text="{seq} {kind} {subj} {html.escape(verd, quote=True)} {eh}">'
                f"<td class=\"mono\">{seq}</td><td><code>{kind}</code></td>"
                f"<td>{subj}</td><td><code>{html.escape(verd, quote=True)}</code></td>"
                f"<td class=\"mono\">{ph}</td><td class=\"mono\">{eh}</td></tr>"
            )
        ledger_html = (
            '<section id="ledger" class="card"><h2>SHA-256 证据链账本</h2>'
            f'<div class="muted mono" style="margin-bottom:8px">chain_valid={ledger_valid} · head={html.escape(ledger_head, quote=True)}</div>'
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Seq</th><th>Kind</th><th>Subject</th><th>Verdict</th><th>Prev Hash</th><th>Entry Hash</th>"
            f"</tr></thead><tbody>{''.join(lrows)}</tbody></table></div></section>"
        )

    avg_score = float(summary.get("avg_score", 1.0)) * 100.0
    total_blk = int(summary.get("block_findings", 0))
    total_wrn = int(summary.get("warn_findings", 0))
    cert_sha = str(data.get("certificate_sha256") or data.get("manifest_sha256") or "")

    main_html = (
        '<section id="overview" class="hero">'
        f"<h1>{html.escape(name, quote=True)} {_badge_html(verdict)}</h1>"
        f'<div class="muted mono">anchor={html.escape(cert_sha[:16], quote=True)} · ledger_head={html.escape(ledger_head[:16], quote=True)} · ledger_valid={ledger_valid}</div>'
        '<div class="kpi-grid">'
        f'<div class="kpi"><div class="kpi-label">总判决</div><div class="kpi-val">{html.escape(verdict, quote=True)}</div></div>'
        f'<div class="kpi"><div class="kpi-label">平均得分</div><div class="kpi-val">{avg_score:.1f}%</div></div>'
        f'<div class="kpi"><div class="kpi-label">阻断项</div><div class="kpi-val">{total_blk}</div></div>'
        f'<div class="kpi"><div class="kpi-label">告警项</div><div class="kpi-val">{total_wrn}</div></div>'
        f'<div class="kpi"><div class="kpi-label">账本记录</div><div class="kpi-val">{len(ledger_entries)}</div></div>'
        "</div></section>"
        f'<section id="gates" class="card"><h2>门禁 / 自证矩阵</h2><div class="gate-grid">{"".join(gate_cards)}</div></section>'
        f'<section id="findings" class="card"><h2>拦截与告警明细</h2>{findings_html}</section>'
        f"{ledger_html}"
    )
    doc_html = _shell_page(
        title=page_title,
        brand="Singularity Truth",
        overall_status=verdict,
        sidebar_html="".join(sidebar_parts),
        main_html=main_html,
        search_index=search_index,
    )
    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(doc_html, encoding="utf-8", newline="\n")
    return doc_html


def export_knowledge_site(
    docs: Sequence[Mapping[str, Any]],
    out_dir: str | Path,
    *,
    site_title: str = "Singularity Truth Knowledge Site",
    report: Any | None = None,
) -> dict[str, Any]:
    """Export Markdown documents + optional report into a zero-CDN searchable HTML site.

    Each item in *docs* accepts ``{"rel_path"|"path"|"name", "title", "content", "status"}``.
    """
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)

    normalized: list[dict[str, str]] = []
    md_to_html: dict[str, str] = {}
    used_files: set[str] = {"index.html", "report.html"}

    for idx, d in enumerate(docs, start=1):
        rel = str(d.get("rel_path") or d.get("path") or d.get("name") or f"doc_{idx:02d}.md").replace("\\", "/")
        title = str(d.get("title") or Path(rel).stem)
        content = str(d.get("content") or "")
        status = str(d.get("status") or "VERIFIED").upper()
        stem = re.sub(r"[^a-zA-Z0-9\u4e00-\u9fff_-]+", "_", Path(rel).stem).strip("_") or f"doc_{idx:02d}"
        out_name = f"{stem}.html"
        suffix = 2
        while out_name in used_files:
            out_name = f"{stem}_{suffix}.html"
            suffix += 1
        used_files.add(out_name)
        md_to_html[rel] = out_name
        normalized.append(
            {"rel": rel, "title": title, "content": content, "status": status, "html_file": out_name}
        )

    rep_dict = _as_report_dict(report) if report is not None else None
    overall = str(rep_dict.get("verdict", "VERIFIED")).upper() if rep_dict else (
        "BLOCKED" if any(d["status"] == "BLOCKED" for d in normalized) else (
            "WARN" if any(d["status"] == "WARN" for d in normalized) else "VERIFIED"
        )
    )

    search_index: list[dict[str, str]] = []
    for item in normalized:
        plain = re.sub(r"\s+", " ", re.sub(r"[#>*`|_]", " ", item["content"])).strip()
        search_index.append(
            {
                "title": item["title"],
                "status": item["status"],
                "url": item["html_file"],
                "text": f"{item['rel']} {plain[:4000]}",
                "snippet": plain[:140],
            }
        )

    def _sidebar(active: str) -> str:
        parts = ['<div class="nav-title">知识站点</div>']
        cls = "nav-link active" if active == "index.html" else "nav-link"
        parts.append(f'<a class="{cls}" href="index.html"><span>总览首页</span></a>')
        if rep_dict is not None:
            rcls = "nav-link active" if active == "report.html" else "nav-link"
            parts.append(f'<a class="{rcls}" href="report.html"><span>质量门禁报告</span>{_badge_html(overall)}</a>')
        parts.append('<div class="nav-title">文档目录</div>')
        for it in normalized:
            icls = "nav-link active" if active == it["html_file"] else "nav-link"
            parts.append(
                f'<a class="{icls}" href="{html.escape(it["html_file"], quote=True)}">'
                f'<span>{html.escape(it["title"], quote=True)}</span>{_badge_html(it["status"])}</a>'
            )
        return "".join(parts)

    written: list[str] = []
    for it in normalized:
        body_html, _ = render_markdown_html(
            it["content"],
            md_to_html_map=md_to_html,
            current_rel=it["rel"],
        )
        main = (
            f'<article class="card"><div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">'
            f'<h1 style="margin:0">{html.escape(it["title"], quote=True)}</h1>{_badge_html(it["status"])}</div>'
            f'<div class="muted mono" style="margin:6px 0 14px">{html.escape(it["rel"], quote=True)}</div>'
            f"{body_html}</article>"
        )
        page_html = _shell_page(
            title=f"{it['title']} · {site_title}",
            brand=site_title,
            overall_status=overall,
            sidebar_html=_sidebar(it["html_file"]),
            main_html=main,
            search_index=search_index,
        )
        (root / it["html_file"]).write_text(page_html, encoding="utf-8", newline="\n")
        written.append(it["html_file"])

    if rep_dict is not None:
        rep_html = export_report_html(rep_dict, out_path=root / "report.html", title=f"Report · {site_title}")
        assert_zero_cdn(rep_html)
        written.append("report.html")

    cards = [
        f'<a class="gate-card" style="display:block;color:var(--text)" href="{html.escape(it["html_file"], quote=True)}" '
        f'data-search-text="{html.escape(it["title"] + " " + it["rel"] + " " + it["status"], quote=True)}">'
        f'<div class="gate-head"><span>{html.escape(it["title"], quote=True)}</span>{_badge_html(it["status"])}</div>'
        f'<div class="muted mono" style="margin-top:4px">{html.escape(it["rel"], quote=True)}</div></a>'
        for it in normalized
    ]
    index_main = (
        f'<section class="hero"><h1>{html.escape(site_title, quote=True)} {_badge_html(overall)}</h1>'
        '<div class="muted">Zero-CDN · XSS-Safe · 离线全文检索知识站</div>'
        '<div class="kpi-grid">'
        f'<div class="kpi"><div class="kpi-label">总状态</div><div class="kpi-val">{html.escape(overall, quote=True)}</div></div>'
        f'<div class="kpi"><div class="kpi-label">文档数</div><div class="kpi-val">{len(normalized)}</div></div>'
        f'<div class="kpi"><div class="kpi-label">通过文档</div><div class="kpi-val">{sum(1 for d in normalized if d["status"] == "VERIFIED")}</div></div>'
        "</div></section>"
        f'<section class="card"><h2>文档列表</h2><div class="gate-grid">{"".join(cards)}</div></section>'
    )
    index_html = _shell_page(
        title=site_title,
        brand=site_title,
        overall_status=overall,
        sidebar_html=_sidebar("index.html"),
        main_html=index_main,
        search_index=search_index,
    )
    (root / "index.html").write_text(index_html, encoding="utf-8", newline="\n")
    written.append("index.html")
    return {
        "out_dir": str(root),
        "overall_status": overall,
        "pages": sorted(written),
        "docs_exported": len(normalized),
    }
