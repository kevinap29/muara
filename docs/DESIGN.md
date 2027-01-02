# Muara — Design System & Prototype Canon

Single source of truth for **Muara**'s Operator Dashboard UI (`frontend/`) and standalone HTML prototypes (`_prototypes/`). Both `ui-prototyper` and `frontend-mobile` must align strictly to this document and [`frontend/src/app.css`](../frontend/src/app.css).

## 1. Brand & Copy Rules
- **Product Name:** **Muara** — strictly **no `"MCP"` suffix** in product name, headers, logos, wordmarks, or page titles.
- **Emblem:** 3-ribbon gradient Confluence M (`viewBox="0 0 32 32"`, `#38BDF8 -> #0EA5E9 -> #0284C7`, inner `#E0F2FE` accent) from `frontend/src/lib/components/BrandLogo.svelte`. In Svelte components use `$props.id()` for SVG `<linearGradient>` IDs; in HTML favicon use percent-encoded namespace (`http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg`) to pass `EmbeddedAdminUiTests`.
- **Voice:** Direct, technical, concise, zero filler/marketing fluff. Avoid shouting `UPPERCASE tracking-wider` labels outside compact table headers.
- **Factual Crypto/Runtime Copy:** Password hashing is **`PBKDF2-HMAC-SHA256`** (`310,000` iterations) — never write `Argon2`/`bcrypt`. Secret encryption is **`AES-256-GCM`**. Never display raw secrets, hashes, tokens, or `ex.Message`.

## 2. Color Tokens (Dark-Only — Obsidian Zinc)
Production dashboard is **strictly dark-only** (`color-scheme: dark`). Prototypes must **not** add light-mode toggles or invent divergent palettes.

| Token (`@theme` in `frontend/src/app.css`) | Hex | Usage |
| :--- | :--- | :--- |
| `--color-canvas` | `#09090b` | Page backdrop, input wells, nested code/mono surfaces |
| `--color-surface` | `#18181b` | Sidebar, primary cards, dialogs, table frames |
| `--color-surface-elevated` | `#202024` | Hovers, neutral chips, subtle headers |
| `--color-line` | `#27272a` | Default 1px borders & dividers |
| `--color-line-strong` | `#3f3f46` | Emphasized borders, secondary button outlines, modal frames |
| `--color-ink` | `#f4f4f5` | Primary headings, active text, numeric values |
| `--color-ink-muted` | `#a1a1aa` | Secondary body text, inactive nav items |
| `--color-ink-dim` | `#8e8e98` | Descriptions, metadata, timestamps, hints |
| `--color-accent` | `#0ea5e9` | Primary CTA fill, active borders, focus accent |
| `--color-accent-bright` | `#38bdf8` | Active links, tool names, `:focus-visible` outline |
| `--color-accent-soft` | `#0c4a6e` | Subtle selected/sticky-bar tints |

### Semantic Status Colors
- **Success / Online / Live-apply / `ALLOW`:** `emerald` (`border-emerald-700`, `bg-emerald-950/60`, `text-emerald-300`, dot `bg-emerald-400`).
- **Warning / Degraded / Sensitive / `Restart required` / `env`:** `amber` (`border-amber-700`, `bg-amber-950/60`, `text-amber-300`).
- **Error / Offline / `DENY` / Destructive:** `rose` (`border-rose-700`, `bg-rose-950/60`, `text-rose-300`).
- **Info / `db` override / `HTTP` / `stdio` tag:** `sky` (`border-[#0EA5E9]`, `bg-[#0C4A6E]/50`, `text-accent-bright`) or neutral elevated chip.

### Prototype Tailwind Play CDN Rule
- Use **solid** borders (`border-[#27272A]` or `border-[#3F3F46]`), **never** opacity-modified custom-color borders like `border-line/60` (Tailwind Play CDN drops the color and renders white hairlines).

## 3. Typography & Micro-Utilities
- **UI Sans:** `"Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif`
- **Monospace:** `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` (for slugs, keys, `clientId`, `requestId`, URLs, ports, versions, counts).
- **Numeric alignment:** Always apply `.tabular-nums` on durations, counters, versions, and numeric inputs.
- **Scrollbars:** Apply `.muara-scroll` (`scrollbar-width: thin; scrollbar-color: #27272a transparent`).
- **Focus:** Preserve global `2px solid #38bdf8` `:focus-visible` outline with `outline-offset: 2px`.
- **Ambient Glow:** Use `.muara-ambient-glow` sparingly (Login & Overview hero only — keep Settings/tables flat matte).

## 4. Layout Shell & Navigation
- **Desktop (`>= lg` / `1024px`):** Fixed-height sticky left sidebar `w-64` (`#18181b`, `border-r #27272a`) + flexible main column (`min-w-0 flex-1`).
- **Active Nav Item:** Neutral elevated fill + `2px` left Electric Sky bar (`#0EA5E9`) — avoid loud full-blue pills in sidebar.
- **Top Header:** Sticky `h-16`, `bg-[#09090B]/95 backdrop-blur-sm border-b #27272a`, left title + 1-line muted description, right compact `Refresh Upstreams` button. Mobile shows hamburger button (`lg:hidden`) + `Live` pill.
- **Content Width:** `max-w-7xl mx-auto px-4 py-6 sm:px-6 lg:px-8`.
- **Navigation Order (`v0.3.2`):** `Overview`, `Upstreams`, `Profiles`, `Auth & Connectors`, `Live Audit`, `Settings`.
- **Bottom Sidebar Footer:** `Event stream` (`Live` dot), `Version` (matches `MuaraVersion.Current`), `Sign out` button.

## 5. Components & Interaction Rules
- **Cards:** Single flat card (`rounded-xl border border-[#27272A] bg-surface`). Avoid card-inside-card nesting unless rendering a code/mono preview box or expandable row detail.
- **Badges / Pills:** Max `1` status dot per row; `rounded-full` compact `text-[10px]`/`text-[11px]` `font-mono`. Never stack redundant pills for the same state.
- **Source & Mutability Badges (`Settings`):** `default` (zinc), `env` (amber), `db` (sky), `file` (locked zinc + lock icon for auto-generated `/data/master.key`), `env-only` (locked zinc + lock icon), `Restart required` (amber).
- **Forms & Dialogs:** Native `<dialog>` in Svelte 5 with `{@attach}` lifecycle; `rounded-xl border border-[#3F3F46] bg-surface`, backdrop blur, `Escape` closes, explicit `Cancel` + primary action.
- **Toasts:** Bottom-right `fixed bottom-4 right-4 z-50 max-w-[calc(100vw-2rem)]` so messages never clip horizontally on narrow viewports.
- **Tables:** Horizontal overflow wrapper (`overflow-x-auto muara-scroll`) inside card frame; `whitespace-nowrap` on timestamps, decisions, and durations.

## 6. Mobile & Prototype Preview Rules
- **Single Living Prototype (MANDATORY):** Maintain **one** canonical prototype file at **`_prototypes/dashboard.html`** and evolve it in place across versions. Never create fragmented per-version or "delta-only" prototype files that drop existing tabs, columns, or controls.
- **Mobile Breakpoint (`< 1024px`):** Hide desktop sidebar, show top-left hamburger opening slide-over drawer (`role="dialog" aria-modal="true"`), stack form/setting rows vertically (`flex-col sm:flex-row`).
- **Prototype `Mobile Preview` Toggle Trap (MANDATORY):** Never simulate mobile by only wrapping the page in `max-w-[390px]` — Tailwind `lg:` media queries read the real browser window width, keeping the `w-64` desktop sidebar open and crushing content into `~134px`. Instead, toggle an explicit `.proto-mobile` class on the root shell that CSS-overrides sidebar visibility, hamburger display, drawer positioning, padding, and horizontal stacking inside the `390px` frame (or render inside a `390px` `<iframe srcdoc>`).
- **Real Defaults Only:** Prototypes must mirror actual backend defaults from `src/Muara.Core/Common/MuaraOptions.cs` (e.g., `CircuitBreakerFailureThreshold = 2`, `CircuitBreakerCooldownSeconds = 15`, `AdminSessionTtlHours = 12`, `DcrRateLimitPerMinute = 5`, `StdioShutdownTimeoutSeconds = 1..10`) and safe API representations (`"configured (env)"` / `"configured (file)"` / `"configured"` / `"missing"`, never fake crypto labels).
- **Zero Untrusted HTML:** No `{@html}` in Svelte 5, no `innerHTML` with dynamic data in prototypes.
