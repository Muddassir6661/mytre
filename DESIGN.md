# MyTRE Design System

**MyTRE** is a homelab adversary emulation framework — a security operations dashboard for running structured ATT&CK campaigns against a local target, monitoring SIEM detections, and reviewing campaign reports. Used by a single operator (the homelab owner) on a large monitor, in a dark room, usually during active testing.

---

## Aesthetic Direction

**Dark ops terminal.** Not sci-fi, not consumer. The look of a well-maintained security tool: dense, information-first, no decoration that doesn't earn its place. The colour palette is built from ink and steel with one warm signal colour (cyan) that marks live state and primary actions. No gradients. No glow effects. No glassmorphism. No rounded corners on everything — radius is reserved for containers and badges, not chrome.

**Tone:** utilitarian, precise, calm under load.

---

## Colour Palette

Three primary colours. Accent colours exist for status semantics only — they are not for decoration.

| Token | Value | Role |
|---|---|---|
| `--bg-main` | `#0a0d12` | Page background |
| `--bg-panel` | `#10151c` | Panel / sidebar surface |
| `--bg-task` | `#151c25` | Task row, card surface |
| `--bg-log` | `#070a0e` | Log / code surface |
| `--border-color` | `#1e2731` | Default border |
| `--border-light` | `#2b3744` | Elevated / hover border |
| `--text-primary` | `#e7edf2` | Body text |
| `--text-secondary` | `#9aabb8` | Labels, metadata |
| `--accent-cyan` | `#2fe0c4` | **Primary accent** — live state, primary CTA, active nav |

**Status-only accents** (never used for decoration):

| Token | Value | Meaning |
|---|---|---|
| `--accent-green` | `#3ad488` | Success, completed, online |
| `--accent-red` | `#f0604f` | Failure, error, danger action |
| `--accent-orange` | `#f0a84f` | Running, warning, in-progress |
| `--accent-blue` | `#4fb6f0` | Recon phase tag |
| `--accent-purple` | `#b48af0` | Discovery phase tag |
| `--accent-pink` | `#f06fa8` | Lateral movement phase tag |

**Rule:** no accent colour appears as a background fill wider than a badge or tag. Status dots are 6–10px. Phase tags use 10% opacity backgrounds.

---

## Typography

Two families. No others.

| Token | Family | Use |
|---|---|---|
| `--font-sans` | Space Grotesk | All UI text, headings, labels, buttons |
| `--font-mono` | IBM Plex Mono | Timestamps, rule IDs, log output, metadata, code |

**Scale (locked — do not add intermediate sizes):**

| Class | Size | Weight | Use |
|---|---|---|---|
| `.text-sans-bold-24` | 24px / 700 | Panel hero numbers, empty-state headings |
| `.text-sans-bold-16` | 16px / 700 | Brand name |
| `.text-sans-bold-15` | 15px / 700 | Page titles |
| `.text-sans-bold-13` | 13px / 700 | Panel titles, section headings |
| `.text-sans-med-13` | 13px / 500 | Nav items, primary body |
| `.text-sans-med-11` | 11px / 500 | Nav section labels |
| `.text-sans-13` | 13px / 400 | Body copy, descriptions |
| `.text-sans-12` | 12px / 400 | Secondary body |
| `.text-mono-12` | 12px / 400 | Log messages |
| `.text-mono-11` | 11px / 400 | Panel metadata, alert timestamps |
| `.text-mono-10` | 10px / 400 | Sidebar footer status, small meta |
| `.text-mono-9` | 9px / 400 | Badges |
| `.text-mono-sb-10` | 10px / 600 | Sidebar badge counts |
| `.text-mono-sb-9` | 9px / 600 | Tight badge labels |

**Rules:**
- Body size floor: 11px mono, 12px sans
- Headings: one weight (700), one colour (`--text-primary`). Never italic inside a heading
- Labels, captions, table headers: sentence case, never tracked capitals
- Mono is for data only: timestamps, IDs, log lines, counts in tight spaces. Not for headings or body copy

---

## Spacing & Layout

**Base unit: 4px.** All spacing is a multiple of 4.

| Token | Value | Use |
|---|---|---|
| `--space-4` | 4px | Icon gap, tight internal padding |
| `--space-8` | 8px | Compact padding, gap between badge and label |
| `--space-11` | 11px | Task row internal gap, log line gap |
| `--space-12` | 12px | Card gap, section gap |
| `--space-13` | 13px | Panel header vertical padding |
| `--space-16` | 16px | Panel body padding, section gap |
| `--space-18` | 18px | Dashboard body gap |
| `--space-24` | 24px | Page body padding, dashboard body padding |

**Container model:**
- Full-height layout: `html, body, #root` all `height: 100%; overflow: hidden`
- Pages use `display: flex; flex-direction: column; height: 100%; overflow: hidden`
- Scrollable columns use `overflow-y: auto` with `min-height: 0` to allow flex shrink
- Never `overflow-x: visible` on a scroll container — always clip at the panel boundary

---

## Border Radius

| Context | Value |
|---|---|
| Panel, card, popup | `10px` |
| Button | `7px` |
| Badge, tag, status pill | `3–4px` |
| Progress bar segment | `3px` |
| Dot | `50%` |

Radius is for containers and interactive elements. Never apply to separators, borders, or layout wrappers that don't form a visual card.

---

## Components

### Panel
```
background: var(--bg-panel)
border: 1px solid var(--border-color)
border-radius: 10px
display: flex; flex-direction: column
```
Panel header: `padding: 13px 16px; border-bottom: 1px solid var(--border-color)`  
Title: `.text-sans-bold-13`  
Meta: `.text-mono-11; color: var(--text-secondary)`

### Button

| Variant | Background | Text | Weight | Height |
|---|---|---|---|---|
| Primary | `--accent-cyan` | `#04221c` | 600 | 32px |
| Danger | `--accent-red` | `#2a0a07` | 700 | 33px |
| Secondary | `--bg-task` + border | `--text-secondary` | 400 | 32px |
| Ghost | transparent + border | `--text-secondary` | 400 | 30px |

Padding: `0 13px`. Border-radius: `7px`. Font: `--font-sans`. Hover: `opacity: 0.85`.  
Transition: `opacity 0.15s ease` only. Never `transition: all`.

### Badge
Cyan background (`--accent-cyan`), dark text (`#0a0d12`), mono 9px/600, `2px 6px` padding, `border-radius: 4px`. Used for live counts in sidebar nav.

### Tag (phase labels)
10px sans, `2px 7px`, `border-radius: 3px`, 500 weight. Each phase has a fixed colour pair (10% opacity background + full-opacity text from the status-only accent set).

### Status pill
`padding: 3px 9px; border-radius: 4px; font-weight: 600`  
Running: orange at 12% opacity bg + orange text + 25% border  
Completed/done: green at 10% opacity bg + green text + 20% border

### Status dot
`border-radius: 50%`. Sizes: 6px, 8px, 10px. Colours from accent set.  
Glow: `box-shadow: 0 0 0 4px rgba(colour, 0.1)` for online state only.  
Pulse animation for live/online state.

### Scrollbar (custom, all scrollable panels)
```css
::-webkit-scrollbar       { width: 5px }
::-webkit-scrollbar-track { background: transparent }
::-webkit-scrollbar-thumb { background: var(--border-light); border-radius: 3px }
::-webkit-scrollbar-thumb:hover { background: var(--text-secondary) }
```
Applied to: `.dashboard-left`, `.dashboard-right`, `.log-container`, `.popup-panel`, any scrollable panel.

---

## Motion

**Principle:** state changes only. No decorative animation.

| Animation | Duration | Easing | Use |
|---|---|---|---|
| `fade-in` | 250ms | ease | Panel/overlay appear |
| `slide-in-log` | 300ms | ease | New log line entry |
| `pulse-dot` | 2s | ease-in-out / infinite | Live status dot |
| `spin` | 700ms | linear / infinite | Loading spinner |
| Progress bar fill | 600ms | ease | `transition: width 0.6s ease` |
| Button hover | 150ms | ease | `transition: opacity 0.15s ease` |

Never animate `width`, `height`, `top`, `left`.  
Always provide `prefers-reduced-motion: reduce` fallback: set `animation: none` and remove transitions.

---

## Layout Conventions

### App shell
```
Sidebar (fixed width) | App main (flex: 1, overflow: hidden)
```
Sidebar: `--bg-sidebar` surface, `border-right: 1px solid var(--border-color)`.

### Dashboard
```
Top bar (56px, flex-shrink: 0)
Body (flex: 1, min-height: 0, padding: 24px, gap: 18px):
  Left column (flex: 1, flex-direction: column, gap: 16px, overflow-y: auto)
    Summary cards (row, gap: 12px)
    Mid row (flex: 1, min-height: 0, gap: 16px):
      Campaign progress panel (flex: 1, overflow-y: auto)
      Live log panel (width: 340px, flex-direction: column, min-height: 0)
  Right column (width: 310px, flex-shrink: 0, overflow-y: auto, border-radius: 10px)
    Wazuh alerts panel (height: 100%, border-radius: 10px, overflow: hidden)
```

### Page top bar
Height: 56px. Padding: `0 24px`. `border-bottom: 1px solid var(--border-color)`.

---

## Phase System

Five campaign phases, each with a fixed colour and tag class:

| Phase | ID | Colour | Tag class |
|---|---|---|---|
| Reconnaissance | `recon` | `--accent-blue` `#4fb6f0` | `.tag-recon` |
| Initial Access | `access` | `--accent-orange` `#f0a84f` | `.tag-initial-access` |
| Discovery | `discover` | `--accent-purple` `#b48af0` | `.tag-discovery` |
| Lateral Movement | `lateral` | `--accent-pink` `#f06fa8` | `.tag-lateral` |
| Exfiltration | `exfil` | `--accent-red` `#f0604f` | `.tag-exfil` |

Phase colours are non-negotiable — they carry ATT&CK semantic meaning across all views (dashboard, reports, attack coverage).

---

## Anti-patterns (never do these)

- No purple-to-blue gradients anywhere
- No glassmorphism (backdrop-filter blur, translucent panels)
- No neon glow effects (box-shadow with large spread on text or non-status elements)
- No `transition: all`
- No emoji as icons — use SVG with stroke
- No literal colour values past the `:root` token block
- No italic text in headings
- No tracked/spaced-out capitals for labels
- No decorative status dots (dots signal live state only)
- No `overflow: hidden` on `html`/`body` — use `overflow-x: clip` if needed to prevent horizontal scroll while keeping vertical scroll intact on the page level (the app uses a full-height layout so body overflow is `hidden` by design; do not change this)
- No card-inside-card nesting (panel > card > card)
- No invented metrics, fake testimonials, placeholder logos in campaign reports
