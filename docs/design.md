# Alpha Desktop Design System

Alpha Desktop (`apps/alpha-desktop`) is a native-feeling macOS dark-mode application built around crisp typography, layered obsidian surfaces, strict 8px spacing rhythm, and calm, non-blocking motion.

## 1. Typography
- **UI Sans:** `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", sans-serif` (zero remote fonts).
- **Monospace (code, OIDs, `NodeId`s, shortcuts only):** `"SF Mono", ui-monospace, Menlo, monospace` with `font-variant-numeric: tabular-nums`.
- **Scale:**
  - View / Modal Titles: `18px` (`font-weight: 600`, `letter-spacing: -0.02em`)
  - Section Headers: `14px` (`font-weight: 600`)
  - Body / Rows / Inputs / Buttons: `13px–13.5px` (`line-height: 1.5`)
  - Secondary / Meta: `12px` (`--text-secondary: #b4b4be`, `--text-muted: #868692`, WCAG AA >= 4.5:1 on `#09090b`)

## 2. 8px Spacing Grid & Radii
- Spacing tokens: `--space-1: 4px`, `--space-2: 8px`, `--space-3: 12px`, `--space-4: 16px`, `--space-6: 24px`, `--space-8: 32px`.
- Squircle radii: `--radius-sm: 6px` (pills/inputs), `--radius-md: 8px` (buttons/nav items), `--radius-lg: 12px` (cards/modals/drawers).

## 3. Surfaces & Material
- **Canvas:** `#09090b` (`--bg-canvas`)
- **Chrome / Sidebar / TopBar:** Solid fallback `#0d0e13` (`--bg-chrome-solid`), upgraded via `@supports (backdrop-filter: blur(20px))` to `rgba(9, 9, 11, 0.86)` with `blur(20px) saturate(140%)`.
- **Elevated / Hover / Input:** `rgba(255,255,255,0.025)` / `0.045` / `0.035` with `1px solid rgba(255,255,255,0.07)` hairline dividers.

## 4. Color Semantics
- **Primary Accent (Indigo):** `--accent: #6366f1`, `--accent-hover: #4f46e5`, `--accent-bg: rgba(99, 102, 241, 0.14)` — reserved for primary CTAs, active indicators, and focus rings.
- **Status-Only Semantic Colors:**
  - Healthy / Verified / Clean: `#10b981` (`--emerald-text`)
  - Pending / Local Only / Uncommitted: `#f59e0b` (`--amber-text`)
  - Error / Rejected / Cycle: `#f43f5e` (`--rose-text` / `--status-red`)

## 5. Motion & Accessibility
- All transitions and keyframe animations use `transform` and `opacity` only (`150ms–260ms`, `cubic-bezier(0.16, 1, 0.3, 1)` or gentle spring `cubic-bezier(0.22, 1, 0.36, 1)`).
- `@media (prefers-reduced-motion: reduce)` disables non-essential motion and collapses transition/animation durations to `0.01ms`.
- Strict CSP (`default-src 'self'`, zero external fonts or remote assets).
