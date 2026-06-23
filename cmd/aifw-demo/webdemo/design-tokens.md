# AI Gateway Design System — v2 "Refined Observatory"

## Design Tokens (shared across all 4 CSS files)

### Color Palette

**Base (warm dark):**
- --bg-deepest: #0c0f16 (body background — slightly warm, not pure cold)
- --bg-surface: #141820 (card/panel backgrounds)
- --bg-elevated: #1c2029 (elevated elements, hover states)
- --bg-overlay: rgba(20, 24, 32, 0.92) (header, modals)
- --border-subtle: rgba(255, 255, 255, 0.06) (dividers, card borders)
- --border-medium: rgba(255, 255, 255, 0.10) (active borders)

**Text:**
- --text-primary: #e8eaed (warm white — not pure #f1f5f9)
- --text-secondary: #a1a7b4 (readable muted)
- --text-tertiary: #6b7280 (labels, captions)
- --text-disabled: #4a4f5a

**Accent (teal-cyan instead of indigo — more "observatory/control room"):**
- --accent: #14b8a6 (teal-500 — fresh, professional, not overused)
- --accent-hover: #2dd4bf (teal-400)
- --accent-soft: rgba(20, 184, 166, 0.12)
- --accent-border: rgba(20, 184, 166, 0.25)
- --accent-glow: 0 0 20px rgba(20, 184, 166, 0.15)

**Status:**
- --status-allow: #34d399 (emerald — keep, it works)
- --status-allow-bg: rgba(52, 211, 153, 0.10)
- --status-block: #f87171 (red-400 — slightly warmer)
- --status-block-bg: rgba(248, 113, 113, 0.10)
- --status-warn: #fbbf24 (amber — keep)
- --status-warn-bg: rgba(251, 191, 36, 0.10)
- --status-info: #60a5fa (blue-400)
- --status-info-bg: rgba(96, 165, 250, 0.10)

### Typography

**Headings:** 'DM Sans', sans-serif (geometric, modern, free Google Font)
- Load: @import url('https://fonts.googleapis.com/css2?family=DM+Sans:ital,opsz,wght@0,9..40,400;0,9..40,500;0,9..40,600;0,9..40,700;1,9..40,400&display=swap');

**Body:** 'IBM Plex Sans', sans-serif (clean, technical, great for data)
- Load: @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@300;400;500;600&display=swap');

**Mono:** 'IBM Plex Mono', monospace (matches body font, technical feel)
- Load: @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&display=swap');

### Spacing Scale
- --space-xs: 4px
- --space-sm: 8px
- --space-md: 12px
- --space-lg: 16px
- --space-xl: 24px
- --space-2xl: 32px
- --space-3xl: 48px

### Border Radius
- --radius-sm: 6px
- --radius-md: 10px
- --radius-lg: 14px
- --radius-xl: 20px
- --radius-full: 999px

### Shadows
- --shadow-sm: 0 1px 2px rgba(0,0,0,0.3)
- --shadow-md: 0 4px 12px rgba(0,0,0,0.25)
- --shadow-lg: 0 8px 24px rgba(0,0,0,0.3)
- --shadow-glow: 0 0 20px var(--accent-soft)

### Texture
- Subtle noise overlay on body: background-image with SVG noise at 3-5% opacity
- Gradient mesh on hero sections: radial gradients with accent color at low opacity

### Key Changes from v1
1. Cold indigo (#6366f1) → Warm teal (#14b8a6) — more distinctive, feels "observatory"
2. Pure cold slates → Warmer darks with slight warmth
3. Inter/system fonts → DM Sans headings + IBM Plex Sans body
4. Flat surfaces → Subtle depth with soft inner shadows and borders
5. No texture → Very subtle noise grain on backgrounds
6. Generic badges → Slightly larger, more padded, with subtle glow on status
