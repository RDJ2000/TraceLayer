# TraceLayer plan: appearance, theme toggle, and everything remaining

Written 2026-11-04. Companion to `ROADMAP.md` (what exists) and `SPEC-v2.md` (requirements). This file is the plan
for what comes next. Nothing here is built yet unless it says so. Section 9 lists decisions that need the owner.

---

## 1. Direction: "Ink and Paper"

Professional first, with a deliberate artistic layer on top. An evidence tool should feel calm, precise and
trustworthy (an instrument), not decorative. The art direction lives in a few chosen moments (the brand mark, the
signature gradient, charts, empty states, motion), never in the data itself.

- **Ink (dark, default):** midnight blue-black surfaces, one cool "signal" cyan accent, warm amber/coral only for risk.
  Mood: a quiet lab at night, instruments glowing softly.
- **Paper (light):** warm ivory surfaces (not sterile grey), white cards, ink-blue text, deep teal accent.
  Mood: a printed case file on a clean desk.
- **One rule keeps it coherent:** colour carries meaning.
  accent = action / selection / focus; severity = risk; provenance = how well supported. Nothing else is coloured.

## 2. What is wrong with today's palette

| Problem | Why it matters |
|---|---|
| Accent teal (hue ~172) sits almost on top of "Observed" green (~160) | Buttons, selection and "this is solid evidence" look related when they mean different things |
| Light theme uses cool grey backgrounds | Feels clinical and flat; harder on the eyes for long sessions than a warm neutral |
| Surfaces are flat, one step apart | Little depth; cards, rows and panels blur together |
| Charts are single-colour (coverage, categories, histogram) | No visual rhythm; severity is not legible at a glance |
| No brand moment | Logo is a stroke icon; Cases, empty states and scan progress have no identity |
| Palette is defined in one flat list | Cannot add themes or accents without touching components |
| No user control | Follows the OS only; no manual toggle, no accent choice, no contrast option |

## 3. New palette (contrast-verified)

Every pair below was checked with `ui/tools/check-contrast.js` (WCAG 2.x): text at 4.5:1 or better on every
surface it can appear on, accent text and primary buttons >= 4.5:1, every severity/provenance badge >= 4.5:1 on its own
tint. **0 failing pairs.** Re-run the script whenever a token changes.

### 3.1 Tokens

| Token | Ink (dark) | Paper (light) | Used for |
|---|---|---|---|
| `bg` | `#0a0e15` | `#f5f3ee` | App background |
| `panel` | `#101620` | `#ffffff` | Cards, sidebar |
| `raised` | `#161d2a` | `#f0ede6` | Inputs, hover surfaces, nested blocks |
| `hover` | `#1c2535` | `#e8e4db` | Row/button hover |
| `line` | `#222c3d` | `#e2ddd2` | Hairlines |
| `line-strong` | `#2f3c52` | `#cfc8ba` | Control borders |
| `text` | `#eaf0f8` | `#151c2a` | Primary text |
| `text-2` | `#b2bfd2` | `#44506a` | Secondary text |
| `text-3` | `#8795ab` | `#586680` | Tertiary text (>= 4.5:1 even on `raised`) |
| `accent` | `#36c6d8` | `#08707f` | Actions, selection, focus |
| `accent-ink` | `#04242a` | `#ffffff` | Text on accent buttons |
| `sev-high` | `#f47b84` | `#bf2f3a` | High risk |
| `sev-med` | `#f5b04f` | `#85500a` | Medium risk |
| `sev-low` | `#7db2ff` | `#1c5fcc` | Low risk |
| `sev-info` | `#9aa7bb` | `#566579` | Informational |
| `observed` | `#62d99a` | `#0d6b43` | Provenance: directly recorded |
| `inferred` | `#bba9ff` | `#6a40d4` | Provenance: derived by a rule |
| `missing` | `#9aa7bb` | `#566579` | Provenance: not recorded (dashed style) |

Measured ratios (selection): Ink text 15.9 / text-2 10.6 / text-3 5.6 on `raised`; accent on panel 8.8; primary
button 7.9. Paper text-3 4.95 on `raised`; accent on `raised` 4.94; primary button 5.8.

### 3.2 Hue map (keeps meaning unambiguous)

| Role | Hue (dark / light) |
|---|---|
| Accent (cyan) | 187 / 188 |
| Observed (green) | 148 / 154 |
| Low (blue) | 216 / 217 |
| Inferred (violet) | 253 / 257 |
| Medium (amber) | 35 / 34 |
| High (coral-red) | 356 / 355 |

Accent is now ~40 degrees from Observed (was ~12). Severity and provenance also carry a **second cue** (label text,
dot vs dashed ring) so colour is never the only signal (colour-blind safe).

### 3.3 The artistic layer (used sparingly)

1. **Signature gradient** `accent -> iris` (`#36c6d8 -> #7c8cff` dark, `#08707f -> #3f56d9` light). Only on: logo mark,
   progress ring stroke, active-nav indicator, primary button hover sheen, histogram selection edge.
2. **Ambient glow:** a very low-opacity radial wash behind the page header and the Cases hero (4-6% in Ink, off in Paper).
3. **Depth:** three elevation steps (panel / raised / overlay) with a 1px inner highlight on cards in Ink and a soft
   warm shadow in Paper; drawer and menus get the overlay shadow.
4. **Charts with rhythm:** histogram bars get a vertical gradient and severity-coloured caps; coverage bars use the
   signature gradient; category and inventory bars use a restrained 5-colour categorical ramp (derived from the
   accent, inferred, low, observed, sev-info) instead of one colour.
5. **Brand moment:** a refined logo mark (trace line that settles into a "T"), used in the sidebar, the Cases hero,
   the window icon and an animated one-time draw-on at first launch. Respects reduced motion.
6. **Empty states:** small line illustrations (no cases, no findings, no events match) in the accent gradient at 12%.
7. **Motion:** 150-200 ms, ease-out, opacity/transform only; running-scan pulse; row hover lift 1px; everything off
   under `prefers-reduced-motion`.
8. **Typography polish:** keep Segoe UI Variable (offline, no licensing); add `font-variant-numeric: tabular-nums`
   everywhere numbers align, tighter heading tracking, and a mono stack (Cascadia) for data only. Option (decision
   D3): bundle one open-licensed UI font for identical rendering on every PC.

## 4. Theme toggle ("Appearance")

### 4.1 What the user controls

| Setting | Options | Default |
|---|---|---|
| Mode | System, Light (Paper), Dark (Ink) | System |
| Accent | Cyan, Indigo, Violet, Emerald, Graphite (neutral) | Cyan |
| Contrast | Standard, High | Standard |
| Density | Comfortable (36px controls), Compact (30px) | Comfortable |
| Motion | System, Reduced | System |

Accent presets are chosen to avoid the severity hues (no red/amber presets). Each preset defines `accent`,
`accent-hover`, `accent-ink`, `accent-soft` for both modes and is **validated by the script** (>= 4.5:1 text, >= 4.5:1
primary button, hue not within 25 degrees of any severity/provenance hue, or flagged).

### 4.2 Where it lives

- A **sidebar footer button "Appearance"** opens a popover (Mode segmented control, accent swatches, contrast and
  density switches, live preview as you click). Replaces the current Time-zone block position; the time zone moves
  into the same popover and later into a Settings screen.
- Keyboard: `Ctrl+Shift+L` cycles System/Light/Dark.

### 4.3 How it is built

1. **Three token layers:** primitives (raw hex ramps) -> semantic (`--bg`, `--text`, `--accent`, `--sev-*`) ->
   component tokens (`--btn-bg`, `--card-border`). Components only read semantic/component tokens.
2. **Selectors:** `:root[data-theme='dark'|'light']`, `[data-accent]`, `[data-contrast='high']`, `[data-density]`.
   "System" resolves via `prefers-color-scheme` in JS and writes `data-theme`, so there is a single code path.
3. **No flash of wrong theme:** a tiny inline script in `index.html` reads `localStorage` and sets the attributes
   before first paint; default follows the OS.
4. **Persistence:** `localStorage` (`tl.appearance`) with try/catch; later mirrored to a Tauri settings file so it
   survives a cleared WebView cache.
5. **Native chrome in sync:** call the Tauri window `setTheme` so the title bar, scrollbars and form controls match;
   set `color-scheme` and `<meta name="theme-color">`.
6. **Service:** `core/appearance.ts` (signals: mode, accent, contrast, density; `effective` theme computed), with a
   `matchMedia` listener for System mode.
7. **Tests:** unit tests for resolution (System + OS change), persistence fallbacks, and a script check over
   every accent x mode x contrast combination.

## 5. Appearance work breakdown

| Step | What | Effort | Done when |
|---|---|---|---|
| A1 | Move the stylesheet to three token layers; swap in the new Ink/Paper values; no visual regressions | M | Audit clean in both themes; screenshots reviewed |
| A2 | Appearance service + popover + no-flash init + persistence + Tauri `setTheme` | M | Toggle works live, survives restart, no flash |
| A3 | Accent presets + contrast High mode + Density | M | All combinations pass `check-contrast.js` |
| A4 | Artistic layer: gradient, glow, elevation, chart styling, logo, empty states, motion | L | Side-by-side review with the owner |
| A5 | QA: contrast script in the build, repeatable UI audit (icons, alignment, clipping, contrast), light/dark/high screenshots | S | `npm run check:ui` passes |
| A6 | Window icon set (16-256 px), `.ico` regenerated from the new mark | S | Taskbar/Alt-Tab icon matches |

**Acceptance for the whole appearance track:** every text/badge/button pair >= 4.5:1 in all 2 modes x 2 contrast
levels x 5 accents; no colour-only meaning; theme change never reloads data or loses scroll/selection; first paint
already themed; reduced motion honoured.

## 6. Everything else remaining

Effort: S = under half a day, M = 1-2 days, L = several days. Priority: P1 do soon, P2 next, P3 later.

### 6.1 Evidence and analysis

| Item | Priority | Effort | Notes |
|---|---|---|---|
| Finding annotations (status + note, survives re-analysis, shown in report) | P1 | M | Roadmap 7.1. Closes the driver findings from the first case |
| Known-good baseline (signers, vendors, PUA class) | P1 | M | Demotes Bitwarden/Discord/IObit noise |
| Download provenance (Zone.Identifier URL -> timeline) | P2 | S | Roadmap 7.2 |
| Domain names for connections (DNS cache join) | P2 | S | Roadmap 7.3 |
| Browser extension risk score | P2 | S | Roadmap 7.4 |
| Clock-change / discontinuity rule | P2 | S | Roadmap 7.5 |
| Prefetch parser | P1 | M | Confirms what ran and when |
| Amcache parser | P2 | M | Programs ever run, with hashes |
| SRUM parser (per-app network bytes) | P1 | M | Answers "what may have leaked" |
| Full EVTX ingestion + exact log coverage | P2 | L | Replaces highlight-only reading |
| Registry hives (USB, Wi-Fi, UserAssist, BAM) | P3 | L | |
| Browser history DB parsing | P3 | M | |
| Vulnerable-driver check (LOLDrivers list, opt-in download) | P3 | M | |
| Activity sessions + entity pages | P3 | L | |
| Account-evidence importer (security emails, sign-in exports) | P2 | L | Joins online account events to the PC timeline |
| Local AI explainer (reads findings only, cites evidence) | P3 | L | After annotations and reports |
| Live monitoring (Sysmon-backed) + gap detection | P3 | L | Separate feature from scanning |

### 6.2 Product and UX

| Item | Priority | Effort | Notes |
|---|---|---|---|
| Report export (HTML/PDF) with annotations and "what we cannot tell" | P1 | M | Shareable, optionally redacted |
| Scan history screen + retention / delete old scans | P2 | M | |
| Settings screen (appearance, time zone, default folder, scan options) | P2 | M | Hosts the Appearance controls |
| Faster scan: bound the "recent files" step, parallelise hashing | P1 | S | Today up to ~6 min worst case |
| First-run onboarding + permissions explainer (why admin) | P2 | S | |
| Command palette (`Ctrl+K`) and global search across timeline, findings, inventory | P2 | M | |
| Keyboard shortcuts sheet (`?`) | P3 | S | |
| Case notes and bookmarks (pin events) | P2 | M | |
| Open a case by drag-and-drop; remember window size/position | P3 | S | |
| Desktop notification when a scan finishes while minimised | P3 | S | |
| Redaction mode (hide usernames, paths, IPs) for sharing screenshots/reports | P2 | M | |
| Friendly error pages and a diagnostics/"copy details" action | P2 | S | |
| Loading skeletons, empty-state illustrations | P3 | S | Part of A4 |
| Accessibility sweep (screen-reader pass, focus order, high contrast) | P2 | M | Contrast and labels already audited |
| Localisation-ready strings | P3 | M | Only if needed |

### 6.3 Engineering

| Item | Priority | Effort | Notes |
|---|---|---|---|
| `git init`, `.gitignore`, first commit, branch + commit conventions | **P1** | S | Project has no history today |
| Fixture case (redacted DESKTOP-RE2P2PU) + integration tests for analyze/ingest/query | P1 | M | Rust unit tests: 13 passing; no integration tests yet |
| UI tests: unit (services/pipes) and end-to-end against the dev bridge | P2 | M | Turn the manual preview audits into scripts |
| Gate the dev bridge (`tl dev-serve`) behind a debug/feature flag so release builds cannot start it | P1 | S | Security hygiene |
| Dependency audits (`cargo audit`, `npm audit`) and pinned versions | P2 | S | |
| Performance: virtual scrolling for 10k+ rows, DB indexes review, incremental analysis | P3 | M | Current pages of 200 rows are fine |
| Fix duplicate-manifest linker warning on the GNU build | P3 | S | |
| Structured local logging for the app (no telemetry) | P3 | S | |
| Move scan history/cases location to a user-chosen default with free-space check | P3 | S | |

### 6.4 Release readiness

| Item | Priority | Effort | Notes |
|---|---|---|---|
| **Code signing** (Smart App Control blocks unsigned builds; see ROADMAP) | P1 if sharing | M | Trusted certificate or signing service; until then it only runs where SAC is off |
| Installer (Tauri bundle: NSIS/MSI), per-user install | P2 | M | `bundle.active` is false today |
| Versioning, changelog, "About" screen with build id | P2 | S | |
| User guide (how to scan, read findings, share a report) | P2 | M | |
| Uninstall/cleanup of `%LOCALAPPDATA%\TraceLayer\scan` and old scans | P3 | S | |

## 7. Suggested sequence

1. **M1 (foundation, 1 session):** git init; gate dev bridge; A1 token refactor with the new Ink/Paper values.
2. **M2 (look and control):** A2 toggle + persistence, A3 accents/contrast/density, A5 QA script.
3. **M3 (art layer):** A4 gradient/glow/charts/logo/empty states, A6 icons. Review together.
4. **M4 (trust the findings):** annotations, baseline, faster scan, fixture + integration tests.
5. **M5 (answer the leak question):** Prefetch + SRUM parsers, then Amcache; download provenance; domain names.
6. **M6 (share it):** report export, redaction, settings screen, scan history.
7. **M7 (ship):** signing, installer, user guide. Live monitoring and the AI explainer come after.

## 8. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Artistic effects hurt readability or performance | Effects live outside data regions; 60 fps budget; all off in High contrast and Reduced motion |
| Palette drift as screens are added | Components read only semantic tokens; contrast script runs in the build; UI audit snippet is scripted |
| Accent presets collide with severity hues | Script flags any preset within 25 degrees of a semantic hue; presets avoid red/amber |
| Theme switch causes flash or layout jump | Pre-paint init script; tokens only change colour, never size, except Density which is tested separately |
| Third-party parsers misread evidence | Vet crates, pin versions, wrap behind an interface, validate on the real case (Task Manager for SRUM) |
| Smart App Control blocks unsigned builds again | Signing plan in M7; document the symptoms (already in ROADMAP) |

## 9. Decisions needed

| # | Question | Recommendation |
|---|---|---|
| D1 | Default mode: follow the OS, or always start Dark? | Follow the OS; remember the user's choice |
| D2 | Keep teal-cyan as the signature accent, or choose another (indigo, violet, emerald)? | Cyan: best contrast on Ink, clearly separate from every risk colour |
| D3 | Bundle an open-licensed UI font for identical rendering everywhere? | Not yet; revisit when sharing the app |
| D4 | Offer Compact density and High contrast in the first release? | Yes: cheap once tokens are layered |
| D5 | How artistic: subtle (gradient + glow only) or expressive (illustrations, animated mark)? | Start subtle, add illustrations in A4 after review |
| D6 | Will the app be shared beyond this PC soon (drives signing and installer priority)? | Decide before M7 |
| D7 | Brand name and mark: keep "TraceLayer" and the trace-line mark? | Keep; refine the mark in A4 |

## 10. Tools in the repo

- `ui/tools/check-contrast.js`: WCAG contrast checker for both palettes (edit the token table at the top, run with
  `node ui/tools/check-contrast.js`; exit shows the number of failing pairs).
- The repeatable UI audit (icon centring, alignment, clipping, squashed elements, contrast, labels, click targets) is
  described in `ROADMAP.md` section 2c; turning it into an automated check is step A5.
