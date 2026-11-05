# TraceLayer roadmap and handoff

Last updated: 2026-11-04. This file is the place to resume from. Read "Current state" and "Next up" first.
**Forward plan (new palette, theme toggle, everything remaining, sequence M1-M7): `PLAN-appearance-and-roadmap.md`.**

## 1. Goal
A local-first Windows forensic companion that answers, from evidence only:
what ran, what changed, what talked to the network, what may have leaked, and what cannot be known.
Principles: collect -> correlate -> explain; every claim cites evidence; gaps are first-class findings;
the case folder is never modified; nothing leaves the machine unless the user opts in.

## 2. Current state (working)
| Piece | Where | Status |
|---|---|---|
| Collector (PowerShell, run as admin) | `collector/Collect-TraceLayer.ps1`, `run-collector.cmd` | Works. Writes `C:\cases\<HOST>_<time>\` + SHA-256 manifest + gaps.txt |
| Evidence model | `core/tl-schema` | Observed / Inferred / Missing, findings must cite evidence. Unit-tested |
| Core library + CLI | `core/tl` (`tl.exe`) | `verify`, `analyze` (report.md, findings.json, tracelayer.db), `dev-serve` (dev only) |
| Case database | `<case>_analysis/tracelayer.db` (SQLite) | events (UTC timeline, FTS5 search), items (inventory), findings + evidence links, sources (coverage), gaps |
| JSON API | `core/tl/src/api.rs` `dispatch(cmd,args)` | list_analyses, build_analysis, overview, findings, timeline, histogram, event, items |
| Desktop app | `core/tl-app` (Tauri 2, `tl-app.exe`) | Builds on GNU toolchain and runs. One command `tl` bridges UI to Rust |
| UI | `ui/app` (Angular 22, zoneless, signals) | Picker, Overview, Findings, Timeline (histogram + brush, search, drawer), Inventory |

Convenience copies: `C:\TraceLayer\TraceLayer.exe`, `C:\TraceLayer\tl.exe`, collector scripts.

### 2a. Added 2026-11-03: in-app scanning
| Piece | Where | Notes |
|---|---|---|
| Collector live progress | `collector/Collect-TraceLayer.ps1` | 19-step plan, per-step state + note in `.scan_<case>.json` **beside** the case (never inside, so the manifest stays valid); cancel flag `.scan_<case>.cancel`; `-CaseDir`, `-Quiet`; `scan_summary.json` (step timings) is sealed into the case |
| Scan engine | `core/tl/src/scan.rs` | Embeds the collector. Full scan = UAC via a hash-pinned stub (script bytes read once, SHA-256 checked, run from memory); Quick scan = no elevation (skips 5 admin steps) |
| API | `core/tl/src/api.rs` | `scan_start`, `scan_status`, `scan_cancel`, `scan_forget` |
| CLI | `tl scan <folder> [--quick]` | Live progress in the terminal, then analyzes |
| UI | `ui/app/src/app/core/scan.ts` + `views/scan.ts` | Mode picker, progress ring, step pipeline with per-step notes, evidence-size sparkline, activity feed, then "Open results" |
| Dev bridge | `core/tl/src/devserve.rs` | Now rejects any request whose Origin is not the dev UI |

UI folders: `core/` (api, store, scan service, models, fmt), `views/` (one file per screen), `shared/` (drawer).

Environment lesson: **Windows Smart App Control** (enforcing) blocks unsigned compilers, esbuild and our own exes. It was off when this work resumed. If builds start failing with `ld returned 2`, `spawn UNKNOWN` or "Application Control policy has blocked this file", check `HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy` `VerifiedAndReputablePolicyState` (1 = enforcing) and the CodeIntegrity log (events 3077/3033).

### 2b. UI design system (2026-11-04 rework)
All tokens live at the top of `ui/app/src/styles.css`; components use them, never raw values.
- **Colour carries meaning only:** accent = action/selection/focus; severity (high/med/low/info) = risk; provenance (observed/inferred/missing) = how well supported. Light and dark themes follow the system setting; secondary/tertiary text keeps >= 4.5:1.
- **Type scale:** 12 / 13 / 14 (body) / 16 / 20 / 26 / 30 (numbers); Segoe UI Variable, Cascadia Mono only for data (paths, hashes, times).
- **Space scale:** 4 / 8 / 12 / 16 / 24 / 32 / 48; controls 36 px (30 px small); radius 6 / 8 / 12.
- **Shell:** 248 px sidebar (case card, nav with icons and counts, New scan, time zone) + content with a standard page header (title, subtitle, actions); content max 1240 px, tables and timeline full width.
- **Patterns:** `.card` (+ `.card-head` / `.card-body`), `.stat`, `.badge` (severity / provenance), `.chip` and `.seg` (`aria-pressed`), `.table` (fixed layout, truncate + tooltip, 44 px rows), `.list`/`.item`, `.callout`, `.empty`.
- **Copy rules:** show people plain language (`friendlyGap`, `sourceLabel`, `shortSigner`, `caseTitle` in `core/fmt.ts`); the raw collector text stays in a tooltip. Sentences in findings use human dates ("10 Oct 2026 17:06 UTC").
- Icons: `shared/icon.ts` (one stroke style). New screens should reuse these pieces instead of adding CSS.
- Fixed in the rework: detail drawer now closes on navigation and on Esc; empty event titles fall back to "<log> event <id>"; process events read "Process started: X"; remembered-but-missing cases folder offers a reset.

### 2c. Navigation (2026-11-04)
URL-based (Angular Router, **hash** routes so reloads work in the static desktop app). Screens never set "the current view"; they use `routerLink` or `Store.go(path)`.
| Route | Screen | Notes |
|---|---|---|
| `#/cases` | Cases (home) | Top-level, no Back button. Brand and sidebar "Cases" always lead here. Shows "Open now / Resume" for the loaded case |
| `#/scan` | New scan / progress | Scan state lives in `ScanService`, so leaving the screen never loses it |
| `#/case/overview \| findings \| timeline \| inventory` | Case screens | `caseGuard`: after a reload it restores the last case (`tl.lastCase` in localStorage); with none it redirects to `#/cases` |
| anything else | redirects to `#/cases` | |
- History works: window Back/Forward, Alt+Left/Right and mouse buttons. Page titles per route; focus moves to `<main>` and scroll resets after every navigation.
- Detail drawer closes on navigation and on Esc. "Close case" returns to Cases and forgets the case.
- While a scan runs and you are elsewhere: sidebar badge (`New scan  45%`) and a sticky banner (View progress / Open results / Dismiss).
- **Top bar (2026-11-04):** `Back` (hidden on Cases: it is the top level; there is deliberately no Forward button) and a breadcrumb trail, e.g. `Cases > <case> > Timeline > Event details`. Code: `core/nav.ts`, `core/history.ts`, top bar in `app.ts`.
  - Back = real history (`history.back()`, only if the previous entry is same-origin, so it can never leave the app); closes an open detail panel first; with no history (reload or deep link) it climbs the hierarchy: findings/timeline/inventory -> overview -> cases.
  - The event detail panel is URL state (`?event=ID`): opening pushes ONE entry, switching events inside it replaces, Back closes it, a reload restores it. Closing checks the actual previous entry: same screen without the panel -> `history.back()` (no duplicate entries), otherwise replace.
  - Breadcrumb links navigate; the crumb under an open panel closes it. The panel sits below the top bar so the trail stays visible.
  - Needs the Navigation API (Chromium/WebView2); without it Back uses the hierarchy.
- **Scrolling model (2026-11-04):** the frame (sidebar, top bar, banner) and the document never scroll (`html, body { overflow: hidden }`). The routed screen is the scroll container (`.main > router-outlet + *`).
  - Dashboards (Overview) scroll as a whole; long lists inside them are bounded with `.capped` (340 px).
  - List screens (Findings, Timeline, Inventory, Cases, Scan) set `host: { class: 'fill' }`: header, filters and toolbars stay put and the main card (`.fill-card`) takes the remaining height; only its content (`.pane`) scrolls. Sticky table headers and day headers work inside panes.
  - If the window is too short (`--fill-min: 560px`, cards `min-height: 280px`) the screen itself scrolls instead of squeezing a list to nothing. Below 1100 px wide, split layouts stack and each panel keeps its own bounded height.
  - Timeline loads the next page automatically near the bottom of the list (the "Load more" button remains). Filter chips (category, inventory type) are one sideways-scrolling row.
  - All panes are focusable regions (`tabindex=0`, `role=region`, label) so they scroll with the keyboard; `overscroll-behavior: contain` stops scroll chaining; slim themed scrollbars with a stable gutter.
  - Note: the hidden preview pane does not deliver real scroll events; infinite scroll was verified with a synthetic scroll event.
- **UI QA pass (2026-11-04)** found and fixed: Back arrow drawn 2.25 units right of centre (icon paths are now checked by bounding box); Back icon 13 px right of the page title's left edge; Cases page centred while the top bar is left-aligned (`.page.narrow` is now left-aligned); category chip row squashed to 0 px in short windows (header/filters/toolbars in `.fill` pages never shrink); breadcrumb links 21 px tall (now 33 px); segmented control 34 px next to 36 px controls; "Close case" text 3 px off; Overview card heading wrapping because of a long hint; "12 of 12" orphan line on Findings (now in the page header); progress-ring percentage 2 px high (now `dominant-baseline: central`); light-theme contrast 4.1-4.3:1 on five colours (darkened to >= 4.5:1).
  - Repeatable audit (paste into the preview's console per screen, dark and light): icon bounding-box centring, icon-to-text vertical offset, mixed control heights in a toolbar, text clipped without ellipsis, wrapped single-line widgets, unintended horizontal scroll, squashed (0 px) elements, contrast >= 4.5:1, unnamed controls, click targets < 24 px, duplicate ids, left-edge alignment of page children.
- Tested in the preview: initial redirect, open/resume, sidebar links, history back/forward, reload restore, deep link without a case, unknown route, drawer + Esc, cross-screen links (category bar, finding "around this time"), scan banner while navigating away, Open results.

### 2d. Analysis hardening (2026-11-04)
Closes the weak spots found in the analysis review. Tests: 22 unit + 7 integration (`core/tl/tests/analyze.rs` on the synthetic fixture `tests/fixtures/case_min`, regenerate it with a script if rules change).
- **Citations enforced:** `rules::enforce_citations` drops any Observed/Inferred finding without evidence and records a gap instead.
- **Rules are data:** pattern lists live in `core/tl/src/rules.default.json` (embedded). A `tracelayer.rules.json` in the analysis folder or beside the case folders replaces a list and adds baseline entries. A broken file is reported as a gap, never ignored.
- **Known-software baseline:** entries (label, rule, contains, action demote | cap_low, tag) demote matching findings and tag them `baseline:<label>`. Nothing is hidden. Defaults: Bitwarden, Discord, IObit (PUA, capped at Low).
- **Honest coverage:** when only sampled highlights exist, coverage wording says "a lower bound" and a gap explains it.
- **Collected but not analyzed:** the report names each artifact set present in the case (Prefetch, Amcache, SRUM, registry hives, browser history, full event logs) with counts.
- **Annotations:** status (open / explained / benign / needs action) + note per finding in `notes.json` beside `tracelayer.db`, keyed by rule + evidence + sentence (not the F-number), so they survive re-analysis. API `annotate`; `findings` returns status and note. Overview and the sidebar count only open findings. `report.md` and `findings.json` carry the review after the next analyze.
- **Old analyses:** opening one built before this change re-analyzes it first (`prepare` command). Reviews already saved are kept.
- **Still open (needs vetted crates, see section 8):** parsing Prefetch, Amcache, SRUM, registry hives, browser history and full EVTX. The report says so each time.

### 2e. Raw evidence parsers (2026-11-05)
Vetted and validated in `VETTING-parsers.md`; wired in `core/tl/src/parsers/`. Pinned exactly: `evtx =0.15.1` (default features off) and `prefetch-core =0.1.1`.
- **Full event logs (`evtx/*.evtx`):** every record counts toward exact coverage (first/last per log). Records worth keeping (service installs, clock changes, log clearing, Defender, PowerShell 4104, 4688 process creation, RDP sessions, WinRM, BITS, CodeIntegrity, AppLocker, firewall and a few more; chatty ones are dropped) are converted to the shape the existing rules use, so all earlier rules now run on the full logs. Highlights are still used for logs that were not exported. Findings cite the exact record (`evtx/System.evtx record 362`) and link to the same timeline event.
- **Prefetch (`raw/Prefetch/*.pf`):** program run history (last 8 starts, run count, loaded files). Inventory kind "Program runs (Prefetch)"; one timeline event per run. Runs from temporary or download folders show by default, the rest are searchable (noise). Times inside the file are the true start times, a few seconds earlier than the modified time of the .pf file.
- **New rules:** `clock-change` (Kernel-General reason 1 only; reason 2 is resume from sleep), `log-cleared`, `defender-protection-off`, `rdp-remote-session`, `prefetch-staging-path`. New finding kind "Program execution".
- **Hostile-input handling:** each file is size-capped and parsed inside `catch_unwind`; a failure becomes a gap ("could not be read") and that log falls back to highlights. Never a crash, never silent.
- **Real case result:** 39,122 event records and 359 Prefetch files in about 2 s; findings 12 -> 31. The install-time clock correction of 4 h 29 min is found at System record 362; 18 installer runs from Temp/Downloads are listed (mostly explainable; mark them with a review).
- **Still not parsed:** Amcache and registry hives (notatin passed validation; needs the `nom` 7.1.3 lockfile pin), SRUM (needs our own esent.dll reader), browser history.

### 2f. Amcache (2026-11-05)
`notatin =1.0.1` reads `raw/Amcache.hve` (`core/tl/src/parsers/amcache_reader.rs`). `Cargo.lock` must keep `nom` at 7.1.3: notatin declares `nom >= 6`, which resolves to nom 8 and does not compile (`cargo update -p nom --precise 7.1.3` after any lockfile regeneration).
- **What this Windows build stores:** the real Amcache in the first case (Windows 11, build 26300) holds only two values per file entry: a file id (`0000` + SHA-1) and a program id. No path, publisher or version. The hive is clean (matching sequence numbers), so this is not missing log data. The report says so in "what this analysis cannot tell you".
- **What we do with it:** inventory kind "Application inventory (Amcache)" (2,436 entries; searchable by SHA-1); timeline events at the entry's last-write time (not the first time Windows saw the file: entries are updated later), shown by default only for staging-path files and unsigned drivers; and **hash enrichment**: findings about a driver, service or Prefetch run gain the SHA-1 and a citation of the matching Amcache entry when the file name matches (Windows cuts the name at 16 characters in the key, so a 16-character entry matches by prefix; ambiguous names get no hash).
- **Rules (for builds that store paths and signing state):** `amcache-staging-path` (a file in a temp or download folder with no Prefetch record; wording says Windows saw it, not that it ran) and `amcache-unsigned-driver` (unsigned kernel driver not shipped with Windows).
- **Real case:** 12 findings now carry a file hash, including the `cpuz154` driver (SHA-1 4c896426...) and three Driver Booster setup runs (SHA-1 1987e827...). No new standalone findings, because there are no paths to flag.
- **Not read:** the older `Root\File` layout (Windows 7/8), registry hives (USB, Wi-Fi, UserAssist, BAM), SRUM, browser history.

### 2g. Registry hives (2026-11-05)
`core/tl/src/parsers/hive_reader.rs` walks only the needed subtrees (via notatin filters) of `SYSTEM.hiv`, `SOFTWARE.hiv` and `HKCU_current_user.hiv`. Adds about 4 s to an analysis of the first case (about 6 s in total).
- **USB storage history** (`Enum\USBSTOR`): device name, serial, first install, last connected, last removed. Finding `usb-storage-device` (Info, new kind "External device") and three timeline events (category Devices). Windows does not record which files moved.
- **BAM** (`Services\bam\State\UserSettings`): last run time per program (UTC). **UserAssist** (HKCU): decoded names (ROT13), known-folder GUIDs expanded to readable paths, run count, focus time, last run. Both feed Inventory (Program runs BAM / Program launches UserAssist) and the timeline; runs from temp or download folders show by default. Findings `bam-staging-path` and `userassist-staging-path` only list programs that Prefetch (and then BAM) does not already explain; shortcuts (.lnk) are never flagged.
- **Network profiles** (NetworkList): name, kind (wireless, wired, VPN, mobile), created and last connected. Inventory only: the registry stores these in the computer's local time, so no timeline events and no zone is guessed. The computer's time zone setting is recorded in the case overview (meta `computer_timezone`).
- **Wrong-clock warning (new, applies to every finding):** the first case's clock ran 4 h 29 min fast during Windows setup and was set back at System record 362. Any finding whose time falls in the stretch just before such a correction (earliest earlier record of the same log up to the old clock value) gets "Its recorded time may be wrong ... about that much earlier". On the first case this flags the USB device (connected during setup).
- **Real case:** 1 USB storage device, 46 BAM and 55 UserAssist entries, 3 network profiles; findings now 35. Remaining gap text: ShellBags, recent documents, per-user settings and services configuration are not analyzed.
- **Not read yet:** SRUM (needs our own esent.dll reader), browser history, USRCLASS (ShellBags).

### 2h. SRUM: network use per program (2026-11-05)
`core/tl/src/parsers/srum_reader.rs` + `esent.rs`. No third-party parser: the vetted crate failed on Windows 11, so the database is read with the Windows engine itself (`esent.dll`, loaded at run time, no extra dependency).
- **Isolation (important):** the engine terminates the whole process on corrupt data or if an instance is still alive when its DLL unloads (it did both while this was built; Windows logs it as ESENT "Terminating process due to non-recoverable failure"). So the analyzer copies `SRUDB.dat` to a private scratch folder and starts itself as a helper: `tl.exe --srum-read <copy> <scratch>` (the desktop exe understands the same flag), reads JSON lines from its output, and kills it after 180 s. The case is never touched, a crash only kills the helper, and a failure becomes the gap "SRUDB.dat could not be read". Test: `a_damaged_srum_database_cannot_take_the_analyzer_down`.
- **Engine facts learned:** log base name must be exactly 3 characters; page size must match the file (4096 on current Windows); every created instance needs `JetTerm` even if init failed; the DLL is never unloaded.
- **Data:** table `{973F5D5C-1D90-4944-BE8E-24B94231A174}` (and its `LT` long-term twin) joined with `SruDbIdMapTable`. Per program: total sent and received, first and last record, per UTC day. First case: 2,289 records, 145 programs, 10 Oct 18:54 to 22 Oct 17:47 UTC, read in 0.2 s.
- **Outputs:** Inventory "Network use per program (SRUM)"; coverage row "SRUM network usage"; timeline events per program-day with at least 1 MB (shown by default only for notable days); findings `srum-large-upload` (Low: at least 1 GB sent, or at least 100 MB and more than twice what it received) and `srum-upload-from-staging-path` (Medium: runs from a temp or download folder and sent at least 10 MB), kind "Potential exfiltration". Wording always says SRUM does not record where the data went or what it contained.
- **First case:** qBittorrent sent 7.7 GB and received 72 GB on 12 to 13 Oct (the day its installer ran, per UserAssist), Brave moved 61 GB, EA's installer from Temp sent 12 MB. 9.9 GB sent by traffic with no program name left in SRUM (id 1) is reported as such. Findings now 39.
- **Not read:** SRUM application resource usage (CPU/memory), energy, push notifications; browser history; ShellBags.

### 2i. Browser history and download provenance (2026-11-06)
`core/tl/src/parsers/browser_reader.rs` reads Chromium `raw/<Browser>_<Profile>_History.sqlite` (Edge, Brave, Chrome...) with the SQLite already built in (rusqlite): no new dependency. Each file is copied to a private scratch folder and opened query-only, so no journal or lock file ever appears beside the evidence.
- **Deliberately narrow (privacy):** only downloads and a per-site visit summary (host, visit count, last visit). Page addresses, titles and search terms are not read: they show what a person looked at, which this tool does not need. The report says so.
- **Download provenance (roadmap 7.2, done):** each download records file, saved path, time, size, final address, the page it was started from, the browser's own danger flag and whether it finished. Findings about a program that ran (Prefetch, BAM, UserAssist, Amcache) gain "<Browser> recorded downloading a file with this name from <host>, opened from a page on <page> at <time>" and cite the download record. 10 of the first case's findings now say where the program came from.
- **Outputs:** Inventory "Browser downloads" (29) and "Visited sites" (223); coverage rows per browser profile; timeline events per download (executable-like or browser-flagged ones show by default).
- **Findings:** `browser-download-flagged` (Medium; only Chromium danger types 1, 2, 3, 7, 8: dangerous file type, address, content, host, unwanted program. Types 4 and 5 are the generic installer prompt and are ignored) and `browser-download-from-ip` (Low; an executable-like file fetched from a bare IP address). Ordinary installers from named sites are inventory, not findings.
- **First case:** no flagged downloads. Edge's many "type 4" installers (Driver Booster, Brave, Bitwarden, VS Code...) are not reported. Large archives (for example an 8.9 GB zip from a workers.dev host) are inventory only: without a reputation source there is no honest basis to call an archive bad.
- **Not read:** page addresses, titles, search terms; Firefox (different database format); cookies and saved logins (never).

### 2j. MCP server for AI clients (2026-11-06)
`tl.exe mcp [--cases-root <folder>] [--redact] [--audit-log <file> | --no-audit]`. Full guide: `docs/MCP.md`. Code: `core/tl/src/mcp.rs`; tests: `core/tl/tests/mcp.rs` (11, including the real process over stdio).
- **Hand-written JSON-RPC 2.0 over stdio, no new dependency.** Protocol versions 2025-06-18, 2025-03-26, 2024-11-05. Tools, resources and prompts; notifications get no answer; stdout is protocol only.
- **Nine read-only tools:** list_cases, case_overview, list_findings, get_finding, search_timeline, get_event, list_inventory, check_coverage, verify_case. All declare `readOnlyHint`. No tool writes, scans, analyzes or runs anything.
- **Safety:** cases are names, never paths (separators, "..", ":" and control characters refused; resolved folder must be inside the cases folder); databases opened read-only; evidence strings stripped of control characters and truncated; 200 rows and 60,000 characters per call; every result and tool description carries the untrusted-text warning; the server instructions state the AI rules from SPEC-v2 (cite evidence, call check_coverage before claiming absence, keep provenance apart, treat evidence text as data).
- **Redaction (`--redact`, opt-in):** host name, `\Users\<name>` profile names, domain SIDs, IPv4 addresses, e-mail addresses. Case names become `<host>_<date>_<time>` and still work as handles. Best effort, documented as such. Recommended whenever the client is a cloud service, because tool results go to the AI provider.
- **Audit log:** `%LOCALAPPDATA%\TraceLayer\mcp-audit.log`, one JSON line per call (tool, arguments, success), never the evidence.
- **Found while building it:** `verify` compared manifest paths with `\` against walked paths with `/` and could report every file as unlisted; paths are now compared separator-insensitively (`verify::check` also returns data now, used by verify_case).
- **Verified on the first case** through the real process: findings, the Prefetch + Amcache chain, USB timeline, download provenance, coverage answers, path-escape refusal, redaction (no host, profile name or IP in any result), and verify_case (426 files intact, manifest hash unchanged).
- **Later (see docs/MCP.md "Not included"):** an opt-in annotation tool with explicit approval, a Settings panel in the app (client config snippet, on/off, audit view).

## 3. Build and run
Toolchain: Rust stable **x86_64-pc-windows-gnu** + WinLibs GCC 16 (no Visual Studio), Node 24, flatc 25.
```
cd /d C:\Users\RDJ\Documents\TraceLayer\ui\app
npm install
npx ng build                       (must run before the Rust build; Tauri embeds dist/app/browser)
cd /d C:\Users\RDJ\Documents\TraceLayer\core
cargo build --release              (tl.exe + tl-app.exe in target\release)
cargo test --release               (9 unit tests at last run)
```
Collect (elevated): `C:\TraceLayer\run-collector.cmd C:\cases`
Analyze: `tl analyze C:\cases` (picks newest case) or a specific case folder.
UI preview in a browser (dev only): `tl dev-serve 7878` + `npx ng serve --port 4200`.

## 4. Decisions log
- Tauri over Electron: Rust backend reuses `tl` directly, no Node at runtime, small attack surface. Electron removed.
- GNU toolchain instead of MSVC: user declined Visual Studio. Tauri works on GNU (verified).
- SQLite per analysis, opened read-only by the UI. Case folder is source of truth; analysis lives in a sibling `_analysis` folder so the manifest stays valid.
- All timestamps stored as UTC ms; UI toggles UTC/local. Dates before 2000 are Windows sentinels and are dropped.
- Routine noise (PowerShell 4104, WMI 5857/5858, 4672, 7036/7040, non-exclusion Defender 5007) hidden by default; shown when a finding cites it.
- Investigator footprint: events in the collector run window, AI-assistant shell wrapper scripts, and scripts that read case paths are tagged, not flagged.
- Third-party parser crates must be vetted (maintainer, license, downloads, activity), version-pinned, wrapped behind an interface, and validated on the real case before use.

## 5. What the first real case taught us (DESKTOP-RE2P2PU)
- Windows reinstalled 2026-10-10 (~14:16 UTC by a wrong clock; clock corrected -4.5 h at 16:53 UTC). Nothing earlier exists.
- Security log only from 2026-10-14. Process-creation auditing (4688) off; PowerShell logging not enforced.
- HWiNFO (17:06:55 UTC) and CPU-Z `cpuz154` (17:15:17 UTC) kernel drivers loaded from Temp on Oct 10.
  Prefetch shows `DRIVER_BOOSTER_SETUP.TMP` at 17:06:24 and `IOBITDOWNLOADER.EXE` at 17:10:21.
  **User confirmed using IObit Driver Booster.** cpuz154 file still present, validly signed (Microsoft HW compatibility), service manual/stopped.
- IObit Advanced SystemCare / Uninstaller reinstall kernel filter drivers almost every boot (PUA-class, not a threat finding).
- Defender excludes entire drives `D:\` and `F:\` (set 17:57 UTC Oct 10). Actor not recorded; user has not confirmed yet.
- The trigger (Epic Games email changed) was an online account takeover; not provable from the PC. Account recovered.
- Elevated case: `C:\cases\DESKTOP-RE2P2PU_20261022_110951` (426 files, manifest SHA-256 42F35115...C5065).

## 6. Known issues
- Linker warning `.rsrc merge failure: multiple non-default manifests` when building tl-app on GNU. App runs; fix so only one manifest is embedded (risk: missing comctl32 v6 manifest -> TaskDialogIndirect error on system dialogs).
- `eventlog_coverage` step failed in the 110951 case (null when a log is empty). Fixed in the collector; needs a new collection to take effect.
- Kernel-driver `\??\` path prefix bug fixed in the collector after the 110518 run.
- Coverage on existing cases is a lower bound from sampled events (hatched bars).
- Startup entries for Bitwarden/Discord appear as Low findings until a baseline exists.
- `quser.exe` absent on this Windows edition (logged-on sessions not captured).
- The project also exists in the Claude session scratch folder; **Documents\TraceLayer is the copy to keep working in.**

### 6a. Scan feature: open items
- Full (UAC) scan is implemented but not yet exercised end to end from the UI (needs the user to click Yes on the Windows prompt). Quick scan verified in the browser preview and CLI (~85 s).
- `recent_files` is still the slowest step (hashing + Zone.Identifier for ~600 files). Ideas: cap per root, hash only binaries.
- Non-admin cases show "Defender exclusions unreadable" (Missing) instead of a bogus exclusion; verify on the next full scan.
- No scan history screen yet; a scan produces a case + analysis folder in the chosen root (default `C:\cases`).
- Live monitoring (continuous collection) is a different feature; see section 10.

## 7. Next up: quick wins (no new dependencies)
Each item: what, where, done when.

### 7.1 Finding annotations (do first)
- What: status per finding (open / explained / benign / needs-action) + free-text note + who/when.
- Where: `notes.json` next to `tracelayer.db` (survives re-analysis; keyed by rule + evidence, not by F-number which can shift). API: `annotate`, `notes`. UI: status picker + note box on the finding detail; filter by status; Overview counts only open findings.
- Done when: F001/F002 can be marked "Explained: IObit Driver Booster (user-confirmed)", the mark survives `tl analyze` re-runs, and report.md shows the annotation.

### 7.2 Download provenance
- What: parse `ZoneIdentifier` (ZoneId, ReferrerUrl, HostUrl) from `recent_executable_like_files_14d.json`.
- Where: ingest -> events `category=file action=downloaded`; rule: executable/script downloaded from a non-allowlisted host -> Low/Medium Observed.
- Done when: timeline shows "Downloaded X from host Y" with the URL in the drawer.

### 7.3 Domain attribution for connections
- What: join `dns_cache.json` (Data -> Name) with connection RemoteAddress.
- Where: ingest items/events for `connection` gain `domain`; UI shows domain + IP.
- Done when: Inventory > Connections shows names for most external IPs.

### 7.4 Browser extension risk scoring
- What: score `browser_extensions.json` by permissions (`<all_urls>`, `*://*/*`, cookies, webRequest, debugger, nativeMessaging, management, proxy).
- Where: new rule `extension-risk`; UI badge in Inventory.
- Done when: each extension shows a risk level with the permissions that caused it.

### 7.5 Clock-change rule
- What: System event 1 (Kernel-General) with |delta| > 5 min -> Info/Low finding "timeline discontinuity".
- Needs System IDs 1/12/13 in highlights (collector already updated); for older cases read from evtx once 8.4 lands.

### 7.6 Collector: exact coverage on next run
- Re-run the collector elevated once the fixes are in place; confirm `eventlog_coverage.json` exists and bars are solid.

### 7.7 Build hygiene
- Fix duplicate manifest warning; add `npm run build:app` that runs ng build then cargo build.

## 8. Next: parse the raw evidence (needs vetted crates)
Order by value. Candidates found on crates.io (not yet evaluated): `evtx`, `notatin`, `frnsc-prefetch` / `prefetch-core` / `sootmark-prefetch`, `srum-parser` / `sootmark-srum`.

### 8.1 Prefetch (`raw/Prefetch/*.pf`, 359 files)
- Output: execution events (first/last 8 run times, run count, referenced files/dirs).
- Validate: confirm DRIVER_BOOSTER_SETUP.TMP runs at 16:58 and 17:06:24 UTC Oct 10.
- New rules: first-seen executables, executables run from Temp/Downloads, programs active near a finding.

### 8.2 Amcache (`raw/Amcache.hve`)
- Output: program inventory with SHA-1, path, publisher, first-seen; includes deleted programs.
- Rule: executed file no longer on disk; unsigned publisher in user paths.

### 8.3 SRUM (`raw/SRUDB.dat` + `raw/SOFTWARE.hiv`)
- Output: per-app hourly bytes sent/received, ~30-60 days.
- Validate against Task Manager > App history.
- UI: "Network by app" view; rule: upload outliers (unusual app, unusual hour, large sent/received ratio).

### 8.4 Full EVTX (`evtx/*.evtx`)
- Replace highlight-only ingestion; exact coverage per log; add BITS, TaskScheduler registrations, firewall changes, RDP, CodeIntegrity.

### 8.5 Registry hives (SYSTEM, SOFTWARE, NTUSER, UsrClass)
- USB device history, Wi-Fi profiles (first/last connected), UserAssist (GUI launches + counts), BAM last-run, RecentDocs, RunMRU, ShellBags.

### 8.6 Browser history DBs (`raw/*_History.sqlite`)
- Downloads table (URL, path, time, size) linked to files on disk and Zone.Identifier. rusqlite is already a dependency.

## 9. Then: smarter analysis
- 9.1 Known-good baseline (`baseline.json`): signer + path rules; vendor classes (Microsoft, hardware vendors, PUA such as IObit).
- 9.2 Vulnerable-driver check against the LOLDrivers list (one-time opt-in download, stored locally, hash match on drivers).
- 9.3 Activity sessions: cluster events into named bursts (e.g. "Oct 10 17:00-18:00, Driver Booster session").
- 9.4 Entity pages: everything about one program/file/service/domain across sources.
- 9.5 Report export (HTML/PDF) from the app, including annotations and "what we cannot tell".
- 9.6 Regression fixture from the redacted DESKTOP-RE2P2PU case with expected findings.

## 10. Later
- Rust collector (`tl collect`) replacing PowerShell piece by piece; single portable exe.
- Live mode: Sysmon (vetted config) + 4688 cmdline + PowerShell logging, heartbeat and gap detection; reversible "forensic logging" profile.
- Account-evidence importer (security emails, sign-in exports) on the same timeline.
- Local AI explainer: reads findings.json only, cites evidence IDs, treats event text as untrusted.
- Redaction for sharing; packaging/installer.

## 11. Open questions for the user
- Did you add the Defender exclusions for D:\ and F:\? What is on those drives?
- Keep IObit Advanced SystemCare / Uninstaller installed?
- OK to download parser crates (8.x) and the LOLDrivers list (9.2) after vetting?
