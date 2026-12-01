# TraceLayer

Local-first endpoint evidence: collect, analyze, explore. Everything stays on your machine.

```
collector/   PowerShell triage collector -> case folder + SHA-256 manifest (run as Administrator)
core/
  tl-schema  evidence model (Observed / Inferred / Missing, findings that must cite evidence)
  tl         library + CLI: case reader, analysis rules, SQLite case database, queries, JSON API
  tl-app     Tauri desktop app (Rust backend, WebView2 front end)
ui/app       Angular front end (Overview, Findings, Timeline, Inventory)
docs/        SPEC-v2.md (requirements), ROADMAP.md (state and history), MCP.md (AI access: setup and safety)
```

## Flow
1. `collector\run-collector.cmd C:\cases` from an elevated prompt -> `C:\cases\<HOST>_<time>\`
2. `tl verify C:\cases` re-hashes the case against its manifest.
3. `tl analyze C:\cases` writes `<case>_analysis\` next to the case (never inside it): `report.md`, `findings.json`, `tracelayer.db`.
4. The desktop app opens `tracelayer.db` read-only.

## Architecture notes
- One Rust API (`tl::api::dispatch`) serves the desktop app (a single Tauri command, `tl`) and a development-only localhost bridge (`tl dev-serve`) used to preview the UI in a browser.
- The UI never touches files or the database directly; the front end has no network access beyond Tauri IPC.
- All timestamps are stored as UTC milliseconds; the UI toggles UTC / local.
- Sentinel dates (before year 2000) are dropped from the timeline.

## Build
```
cd core && cargo build --release            # tl.exe + tl-app.exe (GNU toolchain; needs WinLibs gcc)
cd ui/app && npm install && npx ng build    # front end embedded by tl-app from dist/app/browser
```
Rebuild the front end before building `tl-app`, because the app embeds `ui/app/dist/app/browser`.

## Dev preview in a browser (development only)
```
core\target\release\tl.exe dev-serve 7878   # bridge, answers only http://localhost:4200
cd ui\app && npx ng serve --port 4200
```

[![M8ven Score](https://m8ven.ai/badge/mcp/rdj2000-tracelayer-yk9mbp?v=9aa35a788832f12f541e786e09e684bd)](https://m8ven.ai/mcp/rdj2000-tracelayer-yk9mbp?s=readme)