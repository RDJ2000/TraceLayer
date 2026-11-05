# Parser crate vetting (2026-11-04)

Scope: third-party crates that could read the evidence TraceLayer already collects but does not yet analyze
(full event logs, Prefetch, Amcache and registry hives, SRUM). Rule from the roadmap: vet, pin, wrap behind our own
interface, validate on the real case before use.

**Status: vetting and real-case validation done (section 7). Nothing has been added to `core/Cargo.toml` yet.**
Result in one line: **evtx, prefetch-core and notatin passed; srum-parser failed** on this machine's Windows 11 SRUM
database. Sections 1-6 are the static vetting written before the runs; section 7 has what actually happened.

## 1. What was checked, and how

| Check | Source |
|---|---|
| Owner, license, age, release history, downloads, direct dependencies | crates.io API (read-only metadata) |
| Known vulnerabilities and unsoundness | RustSec advisory-db, looked up per crate name |
| Full dependency closure, build scripts, proc macros, licenses (copyleft) | `cargo metadata` on an isolated scratch project (no compile) |
| `unsafe`, process spawning, networking, env access in the parser crates' own source | grep of the downloaded source |
| Toolchain | rustc 1.99.1, `stable-x86_64-pc-windows-gnu` (matches the project) |

## 2. Results

| Area | Crate (version) | License | Age / activity | Downloads | `unsafe` in the crate | Build scripts in closure | Verdict |
|---|---|---|---|---|---|---|---|
| Event logs | **evtx 0.15.1** (omerbenamram) | MIT/Apache-2.0 | since 2019, 56 releases, last 2026-11-01 | 342k (103k recent) | library forbids unsafe (`#![forbid(unsafe_code)]`); 1 `unsafe extern` in its CLI binary only | standard ones (serde, thiserror, libc, ahash, zerocopy, defmt...) | **Adopt** after validation. Use `default-features = false` |
| Prefetch | **prefetch-core 0.1.1** (h4x0r / SecurityRonin) | Apache-2.0 | since 2026-06, 2 releases | 4.6k | 0 (`forbid(unsafe_code)`) | none; 1 dependency (`xpress-huffman`, same author, 0 unsafe) | **Primary candidate**, pending cross-check |
| Prefetch (cross-check) | sootmark-prefetch 0.1.1 | MIT OR Apache-2.0 | since 2026-09, 2 releases | 0.8k | 0 | none; 0 dependencies | Validation only: an independent second implementation to compare against |
| Prefetch | frnsc-prefetch 0.13.4 | MIT | since 2024 | 16k | 5 | standard | Not chosen: needs the `forensic-rs` framework layer, more unsafe, no advantage |
| Registry / Amcache | **notatin 1.0.1** (Stroz Friedberg) | Apache-2.0 | one release, 2023-08 (stale) | 64k | 0 ("100% safe Rust"); supports transaction logs | standard + `blake3`, `crossterm`, `chrono` (102 packages) | **Candidate, with caveats** (stale, heavy, loose version ranges) |
| Registry | nt_hive2 4.2.4 | **GPL-3.0** | active | 56k | n/a | n/a | **Rejected: copyleft** |
| Registry | nt-hive 0.3.0 | **GPL-2.0-or-later** | active | 28k | n/a | n/a | **Rejected: copyleft** |
| Registry / Amcache | frnsc-hive, frnsc-amcache 0.13 | MIT | last release 2025-02 | 8k / 0.8k | n/a | standard | Fallback only (very little use) |
| SRUM | **srum-parser 0.4.0 + ese-core 0.2.2 + srum-core 0.3.0** (h4x0r) | Apache-2.0 | since 2026-06, 4-5 releases | 2.7k / 4k / 2.6k | 0 / 1 (read-only `mmap` of the file) / 0 | standard; closure 36 packages | **High risk, candidate** (young, few users; ESE is complex) |
| SRUM | libesedb-sys 0.2.1 | **LGPL-3.0-or-later**, C library via FFI | active | 110k | n/a | C build | Not shipped (license, C code). Possible validation-only cross-check |
| SRUM | ese-parser, sootmark-ese | MIT / MIT OR Apache-2.0 | 2026-08 / 2026-10, one-two releases | <1k | n/a | none | Too new; not chosen |

### Advisories found
- **RUSTSEC-2026-0431 (evtx)**: unbounded allocation reading a `.wevtcache` file. Fixed in 0.15.1, and it only affects the `wevt_templates` feature, which we do not enable. Pin `=0.15.1`.
- **RUSTSEC-2026-0186 (memmap2, informational/unsound)**: fixed in 0.9.11; the SRUM closure resolves to 0.9.12.
- No advisories on record for the other crates or their direct dependencies checked (prefetch, notatin, srum, forensicnomicon, winstructs, sonic-rs, jiff, blake3, crossterm, nom).

### Source audit
- No process spawning, networking, dynamic loading or environment reads in any parser library. The only `std::net` hits are address types in `forensicnomicon` and `forensic-rs`; the `Command::new` hits in evtx are `clap` (its CLI binary, which we do not build).
- The closures contain only the usual build scripts and proc macros (serde, thiserror, syn, quote, libc, zerocopy, defmt...). `r-efi` is `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, so the permissive option applies.
- `srum-parser` pulls `forensicnomicon` (a large IOC catalog) only for lookups. It has no unsafe and no I/O, but it is dead weight; we can use `ese-core` + `srum-core` directly if `srum-parser` proves redundant.

## 3. Risks that vetting cannot remove

1. **Young crates (prefetch-core, SRUM trio):** one maintainer, a few thousand downloads, months old. Correctness is unproven by the community. Mitigation is validation against your real case (section 5) and a second implementation for Prefetch.
2. **notatin is stale** (2023). It works on clean hives, but it will not get fixes soon. Keep it behind our interface so it can be swapped.
3. **Evidence is hostile input.** Case files come from a possibly compromised machine. Every parser call must be wrapped: size cap, `catch_unwind`, a time limit, and a failure that becomes a *gap* ("could not read X"), never a crash and never a silent "nothing found".

## 4. Adoption rules (proposed)

- Pin exact versions with `=` in `core/tl/Cargo.toml`; commit `Cargo.lock` (already committed).
- Put each parser in `core/tl/src/parsers/<name>.rs` behind our own types. Rules and the database never see a crate type.
- Parsed artifacts feed the existing pipeline: timeline events, inventory items, and findings with evidence references, using Observed or Inferred provenance as appropriate. Parse failure produces a `Missing` finding.
- Add `cargo audit` / `cargo deny` checks (neither is installed on this machine) before each release.
- License allow-list: MIT, Apache-2.0, BSD, Zlib, Unicode. No GPL/LGPL/AGPL/MPL in the shipped closure.

## 5. Validation still to run (needs permission to build and run crate code)

Harnesses are in the session scratchpad under `vet/` (isolated from the project):

| Harness | What it checks | Pass condition |
|---|---|---|
| `vet/evtx` | Parse all 18 `.evtx` in the case. Counts, errors, first/last timestamp per log | Record counts match PowerShell `Get-WinEvent -Path` for System and Security; first/last times match; the `7045 cpuz154` record at 2026-10-10 17:15:17 UTC is found |
| `vet/prefetchcmp` | All 359 `.pf` files through `prefetch-core` and `sootmark-prefetch`, compared | Zero disagreements and zero failures; `DRIVER_BOOSTER_SETUP.TMP` runs at 17:06:24 UTC and `IOBITDOWNLOADER.EXE` at 17:10:21 UTC on 10 Oct (known from the first case) |
| `vet/notatin` | Open `HKCU_current_user.hiv`, `SYSTEM.hiv`, `Amcache.hve`; print values of a few keys | Values equal `reg query` of the live registry for the same keys; Amcache opens (dirty-hive handling noted) |
| `vet/srum` | `SRUDB.dat` network usage joined with the id map | Opens without error; time range about the last 30-60 days; top apps by bytes match Task Manager > App history within reason |

Run from a terminal, one at a time (each builds in its own folder so the project is untouched):

```
cd <scratchpad>\vet\evtx && cargo run --release -- C:\cases\DESKTOP-RE2P2PU_20261022_110951\evtx
cd <scratchpad>\vet\prefetchcmp && cargo run --release -- C:\cases\DESKTOP-RE2P2PU_20261022_110951\raw\Prefetch
cd <scratchpad>\vet\notatin && cargo run --release -- C:\cases\DESKTOP-RE2P2PU_20261022_110951\raw\HKCU_current_user.hiv "Software\Microsoft\Windows\CurrentVersion\Run"
cd <scratchpad>\vet\srum && cargo run --release -- C:\cases\DESKTOP-RE2P2PU_20261022_110951\raw\SRUDB.dat
```

## 6. Recommended order after validation

1. **evtx**: exact log coverage, full event ingestion, new rules (clock change, log cleared, BITS, task registrations).
2. **prefetch-core**: execution events and "ran from Temp/Downloads" rules (confirms the Driver Booster timeline).
3. **notatin** for Amcache (programs ever run, with SHA-1), then UserAssist/BAM/USB.
4. **SRUM** last, because it carries the most risk and needs the strictest validation (it answers "what may have leaked").

## 7. Validation results (run 2026-11-04 on case DESKTOP-RE2P2PU_20261022_110951)

All four crates compiled on the GNU toolchain (rustc 1.99.1). Harnesses ran read-only against the case folder.

| Crate | Result | Evidence |
|---|---|---|
| **evtx 0.15.1** | **PASS** | 18 logs, ~39,000 records, **0 parse errors**, 0.75 s in total. For 8 logs (System, Security, Application, Defender, PowerShell, BITS, WMI, WinRM) the record counts and the first/last timestamps equal Windows' own `Get-WinEvent` exactly. Security starts 2026-10-14 13:17:26 UTC and System starts 2026-10-10 16:53:38 UTC (matches the known gaps). The `7045 cpuz154` driver install is found at 2026-10-10 17:15:17 UTC. Empty logs (DNS, TaskScheduler, RDP, SMB) parse as 0 records without error. |
| **prefetch-core 0.1.1** | **PASS** | All 359 `.pf` files (all format v31) parsed by two independent implementations (prefetch-core and sootmark-prefetch): **0 failures, 0 disagreements** on executable, run count and last-run times. Driver Booster setup (3 files) and the IObit downloader are present. Parsed run times are 5-10 s earlier than the file-modified times quoted in earlier notes (for example 17:06:18 vs 17:06:24): that is correct, because the `.pf` file is written a few seconds after launch, so the value inside the file is the true start time. |
| **notatin 1.0.1** | **PASS, with a build caveat** | `HKCU` Run key values and Windows version values (build, product, install date) read from the offline hives are identical to `reg query` on the live registry; a 286,000-key SOFTWARE hive opens fine. `Amcache.hve` opens (2,439 keys) and contains entries for `driver_booster_setup`, `iobitdownloader`, `cpuz154_x64.sys` and `hwinfo.exe`, with file hashes in `FileId` (prefix `0000` + SHA-1). **Caveat:** the published crate declares `nom >= 6`, which resolves to nom 8 and does not compile. It builds only with `nom` locked to 7.1.3 (`cargo update -p nom --precise 7.1.3`, recorded in `Cargo.lock`). Fragile: keep it behind our interface and commit the lockfile. |
| **srum-parser 0.4.0 / ese-core 0.2.2** | **FAIL** | Every table read stops with `page 5: tag array overflows page boundary`. The file is healthy: Windows' `esentutl /mh` reports Clean Shutdown, 4096-byte pages, 5,664 pages, no repairs. The database uses a newer ESE format (version 0x620,300,620 on OS build 26300) that this crate does not handle. **Rejected for this machine.** |

### Decisions
1. **Adopt now:** `evtx` (pin `=0.15.1`, `default-features = false`) and `prefetch-core` (pin `=0.1.1`).
2. **Adopt with the lockfile caveat:** `notatin` for Amcache and registry artifacts (UserAssist, BAM, USB, Wi-Fi). Add a CI check that the build still resolves `nom` to 7.1.3.
3. **SRUM: do not use a third-party crate.** The other young ESE crates share the same risk. Recommended path: read the database with the Windows ESE engine itself (`esent.dll`, which ships with Windows and by definition understands the current format) through a small, reviewed FFI wrapper in our own code, opened read-only on the case's copy. This adds no third-party code and works on Windows, our only target. Validate against Task Manager > App history as planned. Until then, SRUM stays in the "collected but not analyzed" gap list.
4. `sootmark-prefetch` is kept out of the product; it was only used to cross-check prefetch-core.

## 8. Adopted (2026-11-05)
`evtx =0.15.1` and `prefetch-core =0.1.1` are now dependencies of `core/tl` and feed the analyzer (see ROADMAP 2e). `notatin` and SRUM are not integrated yet. `sootmark-prefetch` was not added.

`notatin =1.0.1` was added on 2026-11-05 for the Amcache (see ROADMAP 2f), with the `nom` 7.1.3 lockfile pin. Registry hive artifacts (UserAssist, BAM, USB, Wi-Fi) can reuse it. SRUM still needs our own reader.

Registry hive artifacts (USB, BAM, UserAssist, network profiles) were added on 2026-11-05 on top of `notatin` (see ROADMAP 2g). Decoder layouts (UserAssist offsets, SYSTEMTIME, FILETIME) are unit-tested; value names and timestamps were checked against the first real case.

SRUM was implemented on 2026-11-05 with our own reader over the Windows engine (esent.dll), in an isolated helper process; see ROADMAP 2h. `srum-parser` and `ese-core` remain rejected.
