# Gimme My C: Space Back

A safe-by-default Windows 10/11 disk cleanup utility written in **PowerShell 5.1 + WPF**, with a minimalist dark grayscale interface.

It **only scans** your `C:` drive in read-only mode, shows you exactly what each item is, how big it is, whether it can be deleted, the risk level, the consequence of removing it and whether it is recoverable. **Nothing is deleted until you review the list and explicitly confirm.** Items that are personal, uncertain or marked **"With care"** are **moved to quarantine** instead of being permanently deleted.

> **Language:** the entire interface — checklist items, categories, buttons, tooltips, dialogs, status messages, confirmation/result summaries and log entries — is in **English (en-US)**.

---

## Quick start

Open **PowerShell as Administrator** and run:

```powershell
irm https://raw.githubusercontent.com/GuhDyt/gimme-my-c-space-back/main/gimme.ps1 | iex
```

- Requires **Windows 10/11** and **Windows PowerShell 5.1** (built in).
- **Administrator rights are required.** Without them, a clear warning is shown and the program exits without changing anything.
- The script is downloaded and executed in memory; no installation is needed.
- Downloads are cached on first run: the full scan + item list is built only from read-only operations.

### Optional: Dry run

Tick **"Simulation mode (dry run)"** in the window before starting. In dry-run mode the tool reports what *would* be deleted/moved/executed and **changes nothing** (no files touched, no Recycle Bin emptied, no DISM, no `powercfg`, no Docker, no restore point).

---

## What it scans

| Category | What is included | Typical risk | How it is cleaned |
|---|---|---|---|
| Temporary files & thumbnails | User/system `TEMP`, Explorer thumbnail caches (`thumbcache`) | Low | Permanent delete, in-use files skipped |
| Logs & dumps | Windows Error Reporting, `CrashDumps`, minidumps, `LiveKernelReports`, `MEMORY.DMP`, old CBS/DISM logs | Low–Medium | Permanent delete, in-use files skipped; system dumps marked "With care" |
| Browser caches | `Cache_Data`, `Code Cache`, `GPUCache` (Chrome/Edge/Brave/Vivaldi/Chromium) and `cache2` (Firefox) **only** | Low | Permanent delete; passwords, cookies, history and bookmarks are never touched |
| App & launcher caches | UI caches of Discord, Slack, Teams, Zoom, Spotify and launchers (Steam, Epic, Battle.net, EA) | Low | Permanent delete; games, saves, accounts and credentials are never touched |
| GPU driver caches | `D3DSCache` and NVIDIA/AMD/Intel shader caches | Low | Permanent delete; drivers and settings remain |
| Windows Update & Delivery Optimization | Windows Update downloads and Delivery Optimization cache | Low | Permanent delete; installed updates are not removed |
| Windows.old & Recycle Bin | `Windows.old` and current Recycle Bin size | Medium–High | `Windows.old`: only opens the official Disk Cleanup (`cleanmgr.exe /d C:`) — nothing is deleted by this tool. Recycle Bin: optional explicit "Empty the C: Recycle Bin" (permanent, never pre-selected, runs **before** anything is moved to quarantine) |
| WinSxS (DISM) | Read-only `Dism /Online /Cleanup-Image /AnalyzeComponentStore`, and if recommended, `Dism /Online /Cleanup-Image /StartComponentCleanup` (no `/ResetBase`) | High, irreversible | Official DISM only; not pre-selected; requires an extra acknowledgement checkbox |
| Developer caches | npm, pip, NuGet, Gradle, Yarn, Go, Cargo and Docker **build cache** (`docker builder prune -f`) | Low | Cache directories deleted; Docker images, containers, volumes and networks are not removed |
| Uninstalled app leftovers | Third-party folders in AppData, ProgramData and Program Files with no matching installed app | Medium–High (certainty shown) | **Quarantine** only |
| Large files | Files ≥ 500 MB in personal folders (Downloads, Documents, Desktop, Pictures, Videos, Music) | Medium | **Quarantine** only |
| Duplicates | Files ≥ 50 MB in personal folders with same size and identical SHA-256; the oldest copy is kept | Medium | **Quarantine** only |
| Old installers | Installers (`.exe`, `.msi`, `.iso`, …) in Downloads older than 30 days | Medium | **Quarantine** only |
| Hibernation | `hiberfil.sys` via `powercfg.exe /h off` | Medium | Disables hibernation and Fast Startup; reversible with `powercfg /h on`; not pre-selected |

Items with **"No"** under **Can delete?** are blocked and cannot be selected. **Only Low-risk items can come pre-selected.** Medium/High-risk items must be selected manually and always show a warning in the confirmation dialog.

### Checklist fields for every item

- **Name**, **path** and **category**
- **Size**
- **What it is**
- **Can delete?** — `Yes` / `With care` / `No`
- **Risk** — `Low` / `Medium` / `High`
- **Consequence** of removing it
- **Recoverable?**
- **Certainty** and **reason** (why the item was flagged)

---

## Safety model

1. **Read-only scan.** The scan never writes, moves or deletes user data.
2. **Dry run** available for the entire cleanup pipeline.
3. **Protected paths.** Hard-coded blocklist and root validation: `C:\`, `C:\Windows`, `System32`, `WinSxS`, `WindowsApps`, `Program Files`, `ProgramData`, `Users`, `AppData`, the user profile root and known personal folders (Downloads/Documents/Desktop/Pictures/Videos/Music) can never be removed as a whole. Every target must be inside the item's own allowed root.
4. **Symlinks/junctions/reparse points are never followed.** They are skipped both when measuring and when deleting/moving.
5. **Personal and uncertain files go to quarantine** — never directly deleted:

   ```
   C:\ProgramData\GimmeMyCSpaceBack\Quarantine\<runid>\
   ```

   Files/folders are moved on the same volume (fast, atomic) and a `manifest.json` records `OriginalPath`, `QuarantinePath`, `Bytes`, `Category`, `Name`, `MovedAt` so you can restore them manually. **Quarantine still occupies space on C:** until you delete it yourself — the final summary clearly separates **"Space freed now"** from **"Moved to quarantine"**.
6. **In-use or access-denied files are skipped and logged.** The program never hangs on them.
7. **Optional System Restore point** (checkbox, off by default). The confirmation dialog and result dialog explicitly warn that **a restore point does NOT recover personal files, caches, Recycle Bin items or quarantined files**.
8. **Extra acknowledgement for irreversible actions** (WinSxS/DISM cleanup, Empty Recycle Bin, Windows.old via Disk Cleanup): the confirm button stays disabled until you tick an additional checkbox.
9. **Full log** for every session, stored in:

   ```
   C:\ProgramData\GimmeMyCSpaceBack\Logs\ (fallback: %LOCALAPPDATA%\GimmeMyCSpaceBack\Logs\)
   ```

   The log includes what was scanned, what the user confirmed, every action, every skipped file and the quarantine manifest location. Log levels and entries are written in English (`SCAN STARTED`, `QUARANTINE:`, `SKIPPED`, `CLEANUP COMPLETED`, etc.).
10. **Background execution.** Scan and cleanup run in a separate PowerShell runspace; the UI is updated by a dispatcher timer so the window stays responsive, and cancellation is cooperative (checked between steps/files).

---

## Interface

- Minimalist dark **grayscale** theme: near-black surfaces with soft gray gradients (header, sidebar, buttons, progress bar) and no colored accents.
- Small logo in the top-left corner: a rounded dark tile with a light gray "C" and an upward arrow ("space back"). It is embedded as vector XAML in the script (no external file needed at runtime); the standalone versions are `assets/logo.svg` and `assets/logo.png` (512×512, transparent corners).
- **Left sidebar** with categories; each entry shows the category name on the first line and its item count/size on the second line.
- **Data grid** sortable by **Size** or **Risk**, with a checkbox per item (disabled for "No").
- **Details panel** showing what the item is, path, consequence, recoverability, certainty and reason.
- **Progress bar**, live status text and **Cancel** button.
- **Buttons:** `Scan C:`, `Select recommended`, `Clear selection`, `Clean selected…` (label changes to `Simulate cleanup…` in dry-run mode).
- **Confirmation dialog** with per-category summary, risk counts, total, warnings and required acknowledgements.
- **Final result dialog** with freed-now vs quarantined totals, quarantine path/manifest, restore point status, per-item results and log path.
- Disk usage (free/total) shown in the header and refreshed after cleanup.
- All labels, tooltips, status messages, errors, confirmation/result dialogs and log messages are displayed in **English**. (Only dates/numbers follow the Windows regional format, e.g. decimal separators.)

---

## Quarantine: how to restore

Open the quarantine folder shown in the result dialog, read `manifest.json`, and move each entry from `QuarantinePath` back to `OriginalPath`. Once you are sure you no longer need the quarantined files, delete the quarantine folder to actually free the space on `C:`.

---

## Limitations and notes

- The UI and log messages are in English (en-US); item descriptions and dialog notices are also written in English.
- DISM (`AnalyzeComponentStore` / `StartComponentCleanup`) requires an elevated session; it can take several minutes and its size estimate is approximate. During the scan, DISM is the **last** step and the read-only analysis is limited to **120 seconds** (the status line shows elapsed time, limit and the last DISM output line). If it times out, the WinSxS cleanup is simply not offered in that run (a **"No"** item explains how to run `Dism /Online /Cleanup-Image /AnalyzeComponentStore` manually); nothing is changed. Clicking **Cancel** while DISM is running skips only the DISM analysis and keeps all other scan results. External commands (DISM, Docker, powercfg) are killed as a process tree on timeout/cancel.
- DISM cleanup (`/StartComponentCleanup`) has a 30-minute limit and also shows live elapsed time in the status bar; it can be cancelled.
- Windows.old and the Recycle Bin are never handled by custom deletion code: Windows.old opens the official Disk Cleanup; the Recycle Bin uses the official Windows shell API (`Clear-RecycleBin`).
- The scan uses time/file budgets for very large folders (leftover measurement, personal folder analysis, duplicate hashing, old installers in Downloads) so it finishes in a reasonable time; when a budget is hit, it is logged as a warning and totals for that step may be partial. Run the scan again if needed.
- Partial or offline cloud files (OneDrive placeholders) are ignored.
- Docker cleanup requires Docker Desktop/CLI installed and the daemon running; otherwise the item is skipped and logged.
- `hiberfil.sys` cleanup disables Hibernation and Fast Startup. Re-enable with `powercfg /h on`.
- This tool does not modify registry keys or uninstall programs.

---

## Tests

All destructive tests run **only against fake folders** created under `%TEMP%\GimmeMyCSpaceBack-Tests-<guid>`. The real Recycle Bin, DISM cleanup, `powercfg`, `cleanmgr`, Docker prune, System Restore points and real user/system files are **never** touched by the tests.

- `tests/Test-GimmeSafety.ps1` — 35 assertions: size parsing and DISM output parsing; protected-path and allowed-root blocking; installed-app matching; junction creation and non-traversal; dry-run leaves everything untouched (including heavy actions DISM/Recycle Bin/hibernation/Windows.old/Docker); real cleanup on fake folders; locked file skipped without hanging; outside-root target blocked; protected system path blocked; quarantine move + `manifest.json` + freed/deferred accounting; log contents (`QUARANTINE:`, `SKIPPED`, `CLEANUP COMPLETED`).
- `tests/Test-GimmeUi.ps1` — 21 assertions with real WPF on an STA thread: sidebar categories (friendly two-line display text), header logo present, pre-selection rules (`Low` + `Yes`), `"No"` items blocked, totals, sort members, details panel (`What it is`, `Consequence`, `Reason`), category filter, clear/select-recommended, dry-run button label (`Simulate cleanup...`), confirmation dialog (normal and irreversible acknowledgement), result dialog.

Run them with:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-GimmeSafety.ps1
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\tests\Test-GimmeUi.ps1
```

### What was actually tested — and what was not

**Tested:**

- PowerShell 5.1 parser: `gimme.ps1` parses with 0 errors.
- XAML parses and the main window opens/closes on STA (`Test-GimmeUi.ps1`, 21/21 passing after the English translation).
- Safety and cleanup test suite on fake folders (35/35 passing after the English translation).
- English UI rendered to screenshots on an STA thread (main window with all 14 categories as sample items, confirmation dialog with irreversible-action acknowledgement, and final result dialog) and reviewed; the window width, sidebar layout, column widths and dialog wrapping were adjusted so the longer English labels are not clipped.
- Full read-only scan executed end-to-end in a **non-elevated** session on the author's machine after the English translation: completed with 63 items found and no errors; 18 low-risk items were pre-selected and every item had valid `CanDelete`/`Risk` values and a known category name. As expected without elevation, DISM returned code 740 and the scan kept all other results while reporting `WinSxS - DISM analysis unavailable` (`No`, Medium risk) in English. The English log recorded warnings, errors and the `Version 1.0.0` header. Scan cancellation was verified in an earlier run (cancelled in ~0.2 s, 0 items returned).
- The DISM read-only analysis step was also invoked directly (non-elevated): it returned in ~0.9 s with the expected "elevated permissions required" result and a readable English reason, without hanging.
- Scan/cleanup job wrapper with explicit state passing and cooperative cancellation.
- External process helper (`Invoke-ExternalProcess`): output capture, live status updates, 3-second timeout killed a sleeping child process tree in ~4 s with no orphan processes, and cooperative cancellation killed it in ~1.4 s.

**Not tested (require elevation and/or a disposable machine):**

- Running the full flow **as Administrator** on a real system, including: real DISM `AnalyzeComponentStore`/`StartComponentCleanup`, real `powercfg /h off`, opening `cleanmgr.exe /d C:`, real `Clear-RecycleBin`, real `docker builder prune`, creating a real System Restore point.
- A real deletion/quarantine of real user files (only fake folders were used for deletion/quarantine tests).
- The interactive `irm ... | iex` launch from GitHub on a clean machine.
- Non-admin warning dialog (the code path exists and returns without exiting the console, but the automated run cannot click a modal MessageBox).

Use **dry run first** on your machine to preview everything before any real cleanup.

---

## Repository layout

```
gimme.ps1                  Main script (single file, PowerShell 5.1 + WPF)
assets/logo.svg            Standalone logo (vector)
assets/logo.png            Standalone logo (512x512 PNG, transparent corners)
tests/Test-GimmeSafety.ps1 Safety/cleanup test suite (fake folders only)
tests/Test-GimmeUi.ps1     WPF UI test suite (fake in-memory items, no cleanup)
README.md
LICENSE                    MIT
```

---

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 GuhD.
