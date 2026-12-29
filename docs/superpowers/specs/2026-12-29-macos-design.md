# VeloRepack on macOS: design

Date: 2026-12-29. Status: approved 2026-12-29. Adds to `2026-12-28-velorepack-design.md`, which still holds.

"Decided" marks choices the user made. "My call" marks choices the user can still veto.

## Intent

Edit Windows collectors on a Mac, without switching to a Windows VM. **Decided:** the app runs on Apple silicon and
still produces Windows amd64 collectors only. What a saved collector contains does not depend on where it was saved.

## Goals

- The same screens, upgrade rules, upload destinations and checks as on Windows.
- The Windows app behaves as before.
- An existing file is never lost because a save failed.
- The collector is never run. The only program run is the official Velociraptor for macOS, after its hash is checked.

## Non-goals

- Collectors for macOS or Linux; Intel Macs
- An Apple Developer signature, notarisation, an installer or updates
- Running collectors on the Mac

## Approaches

| Option | Trade-off |
|---|---|
| **One codebase with a small platform module (decided)** | Both apps stay the same. Windows code is touched, so its tests must stay green. |
| A separate Mac app | No risk for Windows, but every later change is made twice. |
| Command line only on the Mac | Least work, but loses the UI, which is the point. |

## What was found out beforehand

- v0.77.6 reads settings from another file (`config show --embedded_config`) with code that is the same on every
  platform (`config/embedded.go`). It has not been run on a Mac yet; that is the first check there.
- The official macOS arm64 file is signed by Rapid7 (Developer ID). It is run unchanged, so its signature stays valid.
- gpui-kit 1.2.0 already turns on the fonts and run-time shaders that macOS needs. Apple's Command Line Tools are
  enough; Xcode is not needed. The toolkit is built for macOS 12 or later.

## How it works

**Official files.** Windows needs one file, macOS two:

| | Windows exe (what saves go onto) | macOS arm64 (reads the result back) |
|---|---|---|
| `.gz` SHA-256 | `851ea6880337a2a62b76abe43d5ce72bdbbbbf26c421db5c1e4253d70c31b1b6` | `7ba49e9a08eed1977616a63552bc419b6476f5ff1553c2c459af1c48bd90df64` |
| `.gz` bytes | 29,062,004 | 26,257,207 |
| Unpacked SHA-256 | `7b7e345f920fdb5cce6929f65be94e581d292d6f9d834d9c65b9cacbad732863` | `a9cf975c825df11881392b05ccf0795d3d56a8185a341dc4e674d121281f7199` |
| Unpacked bytes | 76,038,184 | 69,520,192 |

One Download button gets whichever is missing. Import takes one file at a time and says which is still missing.
macOS can't check the Windows signature, so there the pinned hash alone proves that the exe is official.

**Files are kept in** `~/Library/Application Support/VeloRepack`.

**Differences between the systems**

| Need | Windows | macOS |
|---|---|---|
| Give a file its name only if the name is free | `MoveFileExW` | `renamex_np(RENAME_EXCL)`; where the disk can't do that (my call): look, then rename |
| Nobody changes the official file between check and use | file lock | macOS has no such lock. The hash is checked right before and right after it runs (my call) |
| Is it the same file? | volume and file id | device and inode |
| Is the opened file still in the cloud? | file attributes | `SF_DATALESS` flag |
| Unfinished file, which can hold passwords | rights of the folder | readable only by the user, and so is the saved collector (my call) |

**Quitting.** Cmd-Q and the menu ask about unsaved changes, like closing the window does.

**The app** is a `VeloRepack.app`, built on the user's Mac by one command and signed for that Mac only (ad hoc).

## Known limits

- Quit from the Dock menu, logging out and shutting down don't ask about unsaved changes: the UI toolkit offers no
  way to stop them. The opened collector is never changed, so only the edits are lost.
- On a disk without exclusive renames, a file that another program creates in the instant of saving could be replaced.
- macOS doesn't tell whether another program has the replaced file open. The app still sees when it changes.

## Testing

- Windows: all existing tests, plus the ignored ones with the official exe.
- Mac: the same tests, except those about Windows locks and short names, plus new ones for the macOS column above.
- By hand on the Mac: first start, download, edit, save, replace, Cmd-Q, a file still in iCloud.
- Last: a collector saved on the Mac has the same decoded settings as one saved on Windows with the same edits, and
  collects in the Windows VM.
