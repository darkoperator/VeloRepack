# VeloRepack design

Date: 2026-12-28. Status: approved 2026-12-28.

"Decided" marks choices the user made. "My call" marks choices the user can still veto.

## Intent

A Windows desktop app, written in Rust with the GPUI UI framework, for a DFIR responder who has a
working Velociraptor offline collector and needs a variation of it for the case at hand. Open the
collector, see its current settings, change them with checkboxes, text boxes and dropdowns, and save
a new collector ready for triage.

The changes that come up in practice (from the user):

1. specify a temp folder
2. enable a password
3. collect a specific file or folder
4. collect IIS logs
5. collect from drives other than `C:`

These are quick per-case tweaks, so they sit on the main screen. This is not a full collector builder.

## Goals

- Open an existing Windows offline collector and show its settings, without executing it.
- Make each of the five common changes from the main screen.
- **Upgrade on save (decided):** every save goes onto a clean, official, current Velociraptor exe,
  initially v0.77.6 amd64, whatever version was opened.
- Preserve what the old collector collected. Anything that cannot be carried over is shown before saving.
- Work offline once the base exe has been imported or downloaded.
- Never modify the file that was opened.

## Non-goals for the first version

- Linux, macOS, ARM64, 32-bit and legacy Windows bases, and Generic Collectors
- Collectors with bundled third-party tools (detected and refused, see Errors)
- Writing or editing VQL, or importing arbitrary custom artifacts
- Code signing. Output is unsigned in effect, and the app says so.
- Running collectors or processing their results

## Anti-goals

- A saved collector that silently collects less than the one that was opened
- Leaking a password or cloud credential into a log, a change summary or a temp file left on disk
- Running the opened collector, for any reason

## Approaches considered

**What a save produces**

| Option | Trade-off |
|---|---|
| **Upgrade on save (decided)** | One Velociraptor version to support and test, and a clean base each time. Needs conversion rules for old collectors. |
| Edit in place | Simpler, but older collectors stay on old versions. |
| Support every version | Needs a catalog of artifacts and KAPE targets per version. |

**How settings get into the exe**

| Option | Trade-off |
|---|---|
| **Rust writes the block, official exe verifies (my pick, presented to the user)** | Fast, testable, and checked by an independent implementation. |
| Call `velociraptor config repack` | Less code, but starts a temporary Velociraptor service for each save. Proven to work, so it is the fallback. |

## Verified facts

From the user's 0.74.5 sample and a throwaway v0.77.6 build made on 2026-12-28:

- The settings are a zlib stream directly after the line ending in `###<Begin Embedded Config>\n`. The
  payload is JSON or YAML. The unused part of the reserved space is filled with `#` and newlines.
- Space after the marker line: 79,560 bytes in both the sample and v0.77.6. Measure it, don't
  hard-code it. In v0.77.6 the marker is about 71.6 MB into the file.
- An unmodified base exe has exactly one marker followed by `#`. A packed exe has zlib data there.
- The converted sample used 53,862 bytes compressed (68%). `config show --embedded_config <file>`, run
  from the clean exe, returned matching settings, and they were identical to those in a file made by the
  official `config repack`.
- Repacking invalidates the Authenticode signature. The certificate table stays in the file.
- `Windows.KapeFiles.Targets` was removed in 0.75. `Windows.Triage.Targets` replaces it and must be
  embedded (about 91 KB raw). It is published at
  `https://triage.velocidex.com/artifacts/Velociraptor_Triage_v0.1.zip`; the spike used
  `https://triage.velocidex.com/artifacts/Windows.Triage.Targets.zip`.
- `artifacts verify` reports missing-permission errors for the untouched upstream triage artifact, so its
  exit code cannot be used as a pass/fail gate.

**Verified in a VM on 2026-12-28:** collection runs with converted collectors. Results are in `docs/vm-checklist.md`.

## Screen

```
Collector-TSIR-v20250805-MEM.exe   v0.74.5 -> v0.77.6   [Open...]
-----------------------------------------------------------------
Output folder [ (current folder)   ]  Temp [ E:\Temp            ]
Protect zip   [ Password         v ]       [ ********  ] [Show]
Drives        [x] C:  [x] D:  [x] E:  [+]
IIS logs      [x] Standard locations
Extra paths   [ E:\Logs\W3SVC*\*.log                        ] [x]
              [ D:\Shares\Finance\**                        ] [x] [+]
> Artifacts (17)
> KAPE targets (4)
> Collection behaviour   File policy [All files v]  [x] Slow searches
> Limits and format
-----------------------------------------------------------------
3 changes   2 upgrade notes   space used 68%   [Save new collector]
```

One window, with collapsible sections. Files can also be dropped on the window.

- **Artifacts:** searchable checklist of the collector's artifacts plus the base's built-in Windows
  client artifacts. Selecting one shows its parameters, with controls chosen by parameter type: `bool` a
  checkbox, `choices` a dropdown, `multichoice` a checklist, `int` a number field, anything else a text
  box. Artifacts that need external tools are listed but disabled, with the reason.
- **KAPE targets:** searchable checklist from the `Windows.Triage.Targets` definition.
- **Limits and format:** filename template, output format, compression level, concurrency, CPU limit,
  progress timeout, overall timeout, delete on exit, require administrator, verbose, prompt before exit.

## What each setting changes

| Setting | Effect on the saved settings |
|---|---|
| Output folder | `Collector` parameter `OutputPrefix`. Empty means the working folder. |
| Temp folder | `--tempdir <path>` in `autoexec.argv`. Absolute Windows path; `%VAR%` references are allowed. See "Temp folder behaviour". |
| Protect zip: None | `encryption_scheme` = `None`, both `encryption_args` empty |
| Protect zip: Password | `encryption_scheme` = `Password`, `encryption_args.password` set. Permanent warning: anyone holding the collector can recover this password. |
| Protect zip: Certificate | `encryption_scheme` = `X509`, `encryption_args.public_key` = a PEM certificate chosen from disk. Recommended in the UI. See "Certificates". |
| Drives | `Windows.Triage.Targets` parameter `Devices`, a JSON list such as `["C:","D:"]` |
| IIS logs | `IISLogFiles` in `Targets`. If `ServerTriage` or `WebServers` is selected, shown as already included. |
| Extra paths | A small embedded artifact, `Custom.VeloRepack.ExtraPaths`, that calls the built-in `Windows.Search.FileFinder` with one glob per path and upload on. Added with the first path and removed with the last. |
| File policy | `CollectionPolicy`: All files, Skip signed executables, or Hashes only. With Hashes only, no KAPE file or IIS log is collected; extra paths still are. |
| Slow searches | On writes `DropVerySlowRules` = `N`; off writes `Y` |

### Certificates

Added 2026-12-28, checked with the official exe. Velociraptor encrypts the zip with a random password and stores that only
as `pk_encrypt(...)` for the first certificate in the file. If that fails, it still makes the zip, and nobody has the
password. So the app blocks unless that certificate can be read and has an RSA key of at least 2048 bits. This also goes
for the one a collector came with, unlike other malformed values, which then only warn. A byte order mark is removed when a
file is chosen. An expired certificate works and only warns. Windows' own crypto API reads the certificate.

### Upload destination

Decided 2026-12-28: the user can choose any destination the base's `Server.Utils.CreateCollector` offers. The app
uses that release's query for the choice and writes `target_args`. Field names and required fields come from its
`SpecSchema`; unknown fields of an opened collector are kept while its destination stays the same.

| Destination | `target_args` (required in bold) |
|---|---|
| Local zip | none |
| Amazon S3 or compatible | **bucket**, credentialsKey, credentialsSecret, credentialsToken, region, endpoint, s3UploadRoot, serverSideEncryption, kmsEncryptionKey, noverifycert |
| Google Cloud Storage | **bucket**, **GCSKey** (service account JSON) |
| Azure | **sas_url** |
| SMB share | **server_address**, **username**, **password** |
| SFTP | **endpoint**, **user**, **privatekey**, path, hostkey |
| WebDAV | **url**, basic_auth_user, basic_auth_password, user_agent |

- Every credential is masked, kept out of summaries, and carries this warning: anyone holding the collector can recover
  it, so use an account that can only upload and that expires.
- SMB `server_address` is `\\server\share`, with an optional port (`\\server:445\share`) and folders below the share.
  Velociraptor doesn't create the folders, and it can't log in with a user name that contains a colon.
- SMB user name: `DOMAIN\user` always fails, because Windows takes all of it for the account's name, so the app refuses it.
  A plain name means an account of the server or its domain. `.\user` only works for a share on the target itself.
- After a failed SMB upload Velociraptor hangs on the next one, the log. The zip is complete by then. The app says so.
- SFTP `hostkey` must be exactly `<key type> <base64>`: Velociraptor compares the whole text. The app refuses a line from
  `known_hosts` or a `.pub` file and says what to remove. Without a host key, the server isn't checked. A server with
  several keys shows only one, in the order of `golang.org/x/crypto` v0.59.0: ECDSA (256, 384, 521), RSA, Ed25519, never
  DSA. So another key than ECDSA gets a warning.
- When an Azure upload fails, Velociraptor writes the whole SAS URL to the console and to the log.
- A file name without a host or time variable gets a warning, as one upload can then replace another.
- The zip is written to the target first, so it needs the space even when uploading. A failed upload leaves the
  zip there, unless "Delete the output when done" is on: that deletes it even if the upload failed. With
  a local zip it deletes the only copy of the results. The app warns in both cases, and doesn't prevent saving.
- The app never contacts a destination. It checks the form of the fields, not whether they work.
- Destinations that were not tested with a real upload are named as such in the README.

Extra paths apply exactly as typed and ignore the Drives setting. For an entry ending in `\`, the app adds
`**` and shows the result. Custom IIS log folders are extra paths.

Extra paths must start with a drive letter: the search begins at the list of drives, so it finds nothing under
`\\server\share`, `\\?\` or `\\.\`, and the app refuses these. It warns if a path has `[...]` or `{...}`, because
Velociraptor reads them as patterns even in a real name. Only a list of extensions such as `*.{evtx,log}` gets no
warning. It also warns if a name ends with a space or a dot.

Extra paths use their own artifact (my call) so that a collector already using `Windows.Search.FileFinder` keeps
its search, filters and upload setting untouched. That search stays editable under Artifacts.

Drives, IIS logs, KAPE targets, file policy and slow searches need `Windows.Triage.Targets`. If it is not
selected, turning on IIS logs adds it; the other controls are disabled with an explanation.

### Temp folder behaviour

Read from the v0.77.6 source (`utils/tempfile/mktemp.go`) and confirmed in a VM on 2026-12-28:

- The folder must already exist **on the target**. If it doesn't, Velociraptor falls back to the
  system temp folder, normally on `C:`, without a warning; the log only names the folder it uses. With memory acquisition that can write an image the size of
  RAM to the evidence drive.
- If other users can write to the folder, Velociraptor uses a private `velo_tmp_N` subfolder inside it.
- It checks Windows permissions, so a FAT32 or exFAT USB drive triggers the same silent fallback (seen with exFAT).

The app can't check the target, so when a temp folder is set it shows: "This folder must already exist on the
target, on an NTFS drive, with free space for the target's RAM. Otherwise Velociraptor uses the system temp
folder." The VM checklist covers an existing folder, a missing one, and an exFAT drive.

## Which collectors it opens

My call:

| Opened collector | Behaviour |
|---|---|
| Windows amd64, 0.74.0 to v0.77.6 | Supported. Known `Collector` templates cover these releases and every destination type they offer. |
| Windows amd64, older than 0.74 | Opens with a warning. An unrecognised `Collector` query needs acknowledgement. |
| Newer than the base | Opens to view; saving is refused, because it would be a downgrade |
| 32-bit, ARM64 or legacy Windows build | Opens to view; saving is refused, because an amd64 result may not run on its targets |

Version and architecture come from the exe's version resource and PE header. If the version can't be read, treat
it as older than 0.74. Legacy builds are recognised by file name where possible; otherwise the app can't tell, so
every upgrade notes that the output is the standard amd64 build.

## Upgrade rules

Applied when opening a collector older than the base. Each one that changes something is an upgrade note.

| Old | New |
|---|---|
| `Windows.KapeFiles.Targets`, options set to `Y` | `Windows.Triage.Targets`, same names in `Targets`. A name that no longer exists needs the user's acknowledgement. |
| `Device` as comma-separated text, or unset | `Devices` as a JSON list. Unset becomes `["C:","D:"]`, the old default. |
| `VSSAnalysisAge` | `VSS_MAX_AGE_DAYS` |
| `UseAutoAccessor`, `NTFS_CACHE_TIME` | Dropped, with a note if they were set |
| No equivalent | `CollectionPolicy` = `AllFiles` and `DropVerySlowRules` = `N` (**decided**: match the old collector rather than the new defaults) |
| `Windows.Network.InterfaceAddresses` | `Generic.Network.InterfaceAddresses`. In general, resolve aliases from the base's catalog. |
| `PGP` encryption | Not in the v0.77.6 list. Blocks saving until another choice is made. |
| `Collector` and `Generic.Utils.FetchBinary` definitions | Rebuilt from the base's `Server.Utils.CreateCollector`, keeping parameter values |
| Cloud destination | Type detected from the upload function in the old `Collector` query, matching new template used, `target_args` kept |
| Embedded custom artifacts | Copied unchanged |
| Any other artifact the base lacks | Needs the user's acknowledgement, then dropped |

If a parameter of a kept artifact no longer exists in the base, it gets a note and is dropped.

**Limit of the "nothing silently lost" promise (my call):** the app compares artifact names and parameters. For
0.74.5 it also ships a small list, generated at development time, of kept artifacts whose defaults or choices
changed, and shows a note for each one used. Changes inside a built-in artifact's query are not analysed, so every
upgrade carries a general note recommending a test run.

**Embedded custom artifacts that conflict (my call):** each case needs acknowledgement before saving.

- Same name as a base built-in: keep the embedded one.
- Its text refers to an artifact the base lacks, such as `Windows.KapeFiles.Targets`: it may fail or collect nothing.
  This is a text search for `Artifact.<name>`, not full VQL analysis.

A collector already at the base version skips the conversions. Its own `Windows.Triage.Targets` definition
and settings are kept.

The `Windows.Triage.Targets` definition VeloRepack embeds is upstream's without the line `WHERE Size > 0` in its
`Uploads` source. Windows can list a file as 0 bytes while a program is writing it, such as an active IIS log, and
upstream then silently skips it, which the old artifact did not; the cost is that truly empty files are collected
too. A collector's own definition that is kept is not altered, but gets a note if it has that filter.

## Saving

1. Check the settings: valid paths, a non-empty password or valid certificate, at least one artifact.
2. Build the new settings, compress them and compare against the measured space.
3. Show the changes the user made, the warnings of the sections, the upgrade notes and the signature warning. Secrets appear as "set",
   "changed" or "removed".
4. Suggest `<original name>-<yyyyMMdd-HHmm>.exe`. Refuse to overwrite the opened file or the base exe.
5. Write to a temporary file in the destination folder.
6. Reopen it with our reader, and with the clean base exe's `config show --embedded_config`. Both must match
   the intended settings, and all bytes outside the reserved space must match the base.
7. Rename it into place and show its path and SHA-256.

If any step fails, delete the temporary file and leave everything else as it was.

A file that is being replaced is kept beside the new one as `.previous` until the last check has passed. If the app is
killed meanwhile, that can be its only copy, so nothing may advise deleting it before the destination was checked.
Only the file that the user agreed to replace is replaced, told by its size and time. If it changes during the save, it
stays or comes back, and the app asks again.

## Base exe and catalog

- On first run the app offers to download the pinned release, or to import an exe the user already has for
  offline machines. It accepts only the pinned SHA-256 and a valid Rapid7 Authenticode signature. For v0.77.6
  amd64 the published hash of the `.gz` is
  `851ea6880337a2a62b76abe43d5ce72bdbbbbf26c421db5c1e4253d70c31b1b6`; also pin the hash of the unpacked exe.
- The base is stored under `%LOCALAPPDATA%\VeloRepack\` and its hash is rechecked before each save.
- The artifact catalog (names, aliases, parameters, types, choices, tools) comes from the base exe at
  development time and ships with the app, as does the `Windows.Triage.Targets` definition with its source
  and hash recorded. The app never fetches artifact definitions at runtime.
- Moving to a newer Velociraptor is a developer task: a script regenerates the catalog and pins, and the tests
  run against the new base. The app does not update its base by itself.

## Structure

A Cargo workspace with two crates, so that GPUI, which is pre-1.0, can be upgraded or replaced without touching the
collector logic:

- **`velorepack-core`**, no UI dependency: `container` (find, read and write the settings block), `config`
  (settings model that keeps unknown fields), `upgrade` (rules and notes), `catalog`, `base` (download, import,
  verify), `save` (the steps above).
- **`velorepack`**, the GPUI app: state and views only. File work runs in the background so the window stays
  responsive.

**UI framework (decided 2026-12-28, replacing Rune):** GPUI through GPUI Kit, pinned to `gpui-kit` `=1.2.0`, which
uses the official `gpui` 0.3.0. Commit `Cargo.lock`. Rune was dropped because it is about two months old and has no
versioned releases; GPUI has versioned releases and is used in production by the Zed editor. Checked in the published
sources: native open and save dialogs, dropping files on the window, masked text inputs, checkbox, select, collapsible,
dialog, virtual lists and headless UI tests. Don't enable the kit's `gpui-fast` engine (a separate variant) or its
`driver` features (remote control of the app).

## Errors

| Situation | Behaviour |
|---|---|
| No marker, or an unpacked Velociraptor exe | "This isn't a configured offline collector." |
| Client or server config with no `autoexec` | Same, naming what was found. Never display its keys. |
| Bundled tools present (files packed in the exe, or an artifact with tools) | Refuse to save and name the tools. Saving would drop them. |
| `Collector` query differs from the known templates | Warn that custom logic would be replaced, and require acknowledgement |
| Settings too large | Show the size and the largest embedded artifacts, and disable Save |
| Opened file not available locally (iCloud placeholder) | Show progress while Windows downloads it |
| Antivirus removes or locks the output | Say so plainly, with the path |

Damaged input must never crash the app. Limit decompression to 10 MB.

## Security

- The opened collector is untrusted data: parsed, never run. Only the hash-checked base exe is run, always with
  explicit arguments.
- The user's collectors are never uploaded. The only network use is the base download the user starts.
- Passwords and cloud credentials are masked on screen and kept out of logs, errors and summaries. The
  verification output is read through a pipe, not written to disk.

## Testing

- **Core:** unit tests for reading, writing, size limits, damaged input, each upgrade rule and each setting.
- **Integration:** against the real base exe, save and read back with `config show`. Large files are not
  committed; tests locate them by environment variable and report clearly when skipped.
- **Sample:** the user's sample converts with all 17 artifacts present, four KAPE targets, and `C:` and `D:`. A
  fixture derived from it holds only the extracted settings, after checking for secrets.
- **UI:** GPUI Kit headless tests for open, edit and save, plus screenshots for layout.
- **Early VM run, before UI work:** run the converted sample in a disposable Windows VM, plus one with extra paths
  through `Custom.VeloRepack.ExtraPaths`. A failure here can change the upgrade rules.
- **Final VM run, before calling the first version done:** run a saved collector as
  administrator with a temp folder, a password, an extra path, IIS logs and a second drive. Confirm the zip
  opens with the password and contains the expected files.

## Done when

The user can open their sample, make all five common changes, save, and have the result complete the VM
checklist above.

## Left to the builder

Visual styling, module internals, error wording, the catalog's file format, and the choice of zlib, YAML, HTTP
and signature-checking libraries.
