# VeloRepack

A desktop app that opens a Velociraptor offline collector for Windows, shows its settings, lets you change them, and
saves a new collector onto the official Velociraptor v0.77.6 exe (64-bit Windows). The opened collector is only read:
it is never run and never changed.

The app runs on 64-bit Windows and on Macs with Apple silicon (macOS 12 or newer). On both it handles collectors for
Windows only. The macOS app was tested on a Mac with macOS 26 on 2026-12-29. A collector made on that Mac
with the command-line example, not saved in the app, was byte for byte the same as one made on Windows with the same
changes, and ran to the end on a Windows 10 VM.

**A collector starts collecting as soon as it is run.** Never run one, old or new, on a computer where you don't want
a collection. Read the [warnings](#warnings) before you use a saved collector in a case.

## What you can change

- Output folder and temp folder on the target
- Protection of the zip: none, a password, or a certificate
- Drives, KAPE targets, IIS logs, and extra files and folders
- File policy (all files, skip signed executables, hashes only) and slow searches
- Artifacts and their parameters
- Upload destination: local zip, Amazon S3 or compatible, Google Cloud Storage, Azure, SMB, SFTP, WebDAV
- Output file name, format, compression, CPU limit, timeouts and similar limits

It can't write or edit VQL, add artifacts of your own, or add third-party tools.

## First start

Opening and viewing collectors works at once. Saving needs a copy of the official Velociraptor exe, and the app asks
for it on the first start:

- **Download** gets `velociraptor-v0.77.6-windows-amd64.exe.gz` (about 29 MB) from Velociraptor's releases on GitHub.
  Nothing is downloaded until you press the button, and this is the app's only use of the network.
- **Import** takes the same file, packed or unpacked, from disk. Use it on a computer without internet access. Use it
  also if your network sets its proxy with a script or automatically (PAC, WPAD), or if the proxy asks for a sign-in:
  the download only knows a proxy address entered in Windows or in an environment variable such as `HTTPS_PROXY`. On a
  Mac it knows only the environment variable, not the proxy in System Settings.

A Mac needs a second file, `velociraptor-v0.77.6-darwin-arm64.gz` (about 26 MB): the same release for macOS, with which
the app checks each new collector. The download gets both. To import, choose one file after the other.

Either way, the app accepts only the exact published files, by their SHA-256. Windows also checks Rapid7's signature.
The app keeps them in `%LOCALAPPDATA%\VeloRepack\base`, on a Mac in `~/Library/Application Support/VeloRepack/base`,
and checks them again before each save.

## Which collectors it opens

| Collector | Result |
|---|---|
| Windows amd64, 0.74.0 to 0.77.6 | Can be changed and saved |
| Windows amd64, older or of unknown version | The same, with more notes to confirm |
| Newer than 0.77.6 | View only, as saving would be a downgrade |
| 32-bit, ARM64, or legacy build (`-legacy` in the file name) | View only. The new collector would be the standard amd64 build, which may not run on the same computers |
| With third-party tools packed in | Can't be saved, because the tools would be lost |

The app can't recognise a legacy build whose file was renamed. Collectors for other systems and generic collectors
are not supported.

## What the upgrade changes

Every save goes onto v0.77.6. For an older collector the app adjusts the settings and lists what it did as upgrade
notes. You have to tick the serious ones before saving. The main changes:

- `Windows.KapeFiles.Targets` no longer exists. `Windows.Triage.Targets` replaces it, with the same drives and
  targets. As before, it collects all matching files and runs slow searches.
- Artifacts that were renamed are still collected. Artifacts, targets and parameters that no longer exist are
  removed, each with a note.
- PGP protection is no longer offered. Choose another protection before you save.
- The collector's main query is replaced with that of v0.77.6. Custom steps in it are lost, after you confirm it.
- Custom artifacts inside the collector are copied unchanged. They may call something that v0.77.6 doesn't have.

The app compares names and parameters, not the queries inside built-in artifacts, which can behave differently in the
new version.

## Saving

"Save new collector" first shows your changes, all warnings, the upgrade notes and where the results go. Then you
choose the file.
The app never replaces the opened collector or the official exe, and asks before it replaces any other file. It reads
the new file back, itself and with the official exe, and gives it its name only if both find the intended settings.
At the end it shows the path and the SHA-256.

## Warnings

**Passwords and credentials in the collector are not secret.** Anyone who has the collector can recover the zip
password and the upload credentials. Use a certificate instead of a password: the collector then holds only the public
part. For uploads, use an account that can only upload, ideally one that expires.

**A certificate needs an RSA key of at least 2048 bits.** Velociraptor makes up a password for each zip and stores it
encrypted for the certificate. With any other kind of key, or a certificate it can't read, that fails and nobody can
ever open the zip, so the app refuses such a certificate, also one that an opened collector brought along. An expired
one works. Keep the private key: without it the results are lost. The
[VM checklist](docs/vm-checklist.md#run-8-certificate-collector-c) has the command that opens such a zip.

**Extra paths**

- They can't reach a network path (`\\server\share`), nor one that starts with `\\?\` or `\\.\`: Velociraptor finds
  nothing there, without an error. The app refuses them. Output folder and SMB upload are not affected.
- `[ ]` and `{ }` are pattern characters, even if they are part of a real name. For a folder `[Finance]`, enter
  `D:\?Finance?\**`. The app warns, also about a list such as `{Finance,Legal}`, but not about a list of extensions
  such as `*.{evtx,log}`.
- "Hashes only" applies to the KAPE targets and the IIS logs. Extra paths are collected in any case.

**Test each new collector** on a computer where a collection is wanted, before you rely on it.

**The signature breaks.** Repacking breaks Rapid7's signature on the exe. Antivirus or application control may warn
about the collector or block it. How antivirus treats these collectors has not been tested.

**Temp folder.** If the folder doesn't exist on the target, or isn't on an NTFS drive, Velociraptor uses the system
temp folder, normally on `C:`, without a warning. This was seen in tests with a missing folder and with exFAT. With a
memory image that can write as much as the target's RAM to that drive.

**Check the memory image.** On a Hyper-V machine with dynamic memory, `PhysicalMemory.dd` was empty although the
collection reported success. The official exe did the same without VeloRepack. Always check the size of that file.

**The KAPE definition differs from upstream.** The embedded `Windows.Triage.Targets` lacks one line of the published
version, `WHERE Size > 0`. Windows can list a file as empty while a program is writing it, such as an active log, and
that line silently skipped such files. Without it, truly empty files are collected too. If a v0.77.6 collector brings
its own definition, that one is kept, with a note if it has the line.

**Uploads**

- The zip is written to the target first, so it needs the space there.
- After a failed upload the zip stays on the target. After a successful one it stays too, unless "Delete the output
  when done" is on.
- **"Delete the output when done" deletes the zip and the log even if the upload failed.** With "Local zip" it deletes
  the only copy of the results. The app warns in both cases but lets you save.
- A folder on an SMB share must already exist.
- **SMB: after a failed upload the collector hangs** and has to be stopped by hand. The zip on the target is complete by
  then. The official exe does the same.
- SMB: enter the user name alone, without `DOMAIN\`. It means an account of the server or of the server's domain.
- Without a host key, an SFTP upload doesn't check that it reaches the right server. With one, it has to be the key that
  the server shows Velociraptor: ECDSA if the server has one, then RSA, then Ed25519.
- **Azure: when an upload fails, Velociraptor writes the whole SAS URL, with its signature, to the console and to the
  log file.** Treat both as secret until the URL has expired.
- The app checks the form of the fields, not whether they work.

Destinations tested with a real upload from a saved collector:

| Destination | Real upload |
|---|---|
| Amazon S3 or compatible | against a stand-in server only, 2026-12-28 |
| Google Cloud Storage | not tested |
| Azure | against a stand-in server only, 2026-12-28 |
| SMB share | yes, 2026-12-28, Windows 10 share on the same computer, with `.\user` |
| SFTP | yes, 2026-12-28, OpenSSH server on Windows 10 |
| WebDAV | against a stand-in server only, 2026-12-28 |

The stand-in shows that the collector sends the files completely. It says nothing about the real service, its
permissions or https.

**What stays behind**

- Velociraptor writes its command line, with the path of the exe, to the Windows Application event log each time it
  starts. That happens on the target, and on your computer when VeloRepack has the official exe check a new collector.
- If a save is killed (for example by a power cut, or by Quit in the Dock menu), two files can remain in the
  destination folder. Both can hold passwords and credentials.
  `velorepack-unfinished-*.partial` is the unfinished new collector: don't use it.
  `velorepack-unfinished-*.previous` is the file that was being replaced, and **it can be the only copy left**.
  Before you delete either:
  1. Check that the file you were saving to exists and is the one you want.
  2. If it isn't there, rename `.previous` back to that name. If it is there but you want the old one, move it away
     first.
  3. Only then delete what is left over.
- Velociraptor can leave an empty `velo_tmp_0` folder in the temp folder, on the target and on your computer.
- Unticking a custom artifact stops it from being collected, but its definition stays in the collector.

**"Headers Error" in 7-Zip.** 7-Zip can report this on the outer zip of a password-protected collection. In the test
where it did, every file inside passed 7-Zip's own check.

**On a Mac**

- Quit in the Dock menu, logging out and shutting down don't ask about unsaved changes. Cmd-Q and closing the window
  do. The edits are lost, never the opened collector. During a save, files with passwords can remain, and one of them
  can be the only copy of the file being replaced: see "What stays behind" above.
- A new collector can be read only by you, as it can hold passwords. Disks with exFAT or FAT, such as most USB sticks,
  and many network shares can't do that: whoever can use the disk can read the collector.
- The window for choosing a file is a separate one. If you click VeloRepack's own window meanwhile, it can end up behind
  that and the buttons stay grey. Move VeloRepack's window aside to find it.
- macOS doesn't tell whether another program is using the file that you replace. The app only notices if it changes.
- On a disk that can't rename without replacing, such as some network shares, a file that another program creates under
  the same name in the instant of saving could be lost.

## Licence

VeloRepack is free software under the [GNU Affero General Public License](LICENSE), version 3 or later, like
Velociraptor, whose artifact definitions and queries it contains. It comes without any warranty. It is not a product of
Rapid7.

[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) lists the work of others in the exe. Both texts are also inside the
exe, under "About".

**If you give the exe to someone, they must be able to get the source code of that version**, for example through access
to this repository or as a zip next to the exe. A saved collector is a copy of the official Velociraptor exe with other
settings, so Velociraptor's licence applies when you pass one on.

## For developers

You need Rust through rustup (`rust-toolchain.toml` pins the version). On 64-bit Windows you also need the Visual Studio
C++ build tools with a Windows SDK; for a Mac see [below](#macos).

```powershell
cargo run -p velorepack                # debug build, with a console for messages
cargo build --release -p velorepack    # target\release\velorepack.exe
```

The release exe needs no Visual C++ redistributable and contains no paths of the computer that built it.
`crates/velorepack/resources/icon.ps1` draws the icon.

### macOS

You need a Mac with Apple silicon and Apple's Command Line Tools (`xcode-select --install`), but not Xcode.

```sh
cargo xtask bundle-mac                 # target/release/VeloRepack.app
```

Move the app to Applications if you like. It has no signature of a registered developer, so macOS opens it without
questions only on the Mac that built it. On another Mac, open it once, then allow it under System Settings, Privacy &
Security, "Open Anyway".

### Tests

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Tests that need real files are ignored by default. No exe goes into git; the tests find the files through these
variables, which must hold full paths:

| Variable | File |
|---|---|
| `VELOREPACK_BASE_EXE` | the official v0.77.6 Windows amd64 exe |
| `VELOREPACK_READER` | on a Mac only: the official v0.77.6 darwin arm64 file, unpacked |
| `VELOREPACK_BASE_GZ` | the same release as downloaded, `.exe.gz` |
| `VELOREPACK_SAMPLE` | a working collector. Some tests expect the original one: version 0.74.5 with 17 artifacts |
| `VELOREPACK_INTENDED` | the settings of a collector as JSON, as they were given to `config repack` |
| `VELOREPACK_READBACK` | what `config show --embedded_config` prints for that collector |

```powershell
cargo test --workspace -- --ignored
```

This also downloads the release once; add `--skip downloads_the_real_release` to stay offline. One test needs Windows' own
`ssh-keygen`. No test runs a collector: they only read them, and run the official exe with explicit arguments.

### Third-party notices

After any change to the dependencies, and when the embedded data comes from other releases, generate the notices again
and commit them. This needs `cargo install cargo-about` (made with 0.9.3) and the internet:

```powershell
cargo about generate --locked -m crates/velorepack/Cargo.toml -c about.toml about.hbs -o THIRD-PARTY-NOTICES.txt
```

It stops at a licence that `about.toml` doesn't accept. Check that a new one is compatible with the AGPL before you add
it. A test fails if `cargo about` found no text for a crate and put in one with `<year>` in place of
the copyright line: add the crate to `about.toml`, like the others there, or name its authors in
`about.hbs` and the crate in the test. What isn't a
crate (Velociraptor, KapeFiles, Yara rules, the icons, the Rust and Microsoft runtimes) is in `about.hbs`.

### Moving to a newer Velociraptor

1. Change the release in `crates/velorepack-core/src/base/mod.rs`: `PIN` and `MAC_READER` (address, file
   name, hashes and sizes). Take the hashes of the `.gz` files from the release page.
2. In `xtask/src/main.rs`, change `BASE_SHA256` and `BASE_TAG`, and add the new releases to `TAGS`.
3. Regenerate the data, then read the diff of `crates/velorepack-core/data`:

   ```powershell
   cargo xtask gen-data --base <new exe> --old-base <0.74.5 exe> --triage <Velociraptor_Triage zip>
   ```

   It gets the main queries of each release from GitHub. It stops if the triage definition no longer has exactly one
   `WHERE Size > 0` line where it expects it.
4. Update the releases and years in `about.hbs`, and generate the notices again.
5. Search for the old version number: tests, error texts and this file name it.
6. Run all tests, the ignored ones too.
7. Go through [docs/vm-checklist.md](docs/vm-checklist.md) in a disposable VM. Tests alone don't show that a collector
   collects.

### Layout

| Path | Content |
|---|---|
| `crates/velorepack-core` | everything except drawing: reading, upgrading, editing and saving collectors, and the official exe |
| `crates/velorepack-core/data` | generated data: artifact catalog, triage definition, main queries |
| `crates/velorepack-core/examples/convert.rs` | command line tool that makes the collectors for the VM test |
| `crates/velorepack` | the app: state in `state`, screens in `view` |
| `xtask` | `gen-data` and `bundle-mac` |
| `docs` | design, plan and VM checklist |
