# VeloRepack

Change the settings of a Velociraptor offline collector for Windows without a Velociraptor server. VeloRepack opens the
collector, shows its settings, and saves a new collector onto the official Velociraptor v0.77.6 exe (64-bit Windows).
The opened collector is only read: it is never run and never changed.

**A collector starts collecting as soon as it is run.** Never run one, old or new, on a computer where you don't want
a collection.

## Install

VeloRepack runs on 64-bit Windows and on Macs with Apple silicon (macOS 12 or newer). On both it handles collectors for
Windows only. Download it from the [releases](https://github.com/darkoperator/VeloRepack/releases).

**Mac:** open `VeloRepack-<version>-macos-arm64.dmg` and drag VeloRepack to Applications. It is signed and notarised by
Apple.

**Windows:** unpack `VeloRepack-<version>-windows-x64.zip` and run `velorepack.exe`. There is nothing to install. The exe
isn't signed, so Windows may show "Windows protected your PC": choose **More info**, then **Run anyway**.

To check a download, compare its SHA-256 with the `SHA256SUMS` file of the release: `shasum -a 256 <file>` on a Mac,
`Get-FileHash <file>` in PowerShell.

## Quick start

1. Start VeloRepack. On the first start, press **Download** to get the official Velociraptor files, or **Import…** them.
2. Press **Open…** and choose the collector, or drop it on the window.
3. Change the settings.
4. Press **Save new collector…**, read the review, tick the notes that ask for it, and press **Choose where to save…**.
5. Test the new collector on a computer where a collection is wanted, before you rely on it.

The [guide](docs/GUIDE.md) explains each step. **Read its [warnings](docs/GUIDE.md#warnings) before you use a saved
collector in a case.** The most important ones:

- Anyone who has the collector can recover the zip password and the upload credentials in it. Protect the zip with a
  certificate instead.
- Repacking breaks Rapid7's signature on the exe, so antivirus may warn about the collector or block it.
- Always check the size of `PhysicalMemory.dd`. On a Hyper-V machine with dynamic memory it can be empty.

## What you can change

- Output folder and temp folder on the target
- Protection of the zip: none, a password, or a certificate
- Drives, KAPE targets, IIS logs, and extra files and folders
- File policy (all files, skip signed executables, hashes only) and slow searches
- Artifacts and their parameters
- Upload destination: local zip, Amazon S3 or compatible, Google Cloud Storage, Azure, SMB, SFTP, WebDAV
- Output file name, format, compression, CPU limit, timeouts and similar limits

It can't write or edit VQL, add artifacts of your own, or add third-party tools.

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

## What has been tested

The macOS app was tested on macOS 26. A collector made on that Mac with the command-line example, not saved in the app,
was byte for byte the same as one made on Windows with the same changes, and ran to the end on a Windows 10 VM. How
antivirus treats these collectors has not been tested. The [VM checklist](docs/vm-checklist.md) has all results.

## Licence

VeloRepack is free software under the [GNU Affero General Public License](LICENSE), version 3 or later, like
Velociraptor, whose artifact definitions and queries it contains. It comes without any warranty. It is not a product of
Rapid7.

[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) lists the work of others in the exe. Both texts are also inside the
exe, under "About".

**If you give the exe to someone, they must be able to get the source code of that version**, for example through access
to this repository or as a zip next to the exe. A saved collector is a copy of the official Velociraptor exe with other
settings, so Velociraptor's licence applies when you pass one on.

To build VeloRepack yourself, see the [developer notes](docs/DEVELOPING.md).
