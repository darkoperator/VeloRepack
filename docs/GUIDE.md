# Using VeloRepack

This guide takes you from an existing offline collector to a new one with your settings, and to its results. To install
the app, see the [README](../README.md#install).

1. [Set up Velociraptor](#1-set-up-velociraptor)
2. [Open a collector](#2-open-a-collector)
3. [Change the settings](#3-change-the-settings)
4. [Save the new collector](#4-save-the-new-collector)
5. [Test and run it](#5-test-and-run-it)
6. [Open the results](#6-open-the-results)
7. [Warnings](#warnings)

**A collector starts collecting as soon as it is run.** Never double-click one, old or new, on a computer where you
don't want a collection.

## 1. Set up Velociraptor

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

**Not now** skips this step. A line at the bottom of the window then offers **Set up…**.

## 2. Open a collector

Press **Open…** and choose the collector's `.exe` file, or drop it on the window. The app only reads it.

The top of the window shows its name and the versions, such as `v0.74.5 → v0.77.6`: the collector's own, and the one
that it is saved onto. If the app can only show a collector, it says why above the settings, and saving stays off.

### What the upgrade changes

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

## 3. Change the settings

Nothing is written until you save. The bottom line counts your changes and upgrade notes, and shows how much of the space
for settings is used. A problem is shown next to the setting it belongs to; errors have to be corrected before you save.

### At the top

| Setting | What to enter |
|---|---|
| Output folder | The folder on the target for the zip. Empty: the folder that the collector is run from |
| Temp folder | A folder that already exists on the target, on an NTFS drive with free space for the target's RAM. Empty: the system temp folder |
| Protect zip | **None**, **Password**, or **Certificate (recommended)**. For a certificate press **Choose PEM file…** |
| Drives | The drives to search. To add one, type its letter and press **+** |
| IIS logs | The web server logs in their standard locations. If a KAPE target already includes them, the app names it |
| Extra paths | Files and folders of your own. Press **Add path** for each |

Examples of extra paths:

| Path | Collects |
|---|---|
| `C:\Apps\app.config` | one file |
| `D:\Logs\*.log` | the `.log` files in this folder |
| `D:\Logs\` | the folder with everything below it. The app saves it as `D:\Logs\**` |

### Sections below

Click a section to open it.

- **Artifacts**: what is collected. Search for a name, tick or untick it, and change its parameters. To leave out the
  memory image, untick `Windows.Memory.Acquisition`. Artifacts that need tools from outside can't be added.
- **KAPE targets**: which groups of files `Windows.Triage.Targets` collects.
- **Collection behaviour**: the file policy (**All files**, **Skip signed executables** or **Hashes only**), and whether to
  include the slow targets that search whole drives.
- **Limits and format**: file name, format and compression of the output, CPU limit, timeouts, and options such as
  **Require administrator**.
- **Upload destination**: **Local zip** leaves the results on the target. The others send them to S3, Google Cloud
  Storage, Azure, an SMB share, SFTP or WebDAV. Read the [warnings about uploads](#warnings) first.

## 4. Save the new collector

1. Press **Save new collector…**. If the button is grey, the line next to it or above it says why.
2. Read the review: your changes, where the results go, the warnings and the upgrade notes. Tick the notes that need your
   confirmation.
3. Press **Choose where to save…**. The suggested name is that of the opened collector with the date and time.
4. If the file exists, the app asks before it replaces it. It never replaces the opened collector or the official exe.
5. Wait for **Saved**. The app has then read the new file back, itself and with the official Velociraptor, and both found
   the intended settings.
6. Press **Copy** next to the SHA-256 and keep it with your case notes.

If saving fails, the message says why and names any file that was left behind. Your changes are still in the window.

## 5. Test and run it

First run the new collector on a test computer with a similar setup, ideally a virtual machine:

1. Copy the collector there and compare its hash with the one you kept: `(Get-FileHash .\<collector>.exe).Hash`.
2. Run it in an administrator PowerShell: `.\<collector>.exe`.
3. Wait until it ends. The zip is in the output folder, or in the folder that you ran it from.
4. Check that the zip opens, that the files you need are under `uploads`, that `results` has the artifacts you ticked, and
   that `PhysicalMemory.dd` is as large as you expect.

Then use the same file, with the same hash, on the target.

## 6. Open the results

The zip holds `results` with the rows of each artifact, `uploads` with the copied files, and a log. A drive letter can be
written as `C%3A`.

**With a password**, open it with 7-Zip. If the zip holds only another zip, open that one too.

**With a memory image over 4 GB**, some programs cut the image off without an error. Windows' own zip reader in .NET did
so in our test. The official exe extracts all of it, here the image alone:

```powershell
.\velociraptor-v0.77.6-windows-amd64.exe unzip C:\full\path\Collection.zip "uploads/auto/PhysicalMemory.dd" --dump_dir C:\full\path\out
```

**With a certificate**, you need the private key that belongs to it. It has to be an unencrypted RSA key that starts with
`-----BEGIN RSA PRIVATE KEY-----`. This turns other forms into that one:

```sh
openssl rsa -in key.pem -traditional -out rsa.key
```

Put the key into a file `decrypt.yaml`, with four spaces before each of its lines:

```yaml
API: {}
GUI: {gw_certificate: unused, gw_private_key: unused}
Datastore: {implementation: Test}
Frontend:
  hostname: unused
  certificate: unused
  private_key: |
    -----BEGIN RSA PRIVATE KEY-----
    ...
    -----END RSA PRIVATE KEY-----
```

Then decrypt the zip. The command needs full paths for both files:

```powershell
.\velociraptor-v0.77.6-windows-amd64.exe --config decrypt.yaml decrypt C:\full\path\Collection.zip C:\full\path\decrypted.zip
```

If the certificate is the one of a Velociraptor server, use that server's own config file instead. Delete `decrypt.yaml`
and `rsa.key` when you are done.

## Warnings

**Passwords and credentials in the collector are not secret.** Anyone who has the collector can recover the zip
password and the upload credentials. Use a certificate instead of a password: the collector then holds only the public
part. For uploads, use an account that can only upload, ideally one that expires.

**A certificate needs an RSA key of at least 2048 bits.** Velociraptor makes up a password for each zip and stores it
encrypted for the certificate. With any other kind of key, or a certificate it can't read, that fails and nobody can
ever open the zip, so the app refuses such a certificate, also one that an opened collector brought along. An expired
one works. Keep the private key: without it the results are lost. The
[Open the results](#6-open-the-results) has the command that opens such a zip.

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
