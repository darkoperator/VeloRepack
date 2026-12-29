# VM test checklist

This test proves that a collector converted by VeloRepack really collects.

**Never run a collector on a machine where a collection isn't wanted.** A collector starts as soon
as it is run. It copies files, images memory and writes a large zip. Run these only inside the
disposable VM, never on the computer that made them, and do not double-click them there "to see
what happens".

The results hold a memory image and other sensitive data from the VM. Use a VM with no real data or
accounts, and revert or delete it afterwards.

## Set up the VM once

1. A disposable Windows VM (64-bit). Note its RAM: `________`
2. Three virtual disks:
   - `C:` system, NTFS
   - `D:` data, NTFS
   - `E:` temp, NTFS for now. It is reformatted as exFAT in run 5.
3. Free space of at least **twice the RAM** on `C:` and on `E:`.
4. 7-Zip installed. An administrator account and a standard (non-administrator) account.
5. Disconnect the VM from the network once it is set up.
6. In an administrator PowerShell, create the test files. Each holds its own path, so you can tell
   them apart in the results:

   ```powershell
   $files = 'C:\VeloTest\single.txt',
            'C:\VeloTest\folder\sub\nested.txt',
            'C:\VeloTest\other\unlisted.txt',
            'D:\VeloTest\folder\sub\nested-d.txt',
            'D:\VeloTest\rclone.conf',
            'C:\inetpub\logs\LogFiles\W3SVC1\u_ex_c.log',
            'D:\inetpub\logs\LogFiles\W3SVC1\u_ex_d.log',
            'D:\IISLogs\W3SVC2\u_ex_custom.log'
   foreach ($f in $files) {
       New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null
       Set-Content -LiteralPath $f -Value "marker $f"
   }
   New-Item -ItemType Directory -Force C:\Run | Out-Null
   ```

7. Record the antivirus state, then take a **snapshot**.

   ```powershell
   Get-MpComputerStatus | Select-Object AMServiceEnabled, RealTimeProtectionEnabled,
       IsTamperProtected, AntivirusSignatureVersion
   ```

| Antivirus item | Result |
|---|---|
| Product and version | |
| Real-time protection on or off | |
| Tamper protection on or off | |
| Signature version | |
| Exclusions added for this test, if any | |

## The collectors

You should have been given these. To make them again, run in the VeloRepack folder, on the
development machine. This only writes files; nothing is collected. `<original.exe>` is your old
collector and `<base.exe>` the official Velociraptor v0.77.6 Windows amd64 exe.

```powershell
# A: unmodified conversion
cargo run -p velorepack-core --example convert -- <original.exe> A.exe --base <base.exe>

# B: extra paths
cargo run -p velorepack-core --example convert -- <original.exe> B.exe --base <base.exe> `
    --extra-path C:\VeloTest\single.txt --extra-path C:\VeloTest\folder\ `
    --extra-path D:\VeloTest\folder\ --extra-path 'D:\IISLogs\W3SVC2\*.log'

# F: final (needs PowerShell 7.1 or newer). Type a test password of plain letters and digits when asked.
Read-Host 'Zip password' -MaskInput | cargo run -p velorepack-core --example convert -- `
    <original.exe> F.exe --base <base.exe> --password-stdin --temp E:\VeloTemp `
    --extra-path C:\VeloTest\single.txt --extra-path D:\VeloTest\folder\ `
    --extra-path 'D:\IISLogs\W3SVC2\*.log' --drives C,D,E --iis --untick Windows.System.Pslist
```

For the upload runs, make a collector for each destination that you can test. They take no memory image, so
that a run is shorter. The arguments go through standard input, so that no credential is on a command line. Use a
throwaway account; the password here is plain letters and digits again.

```powershell
# U-smb. For SFTP use --upload sftp and the arguments below; the names for the others are in
# `convert`'s error message if one is wrong.
$zip = Read-Host 'Zip password' -MaskInput
$arguments = @{
    server_address = '\\server\share\folder'   # the folder must exist
    username       = 'uploader'
    password       = Read-Host 'Share password' -MaskInput
} | ConvertTo-Json -Compress
$zip, $arguments | cargo run -p velorepack-core --example convert -- `
    <original.exe> U-smb.exe --base <base.exe> --password-stdin --upload smb `
    --extra-path C:\VeloTest\single.txt --untick Windows.Memory.Acquisition

# The arguments for SFTP. The host key is the type and the key from the server's .pub file, without
# the comment. The private key has no passphrase.
$arguments = @{
    endpoint   = 'server:22'
    user       = 'uploader'
    path       = '/uploads'
    privatekey = Get-Content -Raw <private key file>
    hostkey    = 'ecdsa-sha2-nistp256 AAAA...'   # the ECDSA key if the server has one
} | ConvertTo-Json -Compress
```

For the certificate run, make a key and a certificate for this test only (PowerShell 7.3 or newer), then the collector.
`decrypt.yaml` holds the private key, so keep it out of the VM until the collection has ended, and delete it afterwards:

```powershell
$rsa = [Security.Cryptography.RSA]::Create(3072)
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=VeloRepack VM test', $rsa, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$certificate = $request.CreateSelfSigned([DateTimeOffset]::Now, [DateTimeOffset]::Now.AddYears(1))
Set-Content zip.pem $certificate.ExportCertificatePem()

# What Velociraptor needs to open the zip. It insists on the other entries but doesn't use them here.
$key = $rsa.ExportRSAPrivateKeyPem() -split "`r?`n" | ForEach-Object { "    $_" }
Set-Content decrypt.yaml (@'
API: {}
GUI: {gw_certificate: unused, gw_private_key: unused}
Datastore: {implementation: Test}
Frontend:
  hostname: unused
  certificate: unused
  private_key: |
'@, $key)

# C: certificate
cargo run -p velorepack-core --example convert -- <original.exe> C.exe --base <base.exe> `
    --certificate zip.pem --extra-path C:\VeloTest\single.txt --untick Windows.Memory.Acquisition
```

Make two more in the same way, to see the failures: `U-smb-bad.exe` with a wrong share password, and
`U-sftp-badhost.exe` with a valid host key of the same type that belongs to another server (for example the
public key of a key pair made with `ssh-keygen` for this).

Keep what each command printed: the list of artifacts and the SHA-256. When F is made, `--iis`
may print that a selected KAPE target (such as ServerTriage) already includes the IIS logs; the
IIS logs are then collected through that target.

## How to do a run

Each run uses one collector:

| Run | Collector |
|---|---|
| 1 and 6 | `A.exe` |
| 2 | `B.exe` |
| 3, 4 and 5 | `F.exe` |
| 7 | the `U-` collectors |
| 8 | `C.exe` |
| 9 | `M.exe` |

1. Revert to the snapshot.
2. Copy the run's collector to `C:\Run`.
3. In an **administrator** PowerShell (except in run 6), name it, then check that the hash shown is
   the SHA-256 that was printed when it was made (letter case does not matter):

   ```powershell
   Set-Location C:\Run
   $collector = 'A.exe'   # this run's collector, from the table above
   (Get-FileHash ".\$collector").Hash
   ```

   Only if it matches, run it:

   ```powershell
   & ".\$collector" 2>&1 | Tee-Object run.log
   ```

4. Wait until it ends. The zip appears in `C:\Run`.
5. Copy the zip and `run.log` out of the VM, or check them inside it, **before** reverting.

In the zip, `results` holds the rows each artifact returned, `uploads` holds the copied files
(drive letters may be written as `C%3A`), and there is a collection log. An artifact with nothing
to report may have an empty result or none; the log then has to show that it ran. If the zip holds
only another zip, open that one.

"No VQL errors" means: search `run.log` and the log in the zip for `error`, `VQL`, `not found`,
`unknown` and `denied`. Copy any such line into the result column, even if it looks harmless.
Locked or protected system files can be normal; a missing artifact, plugin or parameter is not.

## Early runs

### Run 1: unmodified conversion (collector A)

| Check | Result |
|---|---|
| The collector runs to the end. How long, and how big is the zip? | |
| The zip exists and opens | |
| Each of the 17 artifacts listed when A was made has results | |
| No VQL errors in the log | |
| KAPE files from `C:` are in `uploads` (for example `$MFT`, registry hives, event logs) | |
| KAPE files from `D:` are in `uploads` (`$MFT` of `D:`, and `VeloTest\rclone.conf`) | |
| Standard IIS logs from `C:` and `D:` are there (`u_ex_c.log`, `u_ex_d.log`). The ServerTriage KAPE target already includes them. | |
| `single.txt`, `nested.txt`, `u_ex_custom.log` are **not** there (nobody asked for them yet) | |
| A memory image is in the zip | |
| Antivirus warnings or quarantined files (`Get-MpThreatDetection`) | |

### Run 2: extra paths (collector B)

| Check | Result |
|---|---|
| The zip exists and opens | |
| All 17 artifacts have results, plus `Custom.VeloRepack.ExtraPaths` | |
| No VQL errors in the log | |
| KAPE files from both `C:` and `D:` are present | |
| From `C:`: `single.txt` and `folder\sub\nested.txt` are in the zip | |
| From `D:`, in the same collection: `folder\sub\nested-d.txt` and `u_ex_custom.log` are in the zip | |
| Their contents match the files on the VM | |
| `C:\VeloTest\other\unlisted.txt` is **not** in the zip | |

## Final runs (collector F)

F has a password, the temp folder `E:\VeloTemp`, extra paths, IIS logs, drives `C:`, `D:` and `E:`,
and `Windows.System.Pslist` unticked.

While each of runs 3, 4 and 5 is imaging memory, repeat this in a second administrator window to see
where the image is being written. Velociraptor may use a `velo_tmp_N` subfolder.

```powershell
Get-ChildItem E:\, $env:TEMP, C:\Windows\Temp -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object Length -gt 500MB | Select-Object FullName, Length
```

### Run 3: temp folder exists

Before running: `New-Item -ItemType Directory E:\VeloTemp`

Also hold a log open for writing, as IIS does, to see that such a file is collected. Run this in a second
administrator window and leave it open until the collection has ended:

```powershell
$path = 'C:\inetpub\logs\LogFiles\W3SVC1\u_ex_open.log'
$held = [IO.File]::Open($path, 'CreateNew', 'Write', 'ReadWrite')
$line = [Text.Encoding]::ASCII.GetBytes("marker held open`r`n")
1..2000 | ForEach-Object { $held.Write($line, 0, $line.Length) }
$held.Flush($true)
(Get-ChildItem (Split-Path $path) -Filter u_ex_open.log).Length   # as the folder lists it: 0 makes this a real test
# After the collection: $held.Dispose()
```

| Check | Result |
|---|---|
| Where the memory image was written while running (full path) | |
| Temp warnings in the log | |
| The zip does not open without the password | |
| The zip opens with the password | |
| `single.txt` (`C:`) and `nested-d.txt` (`D:`) are in the zip | |
| Standard IIS logs are there (`u_ex_c.log`, `u_ex_d.log`) | |
| The custom IIS log is there (`u_ex_custom.log`) | |
| Size that the folder listed for the log held open (0 expected) | |
| The log held open is there (`u_ex_open.log`), with all 36,000 bytes | |
| KAPE files from `C:`, `D:` **and** `E:` are present (for `E:`, at least `$MFT`) | |
| `Windows.System.Pslist` has **no** result in the zip and no mention as collected in the log | |
| Every other artifact listed when F was made has results | |
| No VQL errors in the log | |
| The password does not appear in `run.log` or the log in the zip | |
| Large temp files left behind afterwards | |

### Run 4: temp folder missing

Do **not** create `E:\VeloTemp`.

| Check | Result |
|---|---|
| Where the memory image was written (full path) | |
| Warning in the log about the temp folder | |
| The collection still ends and the zip opens with the password | |

### Run 5: temp folder on exFAT

Format `E:` as exFAT, then `New-Item -ItemType Directory E:\VeloTemp`.

| Check | Result |
|---|---|
| Where the memory image was written (full path) | |
| Warning in the log about the temp folder | |
| The collection still ends and the zip opens with the password | |
| What the log says about KAPE files on `E:` (exFAT has no `$MFT`) | |

## Run 6: without administrator rights (collector A)

Sign in as the standard user and run the collector from a normal PowerShell.

| Check | Result |
|---|---|
| What happens (message, administrator prompt, or it runs) | |
| Is a zip made? If so, how big, and what is missing compared with run 1? | |

## Run 7: uploads (collectors U)

The VM needs to reach the test server, and nothing else: use an internal network. Before each run, empty
the destination folder. The uploaded files are named after the output file name; characters other than
letters, digits and `-` become `_`.

Copy this table for each destination:

| Check, with the right credentials | Result |
|---|---|
| Destination and server software | |
| The zip arrives at the destination | |
| It has the same SHA-256 as the zip left in `C:\Run`, opens with the password and holds `single.txt` | |
| The log arrives next to it (`.log`) | |
| The zip is still in `C:\Run` afterwards | |
| `run.log` says "Collection Complete!" and has no VQL errors | |
| No credential appears in `run.log`, the uploaded log or the log in the zip | |

With `U-smb-bad.exe` the collector doesn't end by itself: after a failed SMB upload, Velociraptor hangs on the next one.
Once `run.log` shows the `upload_smb` error, stop it with Ctrl+C.

| Check, wrong password (`U-smb-bad.exe`) | Result |
|---|---|
| Nothing arrives at the destination | |
| What `run.log` gives as the reason | |
| The zip is still in `C:\Run` and opens with the password | |

| Check, wrong host key (`U-sftp-badhost.exe`) | Result |
|---|---|
| Nothing arrives at the destination | |
| What `run.log` gives as the reason (it should be the host key) | |
| The zip is still in `C:\Run` and opens with the password | |

Then enter each destination in the table of the [guide](GUIDE.md#warnings), with the date and the server software.

## Run 8: certificate (collector C)

Open the zip with the official exe, `<base.exe>`. It needs **full paths** for both files:

```powershell
& <base.exe> --config decrypt.yaml decrypt C:\full\path\Collection.zip C:\full\path\decrypted.zip
```

With a key of your own, `private_key` in `decrypt.yaml` must be the unencrypted RSA key that starts with
`-----BEGIN RSA PRIVATE KEY-----`, indented as above. `openssl rsa -in key.pem -traditional -out rsa.key` turns other
forms into this one (OpenSSL 1.1 has no `-traditional` and does it anyway). If the certificate is the one of a
Velociraptor server, use that server's own config file instead.

| Check | Result |
|---|---|
| The zip holds only `metadata.json` and `data.zip`, and `data.zip` doesn't open without a password | |
| `run.log` has no `pk_encrypt` error, and `EncryptedPass` in `metadata.json` is not empty | |
| The command above ends without an error and writes `decrypted.zip` | |
| `decrypted.zip` opens without a password and holds `single.txt` with the right content | |
| All artifacts listed when C was made have results | |

## Run 9: saved on a Mac (collector M)

On the Mac, open `<original.exe>` in VeloRepack, add the extra paths of collector B, and save as `M.exe`. Copy it to
the Windows computer that has `B.exe` and compare their settings with the official exe. This runs neither of them, and
shows no setting, as they can hold passwords:

```powershell
$settings = foreach ($name in 'B', 'M') {
    $shown = & <base.exe> config show --embedded_config "$PWD\$name.exe" 2>$null
    if ($LASTEXITCODE -or -not $shown) { throw "$name.exe can't be read" }
    $shown -join "`n"
}
if ($settings[0] -ceq $settings[1]) { 'The same settings' } else { 'DIFFERENT settings' }
```

| Check | Result |
|---|---|
| The SHA-256 of `M.exe` on Windows is the one that the app showed on the Mac | |
| The commands above print "The same settings" | |
| All checks of run 2 pass with `M.exe` | |

## Outcome

| Item | Result |
|---|---|
| Date and tester's verdict: pass or fail | |
| Failures to fix | |
| Antivirus detections during any run | |
| If no VM was available: was the decision to continue with this risk open? | |

## Results of the early runs, 2026-12-28

Windows 10 Enterprise 22H2 VM. Defender real-time protection was already off, so nothing here shows how
antivirus treats a collector. Differences from the steps above: the VM stayed on an internal network,
results were cleared between runs instead of reverting, and run 4 used a copy of F whose temp folder
never existed. Runs 2 to 5 were made with fixed memory (see below). These collectors were built before the fix for
files in use; the final runs below have it.

| Run | Result |
|---|---|
| 1 (A) | 187 s. All 17 artifacts have results, KAPE files and IIS logs from `C:` and `D:`, no VQL errors. **Memory image empty. Files in use skipped.** |
| 2 (B) | Pass, 199 s. All 18 artifacts, every extra path from `C:` and `D:`, `unlisted.txt` absent, 4.4 GB memory image. |
| 3 (F) | Pass, 212 s. Password needed and not in the logs, image written under `E:\VeloTemp`, only empty folders left there, `$MFT` from `C:`, `D:` and `E:`, `Windows.System.Pslist` not collected. 7-Zip warns "Headers Error" on the outer zip; all 5,099 files inside pass its test. |
| 4 (missing temp folder) | Finished, 236 s, password works. The image went to the user's temp folder on `C:`, with no warning in the log. |
| 5 (exFAT) | The log shows the exFAT folder being rejected and `C:` used, with no warning. The end of the run was **not** seen, because the remote session was lost. |
| 6 (standard user) | Stops with "Velociraptor requires administrator level access". No zip. |

**Memory image empty.** With Hyper-V dynamic memory, `PhysicalMemory.dd` had 0 bytes while the collection
reported success. The original 0.74.5 collector and the official 0.77.6 exe did the same. With fixed memory
the official exe captured everything. The log line to look for is `winpmem: The program issued a command but
the command length is incorrect`. The likely cause is a limit on the number of memory ranges.

**Files in use skipped.** The upstream `Windows.Triage.Targets` ignores files listed with 0 bytes, which is how
Windows can list a file that is being written. A 30,000-byte log held open was skipped, and collected once that
filter was removed. VeloRepack now embeds the definition without it. Extra paths were not affected.

## Results of the final runs, 2026-12-28

The same VM, with 4 GB of fixed memory and Defender real-time protection still off, so **antivirus remains untested**.
Results were cleared between runs instead of reverting. In runs 3, 5 and 7 the collectors were made at commit `dbf01f5`,
in run 8 at `8b9a262`; the changes between the two only refuse or flag settings.

| Run | Result |
|---|---|
| 3 (F) | Pass, 211 s. All 17 artifacts, 4.4 GB memory image written under `E:\VeloTemp`, extra paths, IIS logs, `$MFT` from `C:`, `D:` and `E:`. **A log held open for writing, listed as 0 bytes, was collected in full (30,000 bytes).** 7-Zip tested both the outer and the inner zip without an error. |
| 5 (exFAT) | Pass, ran to the end in 223 s. `C:` was used for temp files with no warning. No `$MFT` from `E:`, because exFAT has none. |
| 7 (uploads) | See below. |
| 8 (certificate) | Pass. `data.zip` doesn't open without the key. After `decrypt` with the official exe, `single.txt` and a 30 MB file were identical to the originals. Made with three artifacts only. |

The upload collectors took two extra paths, one of them a 30 MB file, and two or three quick artifacts.

| Destination | Server | Result |
|---|---|---|
| SMB, `.\user` | Windows 10 share on the same VM | Pass: zip and log arrive, same SHA-256 |
| SMB, plain name of a local account | the same, VM joined to a domain | Refused: Windows looked for the account in the domain. `COMPUTER\user` was refused as well |
| SMB, wrong password | the same | Nothing arrives, the zip stays, **the collector hangs** |
| SFTP, ECDSA host key | OpenSSH server on the same VM | Pass: zip and log arrive, same SHA-256 |
| SFTP, the server's Ed25519 host key | the same | Refused, because the server presented its ECDSA key |
| SFTP, host key of another server | the same | Nothing arrives, the zip stays, the collector ends |
| S3 | stand-in on `127.0.0.1`, http | Pass: multipart upload, same SHA-256 |
| Azure | stand-in on `127.0.0.1`, http | Pass: block upload, same SHA-256. When an earlier version of the stand-in failed, the SAS URL was in the log |
| WebDAV | stand-in on `127.0.0.1`, http | Pass: zip and log arrive, same SHA-256 |
| Google Cloud Storage | none | Not tested: Velociraptor only sends to Google |

Apart from the SAS URL, no password or credential was found in `run.log` or in the uploaded logs. An SMB share on another
computer and the real cloud services have not been tried.

## Results of run 9, 2026-12-29

Made at commit `3446515`. `M.exe` was made on a Mac (macOS 26, Apple silicon) with the `convert` example, **not saved in
the app**, so the SHA-256 that the app shows was not compared. The VM was the same Windows 10 one, without a network and
with Defender real-time protection off.

| Check | Result |
|---|---|
| Same as on Windows | Pass. `convert` on Windows made a byte-identical file from the same changes. The same goes for a pair with the settings of F. |
| All checks of run 2 | Pass with 4 GB of fixed memory, 190 s. All 18 artifacts, every extra path from `C:` and `D:` with the right content, `unlisted.txt` absent, KAPE files and `$MFT` from both drives, 4.4 GB memory image. |
| The same with dynamic memory | 204 s. The same, but the memory image was empty, as in the early runs. |

Windows' own zip reader (.NET `ZipFile`) stops at 4 GB in the memory image, without an error. `velociraptor unzip` gets
all of it.
