# Developer notes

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

This app has no signature of a registered developer, so macOS opens it without questions only on the Mac that built it.
For others, make a [release](#releases).

### Releases

The version is in `crates/velorepack/Cargo.toml` and `crates/velorepack-core/Cargo.toml`. The tag is `v` plus that version.
Write what is new in `docs/releases/v<version>.md`, commit, and build both packages from that commit.

**Mac.** This needs Xcode, a "Developer ID Application" certificate in the keychain, and a login that
`xcrun notarytool store-credentials` saved there. It sends the app to Apple for notarising. Keep the Mac unlocked meanwhile.

```sh
APPLE_SIGNING_IDENTITY="Developer ID Application: ..." APPLE_NOTARY_PROFILE=<name> cargo xtask release-mac
```

It writes the disk image and `SHA256SUMS-macos-arm64.txt` to `target/release/dist`.

**Windows.** The exe is not signed.

```powershell
$name = 'VeloRepack-<version>-windows-x64.zip'
cargo build --release --locked -p velorepack
New-Item -ItemType Directory -Force target\release\dist | Out-Null
Compress-Archive target\release\velorepack.exe, LICENSE, THIRD-PARTY-NOTICES.txt "target\release\dist\$name"
$hash = (Get-FileHash "target\release\dist\$name").Hash.ToLower()
Set-Content target\release\dist\SHA256SUMS-windows-x64.txt "$hash  $name"
```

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
5. Search for the old version number: tests, error texts and the docs name it.
6. Run all tests, the ignored ones too.
7. Go through [vm-checklist.md](vm-checklist.md) in a disposable VM. Tests alone don't show that a collector
   collects.

### Layout

| Path | Content |
|---|---|
| `crates/velorepack-core` | everything except drawing: reading, upgrading, editing and saving collectors, and the official exe |
| `crates/velorepack-core/data` | generated data: artifact catalog, triage definition, main queries |
| `crates/velorepack-core/examples/convert.rs` | command line tool that makes the collectors for the VM test |
| `crates/velorepack` | the app: state in `state`, screens in `view` |
| `xtask` | `gen-data`, `bundle-mac` and `release-mac` |
| `docs` | design, plan and VM checklist |
