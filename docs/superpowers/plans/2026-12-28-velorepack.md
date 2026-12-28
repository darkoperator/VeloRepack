# VeloRepack Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Windows desktop app that opens a Velociraptor offline collector, edits its settings, and saves a new collector on a clean v0.77.6 exe.

**Architecture:** `velorepack-core` does everything except drawing: read the settings block, upgrade, edit, save, verify. `velorepack` is a thin GPUI UI over it. `xtask` generates the shipped catalog data at development time.

**Tech Stack:** Rust 1.99 (edition 2024), gpui-kit 1.2.0 (GPUI 0.3.0), serde_json with `preserve_order`, serde_yaml_ng, flate2, memchr, zip, sha2, tempfile, thiserror, ureq, `windows` crate.

**Spec:** `docs/superpowers/specs/2026-12-28-velorepack-design.md`

## Global Constraints

- Base: Velociraptor v0.77.6 windows-amd64. `.gz` SHA-256 `851ea6880337a2a62b76abe43d5ce72bdbbbbf26c421db5c1e4253d70c31b1b6`; unpacked exe SHA-256 `7b7e345f920fdb5cce6929f65be94e581d292d6f9d834d9c65b9cacbad732863`, 76,038,184 bytes.
- Never execute the opened collector. Run only the hash-checked base exe, always with explicit arguments.
- Never modify the opened file. Never overwrite it or the base exe.
- Passwords and cloud credentials never appear in logs, errors, `Debug` output, summaries or files other than the saved collector.
- Damaged input returns an error and never panics. Decompression limit: 10 MB.
- UI: `gpui-kit = { version = "=1.2.0", default-features = false, features = ["gpui-pre", "component", "assets"] }`, with `test-support` only in dev-dependencies. Commit `Cargo.lock`.
- Never enable `gpui-fast`, `driver` or `driver-in-release`. The normal (non-dev) dependency tree must not contain `gpui-fast`.
- `velorepack-core` must not depend on GPUI or gpui-kit.
- No `.exe`, `.gz` or `.msi` in git. Tests needing real files use `VELOREPACK_BASE_EXE`, `VELOREPACK_SAMPLE` and `VELOREPACK_BASE_GZ` (the official `.gz` download), are marked `#[ignore = "needs ..."]`, and run with `--ignored`.
- No new dependency on the user's paths, name or email in code, fixtures or network requests.

## Review Focus

1. A folder typed without a trailing `\` (`D:\Shares\Finance`) matches only the folder entry and collects no files: the user expects its contents, so warn. (Task 4)
2. Quotes, commas, Unicode or leading/trailing spaces in passwords and paths: must survive the save exactly. (Task 7)
3. Drives typed as `e`, `E`, `E:\` or twice: normalise to one `E:`; reject anything else. (Task 4)
4. `%TEMP%` in the output folder: the `Collector` query doesn't visibly expand it there, unlike the temp folder, so reject it with a reason. (Task 4)
5. Opening another collector with unsaved changes: ask before discarding. (Task 11)

## File Structure

```
Cargo.toml                         workspace
crates/velorepack-core/src/
  lib.rs                           module exports, Error
  container.rs                     find/read/write the settings block; PE facts; bundled tools
  config.rs                        CollectorConfig: lossless model over JSON
  catalog.rs                       shipped data: artifacts, triage definition, templates
  settings.rs                      Settings: what the UI edits; read, validate, apply, diff
  upgrade.rs                       old config -> base config, with notes
  base.rs                          download, import, verify, locate the base exe
  save.rs                          save and verify pipeline
crates/velorepack-core/data/       generated: catalog.json, triage.json, templates.json, changed_0745.json
crates/velorepack-core/tests/      real_base.rs (ignored by default), fixtures/sample_0745.json
crates/velorepack-core/examples/convert.rs
crates/velorepack/src/
  main.rs                          window setup
  state.rs                         AppState and all state changes
  view/{mod,quick,artifacts,behaviour,limits,save_dialog,base_setup}.rs
xtask/src/main.rs                  gen-data
docs/vm-checklist.md, README.md
```

---

### Task 1: Workspace and settings block

**Files:** Create `Cargo.toml`, `crates/velorepack-core/{Cargo.toml,src/lib.rs,src/container.rs}`. Tests inline.

**Interfaces — Produces:**
```rust
pub enum Error { /* thiserror; one variant per spec "Errors" row plus Io */ }
pub struct Slot { pub start: usize, pub capacity: usize, pub packed: bool }   // start = byte after the marker line's '\n'
pub fn find_slot(exe: &[u8]) -> Result<Slot, Error>;                           // Error::NotACollector if absent
pub fn read_block(exe: &[u8]) -> Result<Vec<u8>, Error>;                       // decompressed; Error::NotConfigured if unpacked
pub fn compress(plain: &[u8]) -> Vec<u8>;
pub fn write_block(base: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error>;       // Error::TooLarge { used, capacity }
pub enum Arch { Amd64, X86, Arm64, Other(u16) }
pub struct ExeInfo { pub arch: Arch, pub version: Option<(u16, u16, u16)> }
pub fn exe_info(exe: &[u8]) -> Result<ExeInfo, Error>;                         // PE machine field, VS_FIXEDFILEINFO
pub fn bundled_tools(exe: &[u8]) -> Vec<String>;                               // ToolName column of uploads/inventory.csv
```

Marker: literal `###<Begin Embedded Config>` then optional `\r`, then `\n`. If the next byte is `#`, the block is unpacked and capacity is the run of `#`, `\r`, `\n`. Otherwise it is a zlib stream, and capacity is the stream length plus the filler run after it. `write_block` overwrites from `start` and leaves the remaining filler alone, as Velociraptor does.

- [ ] **Step 1: Write failing tests** using `fake_base(filler: usize) -> Vec<u8>`: `b"JUNK"`, the marker line, filler of 63 `#` plus `\n` per line, then `b"\0TAIL"`.

```rust
#[test] fn round_trips()            { let b = fake_base(4096); let o = write_block(&b, b"{\"a\":1}").unwrap();
                                      assert_eq!(read_block(&o).unwrap(), b"{\"a\":1}"); assert_eq!(o.len(), b.len()); }
#[test] fn only_touches_the_slot()  { /* bytes before slot.start and from start+compressed_len onward equal the base */ }
#[test] fn packed_capacity_matches_unpacked() { /* find_slot(&packed).capacity == find_slot(&base).capacity */ }
#[test] fn unpacked_is_not_configured() { assert!(matches!(read_block(&fake_base(4096)), Err(Error::NotConfigured))); }
#[test] fn no_marker()              { assert!(matches!(find_slot(b"MZ nothing"), Err(Error::NotACollector))); }
#[test] fn too_large_reports_sizes(){ /* 100 KB of non-repeating bytes into 4096 -> TooLarge with capacity == 4096 */ }
#[test] fn damaged_stream_errors()  { /* truncate, and separately flip a byte mid-stream -> Err, no panic */ }
#[test] fn decompression_bomb()     { /* 11 MB of zeros compressed into a large slot -> Error::ConfigTooBig */ }
#[test] fn exe_info_rejects_non_pe(){ assert!(exe_info(b"MZ").is_err()); }
#[test] fn finds_bundled_tools()    { /* base + zip holding uploads/inventory.csv with ToolName "WinPmem" -> ["WinPmem"] */ }
#[test] fn plain_exe_has_no_tools() { assert!(bundled_tools(&fake_base(64)).is_empty()); }
```

- [ ] **Step 2:** Run `cargo test -p velorepack-core`. Expected: compile failure, functions missing.
- [ ] **Step 3:** Implement the signatures above.
- [ ] **Step 4:** Run `cargo test -p velorepack-core`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat(core): read and write the embedded settings block`.

### Task 2: Settings model

**Files:** Create `src/config.rs`, `tests/fixtures/sample_0745.json`.

**Interfaces — Produces:**
```rust
#[derive(Clone, PartialEq)] pub struct CollectorConfig { root: serde_json::Value }   // no derived Debug
impl CollectorConfig {
  pub fn parse(bytes: &[u8]) -> Result<Self, Error>;             // JSON, else YAML. Error::NoAutoexec { found: Vec<String> } = top-level key names only
  pub fn to_bytes(&self) -> Vec<u8>;                             // JSON
  pub fn argv(&self) -> Vec<String>;            pub fn set_argv(&mut self, argv: Vec<String>);
  pub fn param(&self, name: &str) -> Option<&Value>;             // Collector parameter default
  pub fn set_param(&mut self, name: &str, default: Value);       // adds it if absent, keeps its other fields
  pub fn param_text(&self, name: &str) -> String;                // numbers and bools as text, missing or null as ""
  pub fn artifacts(&self) -> Vec<String>;       pub fn set_artifacts(&mut self, names: &[String]);
  pub fn artifact_args(&self) -> Map<String, Value>;  pub fn set_artifact_args(&mut self, args: &Map<String, Value>);
  pub fn definition(&self, name: &str) -> Option<&Value>;  pub fn put_definition(&mut self, def: Value);  pub fn remove_definition(&mut self, name: &str);
  pub fn definition_names(&self) -> Vec<String>;
  pub fn collector_query(&self) -> &str;        pub fn set_collector_query(&mut self, q: String);
}
pub fn semantically_equal(intended: &CollectorConfig, readback: &CollectorConfig) -> Result<(), String>;  // Err names the field, never its value
```

`Artifacts`, `Parameters`, `encryption_args` and `target_args` are JSON held inside strings; accept a real JSON value too. `semantically_equal` uses the rules proven in the spike: equal `argv`; the same definitions in the same order; every intended parameter present, with defaults compared as text (null equals empty, booleans lowercase); queries and `export` compared after trimming. Ignore fields Velociraptor adds or drops.

- [ ] **Step 1: Create the fixture** from the user's sample: decompressed settings only. First confirm `encryption_args` and `target_args` values are all empty and it contains no `password`, key or token value. If any is set, blank it.
- [ ] **Step 2: Write failing tests.**

```rust
#[test] fn sample_reads()  { let c = sample(); assert_eq!(c.artifacts().len(), 17); assert_eq!(c.param_text("Format"), "csv");
                             assert_eq!(c.argv(), ["artifacts","collect","Collector","-v","--require_admin"]);
                             assert_eq!(c.artifact_args()["Windows.KapeFiles.Targets"]["ServerTriage"], "Y"); }
#[test] fn unknown_fields_survive() { /* extra keys at root, definition and parameter level still there after set_param + to_bytes + parse */ }
#[test] fn yaml_parses_like_json()  { /* the same config as YAML -> equal artifacts, argv, params */ }
#[test] fn client_config_refused_without_values() { /* "Client:\n  nonce: SECRET1" -> NoAutoexec; its Display has "Client", not "SECRET1" */ }
#[test] fn equality_ignores_number_vs_text()     { /* default 0 vs "0", null vs "" -> Ok */ }
#[test] fn inequality_names_field_not_value()    { /* differing encryption_args -> Err contains "encryption_args", not the password */ }
```

- [ ] **Step 3:** Run them, expect failure. **Step 4:** Implement, run, expect pass. **Step 5:** Commit: `feat(core): lossless collector settings model`.

### Task 3: Shipped data and generator

**Files:** Create `xtask/{Cargo.toml,src/main.rs}`, `.cargo/config.toml` (alias `xtask = "run -p xtask --"`), `src/catalog.rs`, `data/*.json`.

**Interfaces — Produces:**
```rust
pub struct ParamDef { pub name: String, pub kind: String, pub default: String, pub description: String, pub choices: Vec<String> }
pub struct ArtifactDef { pub name: String, pub aliases: Vec<String>, pub description: String, pub params: Vec<ParamDef>, pub tools: Vec<String> }
pub enum Destination { Zip, S3, Gcs, Azure, Smb, Sftp, WebDav }
pub struct Catalog { /* private */ }
impl Catalog {
  pub fn builtin() -> &'static Catalog;                               // include_str! + OnceLock
  pub fn get(&self, name: &str) -> Option<&ArtifactDef>;              // exact name
  pub fn resolve(&self, name: &str) -> Option<&ArtifactDef>;          // name, else alias
  pub fn selectable(&self) -> Vec<&ArtifactDef>;                      // Windows.* and Generic.* client artifacts, Windows.Triage.Targets, sorted
  pub fn triage(&self) -> &Value;   pub fn triage_targets(&self) -> &[String];
  pub fn collector_query(&self, d: Destination) -> String;            // base version
  pub fn fetch_binary_query(&self) -> &str;
  pub fn recognise(&self, query: &str) -> Option<Destination>;        // any known release's template
  pub fn changed_since_0745(&self, name: &str) -> &[String];          // sentences such as "default of X changed from A to B"
}
pub fn extra_paths_definition() -> Value;
```

`cargo xtask gen-data --base <exe> --old-base <0.74.5 exe> --triage <zip>`:
- **catalog.json:** run the base with `query --format json "SELECT name, aliases, type, tools, description, parameters, precondition FROM artifact_definitions()"`. The output is several JSON arrays one after another, so use a streaming deserializer. Keep type `client` only.
- **triage.json:** `name`, `description`, `export`, `parameters`, `sources` from `Windows.Triage.Targets.yaml`, plus the source URL and the zip's SHA-256 kept outside the definition.
- **templates.json:** from `artifacts/definitions/Server/Utils/CreateCollector.yaml` at tags `v0.74 v0.74.2 v0.74.3 v0.74.4 v0.74.5 v0.75 v0.75.1 v0.75.2 v0.75.5 v0.75.6 v0.75.7 v0.76 v0.76.1 v0.76.2 v0.76.4 v0.76.6 v0.76.7 v0.77.1 v0.77.2 v0.77.3 v0.77.4 v0.77.5 v0.77.6`, deduplicated. Composition: Zip = `CommonCollections + StandardCollection`. Others = `<own> + CommonCollections + CloudCollection`, where own is `S3Collection`, `GCSCollection`, `AzureSASURL`, `SMBCollection`, `SFTPCollection` or `WebDAVCollection`. Compare with whitespace collapsed.
- **changed_0745.json:** the same query on an official 0.74.5 exe, resolved through aliases, listing changed defaults and removed choices. Get that exe from Velociraptor's releases page and check its Rapid7 signature. Never use the user's collector for this.

`extra_paths_definition()` is exactly:
```yaml
name: Custom.VeloRepack.ExtraPaths
description: Extra files and folders added with VeloRepack.
parameters:
  - name: Paths
    type: json_array
    default: "[]"
sources:
  - query: |
      LET Globs <= SELECT _value AS Glob FROM foreach(row=Paths)
      SELECT * FROM Artifact.Windows.Search.FileFinder(
         SearchFilesGlobTable=Globs, Upload_File="Y")
```

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn alias_resolves()          { assert_eq!(cat().resolve("Windows.Network.InterfaceAddresses").unwrap().name, "Generic.Network.InterfaceAddresses"); }
#[test] fn kape_is_gone()            { assert!(cat().resolve("Windows.KapeFiles.Targets").is_none()); }
#[test] fn triage_has_sample_targets(){ for t in ["KapeTriage","RemoteAdmin","ServerTriage","WSL","IISLogFiles"] { assert!(cat().triage_targets().iter().any(|x| x == t)); } }
#[test] fn sample_query_recognised() { assert_eq!(cat().recognise(sample().collector_query()), Some(Destination::Zip)); }
#[test] fn edited_query_not_recognised() { /* sample query + "\nSELECT 1 FROM scope()" -> None */ }
#[test] fn every_destination_round_trips() { /* recognise(collector_query(d)) == Some(d) for all seven */ }
```

- [ ] **Step 2:** Run, expect failure. **Step 3:** Write xtask and generate the data. **Step 4:** Implement `catalog.rs`, run, expect pass.
- [ ] **Step 5: Real check** in `tests/real_base.rs`, ignored by default: write `extra_paths_definition()` to a temp folder, create `a.txt` and `sub\b, "ü".txt` in another, and run the base with `artifacts collect Custom.VeloRepack.ExtraPaths --definitions <dir> --args Paths=<json> --output <zip>`. Assert both files are in the zip. This reads only the temp folder. Run `cargo test -p velorepack-core --test real_base -- --ignored`; expected: pass. If the arguments differ, check `artifacts collect --help`. If FileFinder can't be called this way, stop and report, because the design depends on it.
- [ ] **Step 6:** Commit: `feat(core): ship v0.77.6 catalog, triage targets and templates`.

### Task 4: Editable settings

**Files:** Create `src/settings.rs`.

**Interfaces — Consumes:** Tasks 2 and 3. **Produces:**
```rust
#[derive(Clone, PartialEq, Default)] pub struct Secret(String);      // Debug prints "***"; expose(&self) -> &str
#[derive(Clone, PartialEq, Debug)] pub enum Protection { None, Password(Secret), Certificate(String), Unsupported(String) }
#[derive(Clone, PartialEq, Debug)] pub enum FilePolicy { AllFiles, ExcludeSigned, HashOnly }
#[derive(Clone, PartialEq, Debug)] pub struct Triage { pub targets: Vec<String>, pub drives: Vec<String>, pub policy: FilePolicy, pub slow_searches: bool }
#[derive(Clone, PartialEq, Debug)] pub struct Limits { pub filename_template: String, pub format: String, pub level: u32, pub concurrency: u32,
  pub cpu_limit: u32, pub progress_timeout: u32, pub timeout: u32, pub delete_on_exit: bool, pub require_admin: bool, pub verbose: bool, pub prompt: bool }
#[derive(Clone, PartialEq, Debug)] pub struct Settings { pub output_folder: String, pub temp_folder: String, pub protection: Protection,
  pub triage: Option<Triage>, pub extra_paths: Vec<String>, pub artifacts: Vec<String>, pub args: BTreeMap<String, BTreeMap<String, String>>, pub limits: Limits }
impl Settings {
  pub fn read(c: &CollectorConfig, cat: &Catalog) -> Settings;
  pub fn apply(&self, c: &mut CollectorConfig, cat: &Catalog);
  pub fn validate(&self) -> Vec<Problem>;
  pub fn set_iis(&mut self, on: bool, cat: &Catalog);
  pub fn iis(&self) -> IisState;                                     // Off, On, IncludedBy(&'static str)
}
pub struct Problem { pub field: Field, pub blocking: bool, pub text: String }
pub enum Field { Output, Temp, Protection, Drives, ExtraPath(usize), Artifacts, Limits }
pub fn normalise_drive(s: &str) -> Option<String>;  pub fn normalise_extra_path(s: &str) -> String;
pub struct Change { pub label: String, pub detail: String }          // secrets as "set", "changed" or "removed"
pub fn changes(before: &Settings, after: &Settings) -> Vec<Change>;
```

- `args` leaves out `Windows.Triage.Targets` values held in `Triage`, and `Custom.VeloRepack.ExtraPaths`. Other triage parameters stay in `args`. `artifacts` lists `Windows.Triage.Targets` while `triage` is `Some`, and never lists the ExtraPaths artifact.
- `apply` writes the exact values in the spec's "What each setting changes" table, adds or removes the triage and ExtraPaths definitions, and keeps unknown `argv` entries. Read `--tempdir X` and `--tempdir=X`; write the two-element form. `verbose` is `-v`, `prompt` is `--prompt`, `require_admin` is `--require_admin`.
- An existing triage definition in a base-version collector is kept, not replaced.

- [ ] **Step 1: Write failing tests**, starting from an upgraded-shape fixture built in the test module.

```rust
#[test] fn read_then_apply_changes_nothing() { /* semantically_equal(before, after) for the fixture */ }
#[test] fn temp_folder_in_argv()  { /* set E:\Temp -> argv has "--tempdir","E:\\Temp" adjacent; clearing removes both; "--foo" kept */ }
#[test] fn password_applied()     { /* encryption_scheme "Password", encryption_args.password "p\"w, ü " exactly; None clears it */ }
#[test] fn certificate_applied()  { /* scheme "X509", public_key = PEM, password "" */ }
#[test] fn drives_applied()       { /* Devices parses to ["C:","D:","E:"] */ }
#[test] fn drive_forms() { for s in ["e","E","E:","e:\\"] { assert_eq!(normalise_drive(s).as_deref(), Some("E:")); }
                           for s in ["","EE","1:","\\\\srv\\c$"] { assert_eq!(normalise_drive(s), None); } }
#[test] fn iis_states()  { /* ServerTriage -> IncludedBy("ServerTriage"); WebServers likewise; set_iis(true) with triage None creates it with C:, AllFiles, slow on */ }
#[test] fn extra_paths_add_and_remove_artifact() { /* one path -> definition and args present; none -> both gone; existing FileFinder args untouched */ }
#[test] fn folder_forms() { assert_eq!(normalise_extra_path(r"D:\Shares\"), r"D:\Shares\**"); assert_eq!(normalise_extra_path(r"D:\a\*.log"), r"D:\a\*.log"); }
#[test] fn bare_folder_warns()  { /* D:\Shares\Finance -> non-blocking: "If this is a folder, end it with \ to collect its contents."; D:\a.txt -> none */ }
#[test] fn output_folder_rules(){ /* %TEMP%\x -> blocking; relative -> blocking; "" and D:\Out ok */ }
#[test] fn temp_folder_rules()  { /* %SystemDrive%\T ok; relative -> blocking; any value -> the spec's NTFS warning, non-blocking */ }
#[test] fn protection_rules()   { /* empty password, text without "-----BEGIN CERTIFICATE-----", Unsupported("PGP") -> blocking */ }
#[test] fn no_artifacts_blocks(){ /* no artifacts and no extra paths -> blocking */ }
#[test] fn secrets_never_shown(){ /* format!("{:?}", settings) and all changes() text lack "hunter2" */ }
```

- [ ] **Step 2:** Run, expect failure. **Step 3:** Implement. **Step 4:** Run, expect pass. **Step 5:** Commit: `feat(core): editable settings`.

### Task 5: Opening and upgrading

**Files:** Create `src/upgrade.rs`.

**Interfaces — Consumes:** Tasks 1 to 4. **Produces:**
```rust
pub enum Severity { Info, Acknowledge, Block }
pub struct Note { pub id: String, pub severity: Severity, pub text: String }   // id is stable, e.g. "missing-artifact:Foo"
pub struct Opened { pub config: CollectorConfig, pub notes: Vec<Note>, pub info: ExeInfo, pub view_only: Option<String> }
pub fn open_bytes(exe: &[u8], cat: &Catalog) -> Result<Opened, Error>;
pub fn upgrade(old: CollectorConfig, version: Option<(u16,u16,u16)>, cat: &Catalog) -> (CollectorConfig, Vec<Note>);
```

Implement the spec's "Which collectors it opens" and "Upgrade rules" tables. `view_only` holds the reason for newer, 32-bit, ARM64, or `-legacy` file names. The last needs the name, so `open_path(path: &Path, cat: &Catalog)` wraps `open_bytes`. Bundled tools, or an embedded artifact with non-empty `tools`, produce a `Block` note naming them. For a view-only collector, skip the upgrade and show the settings as found.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn sample_upgrade() { /* 17 artifacts; none is Windows.KapeFiles.Targets; Targets == ["KapeTriage","RemoteAdmin","ServerTriage","WSL"];
   Devices ["C:","D:"]; CollectionPolicy "AllFiles"; DropVerySlowRules "N"; InterfaceAddresses renamed; Custom.TSIR.SystemOverview definition unchanged;
   collector_query == base Zip template; no Acknowledge or Block note */ }
#[test] fn kape_device_split()       { /* "C:, E:" -> ["C:","E:"] */ }
#[test] fn vss_carried_over()        { /* VSSAnalysisAge "7" -> VSS_MAX_AGE_DAYS "7" */ }
#[test] fn unknown_kape_target()     { /* "NoSuch":"Y" -> Acknowledge naming NoSuch; "NoSuch":"N" -> nothing */ }
#[test] fn missing_artifact()        { /* Windows.Gone -> Acknowledge, and dropped */ }
#[test] fn missing_parameter()       { /* known artifact, unknown param -> Info, and dropped */ }
#[test] fn pgp_blocks()              { /* encryption_scheme "PGP" -> Protection::Unsupported, validate() blocks */ }
#[test] fn cloud_kept()              { /* S3 template -> base S3 query, target_args identical, notes contain no credential */ }
#[test] fn custom_query_acknowledged(){ /* edited query -> Acknowledge; Zip template used */ }
#[test] fn custom_artifact_calls_removed() { /* text "Artifact.Windows.KapeFiles.Targets(" -> Acknowledge naming both */ }
#[test] fn embedded_shadows_builtin(){ /* embedded Windows.System.Pslist -> Acknowledge, embedded kept */ }
#[test] fn base_version_untouched()  { /* version 0.77.6 -> semantically equal, no conversion notes */ }
#[test] fn upgrade_twice_is_stable() { /* second upgrade at 0.77.6 changes nothing */ }
#[test] fn newer_and_x86_view_only() { /* 0.78.0, X86 and Arm64 -> view_only is Some */ }
#[test] fn general_note_always()     { /* any upgrade has Info mentioning a test run and the standard amd64 build */ }
```

An edited query can't be recognised, so also search it for `upload_s3(`, `upload_gcs(`, `upload_azure(`, `upload_smb(`, `upload_sftp(` and `upload_webdav(`. If one is present, use that destination's template rather than Zip. Add a test for that.

- [ ] **Step 2:** Run, expect failure. **Step 3:** Implement. **Step 4:** Run, expect pass. **Step 5:** Commit: `feat(core): open and upgrade old collectors`.

### Task 6: Base exe

**Files:** Create `src/base.rs`.

**Interfaces — Produces:**
```rust
pub struct Pin { pub url: &'static str, pub gz_sha256: &'static str, pub exe_sha256: &'static str, pub exe_len: u64 }
pub const PIN: Pin;     // Global Constraints values; url = https://github.com/Velocidex/velociraptor/releases/download/v0.77.6/velociraptor-v0.77.6-windows-amd64.exe.gz
pub struct BaseStore { dir: PathBuf }
impl BaseStore {
  pub fn default_location() -> Result<Self, Error>;                  // %LOCALAPPDATA%\VeloRepack\base
  pub fn at(dir: PathBuf) -> Self;
  pub fn ready(&self) -> Result<Option<BaseExe>, Error>;             // rehashes; wrong hash -> Error::BaseTampered
  pub fn import(&self, path: &Path) -> Result<BaseExe, Error>;       // .exe or .exe.gz
  pub fn download(&self, progress: &dyn Fn(u64, Option<u64>), cancel: &AtomicBool) -> Result<BaseExe, Error>;
}
pub struct BaseExe { path: PathBuf }
impl BaseExe { pub fn bytes(&self) -> Result<Vec<u8>, Error>;  pub fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error>; }
```

Check order: `.gz` hash if compressed, then exe hash, then Authenticode through `WinVerifyTrust` with revocation checks off (offline use) and signer organisation `Rapid7 LLC`. Write to a temp file and rename only after every check passes. `show_config` rehashes the exe, runs `config show --embedded_config <collector>`, reads stdout through a pipe, hides the console window, and stops after 60 seconds. Its errors must not include stdout. Use a generic User-Agent.

- [ ] **Step 1: Write failing tests:** `import_rejects_wrong_hash` (store stays empty), `import_rejects_wrong_gz_hash`, `ready_detects_tampering`, `ready_is_none_when_empty`; and ignored `import_real_base`, `show_config_on_unpacked_base_is_error`.
- [ ] **Step 2:** Run, expect failure. **Step 3:** Implement. **Step 4:** Run `cargo test -p velorepack-core`, then with `-- --ignored` and `VELOREPACK_BASE_EXE` set. Expect pass.
- [ ] **Step 5:** Commit: `feat(core): pinned base exe store`.

### Task 7: Saving

**Files:** Create `src/save.rs`; extend `tests/real_base.rs`.

**Interfaces — Consumes:** all earlier tasks. **Produces:**
```rust
pub struct SaveRequest<'a> { pub config: &'a CollectorConfig, pub settings: &'a Settings, pub notes: &'a [Note], pub acknowledged: &'a BTreeSet<String>, pub source: &'a Path, pub dest: &'a Path }
pub struct Saved { pub path: PathBuf, pub sha256: String, pub used: usize, pub capacity: usize }
pub trait Verifier { fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error>; }   // implemented by BaseExe
pub fn estimate(base: &[u8], config: &CollectorConfig, settings: &Settings, cat: &Catalog) -> (usize, usize);
pub fn largest_definitions(config: &CollectorConfig) -> Vec<(String, usize)>;                 // compressed size, descending
pub fn save(base: &[u8], verifier: &dyn Verifier, cat: &Catalog, req: SaveRequest) -> Result<Saved, Error>;
pub fn suggested_name(source: &Path, now: (i32, u8, u8, u8, u8)) -> String;                   // <stem>-<yyyyMMdd-HHmm>.exe
```

Follow the spec's "Saving" steps in order. Compare canonical paths, ignoring case, for the "never overwrite source or base" rule. If `dest` exists, the caller has already confirmed replacement.

- [ ] **Step 1: Write failing tests** with a fake verifier that uses `read_block`.

```rust
#[test] fn saves_and_reports_hash()     { /* output re-reads equal; sha256 matches the file; no temp files left */ }
#[test] fn refuses_source_and_base()    { /* same path in different letter case -> Err; source bytes unchanged */ }
#[test] fn blocked_by_problem_or_note() { /* blocking Problem; Block note; Acknowledge note not in `acknowledged` -> Err, nothing written */ }
#[test] fn failed_verification_cleans_up() { /* verifier returns a different config -> Err; dest absent; folder empty */ }
#[test] fn existing_dest_survives_failure(){ /* dest holds "old"; verifier fails -> still "old" */ }
#[test] fn output_vanishing_is_explained() { /* verifier deletes the file -> Error::OutputRemoved, text mentions antivirus and the path */ }
#[test] fn suggested_names() { assert_eq!(suggested_name(Path::new("Collector-TSIR.exe"), (2026,12,28,9,5)), "Collector-TSIR-20261228-0905.exe"); }
```

- [ ] **Step 2: Add ignored real tests:** `sample_all_five_changes` opens `VELOREPACK_SAMPLE`, sets temp `E:\Temp`, password `p"w, ü `, drives C, D and E, `IISLogFiles`, and extra paths `D:\Shares\Finance\**` and `E:\Logs, old\'x'\*.log`, then saves and asserts the official exe reads back identical values. `sample_unmodified_fits` asserts usage under 75%.
- [ ] **Step 3:** Run, expect failure. **Step 4:** Implement; run both the normal and `--ignored` tests; expect pass.
- [ ] **Step 5:** Commit: `feat(core): verified save`.

### Task 8: Convert example and early VM run

**Files:** Create `examples/convert.rs`, `docs/vm-checklist.md`.

- [ ] **Step 1:** Write `convert <in.exe> <out.exe> [--extra-path P]... [--temp T] [--password-stdin] [--drives C,D,E] [--iis] [--ack-all]`. It prints notes, changes, space used and SHA-256, never secrets.
- [ ] **Step 2:** Run it on the sample. Expected: exit 0, 17 artifacts, about 68% used.
- [ ] **Step 3: Write `docs/vm-checklist.md`.**
  - *Setup:* disposable Windows VM with a snapshot, NTFS second drive, IIS log samples, free space of at least twice its RAM, and administrator rights.
  - *Early run:* the unmodified conversion; then one with extra paths. For each: the zip exists, all 17 artifacts have results, the log has no VQL errors, KAPE files from C: and D: are present, and the extra files are in the zip.
  - *Final run:* temp folder that exists, that is missing, and on exFAT (record where the memory image was written each time); password opens the zip; second drive; IIS standard and custom paths.
- [ ] **Step 4:** Commit: `feat: convert example and VM checklist`.
- [ ] **Step 5: STOP. User gate.** Give the user the two converted collectors and the checklist, and wait for results. Never run a collector on the development machine. If it fails, fix the upgrade rules first. If the user has no VM, ask whether to continue with that risk open, and record the answer in the checklist.

### Task 9: App shell and quick settings

**Files:** Create `crates/velorepack/{Cargo.toml,src/main.rs,src/state.rs,src/view/mod.rs,src/view/quick.rs}`.

**Before coding:** read the published sources of `gpui-kit` 1.2.0 (`README.md`, `TESTING.md`), and the settings recipe in `examples/ai_recipes` of github.com/longbridge/gpui-kit. Take signatures from those versions, not from memory. Confirmed there: `App::prompt_for_paths`, `App::prompt_for_new_path`, `on_drop::<ExternalPaths>`, `InputState::masked`/`set_masked`, `Input::mask_toggle`, the `checkbox`, `select`, `collapsible`, `dialog`, `alert` and `virtual_list` modules, and for tests `#[gpui_kit::test]`, `gpui_kit::test::{TestWindowExt, TestAppContextExt, TestSupportExt}`, `find`, `try_find`, `simulate_path_prompt_response` and `simulate_new_path_selection`.

**Interfaces — Produces:**
```rust
pub enum Screen { Welcome, Loading(String), Editing, BaseSetup }
pub struct Doc { pub path: PathBuf, pub opened: Opened, pub before: Settings, pub now: Settings, pub acknowledged: BTreeSet<String> }
pub struct AppState { pub screen: Screen, pub doc: Option<Doc>, pub error: Option<String>, /* input entities, open sections */ }
impl AppState { pub fn open_result(&mut self, path: PathBuf, r: Result<Opened, Error>);  pub fn dirty(&self) -> bool;  pub fn can_save(&self) -> bool; }
impl Render for AppState { /* composes view/*.rs */ }          // one Entity<AppState> is the window's content view, inside the kit's Root
```

Keep every state change in plain `AppState` methods so it can be tested without a window. Stable element ids for tests: `open`, `output`, `temp`, `protect`, `password`, `password-show`, `drive-C` and so on, `drive-add`, `iis`, `extra-0`, `extra-add`, `extra-remove-0`, `save`.

- [ ] **Step 1: Write failing headless tests:** `welcome_offers_open`; `sample_shows_current_values` (C and D checked, IIS shown as "Included by ServerTriage"); `ticking_drive_changes_settings`; `password_warning_visible` with the text "Anyone holding this collector can recover this password."; `password_masked_until_shown`; `temp_folder_warning_visible`; `bad_file_shows_message` ("This isn't a configured offline collector."); `view_only_disables_controls`.
- [ ] **Step 2:** Run `cargo test -p velorepack`, expect failure. **Step 3:** Implement the quick settings part of the spec's screen. Load files on GPUI's background executor, and show "Downloading from iCloud…" when the file has the recall-on-data-access or offline attribute. **Step 4:** Run, expect pass.
- [ ] **Step 5:** Capture the window in light and dark themes, using GPUI's `capture_screenshot` where it works on Windows and the running app otherwise. Look at the images, and fix clipping or overlap at 1100x760 and 800x600.
- [ ] **Step 6:** Commit: `feat(ui): open a collector and edit quick settings`.

### Task 10: Detail sections

**Files:** Create `src/view/{artifacts,behaviour,limits}.rs`; modify `state.rs`, `view/mod.rs`.

Element ids: `artifacts`, `artifact-search`, `artifact:<name>`, `param:<artifact>:<param>`, `kape`, `kape-search`, `target:<name>`, `policy`, `slow`, `limits`, and one per `Limits` field.

- [ ] **Step 1: Write failing tests:** `search_filters_artifacts`; `selecting_shows_parameters`; `control_matches_type` (bool checkbox, choices select, multichoice checklist, int rejects "abc" with an error, anything else text); `tool_artifacts_disabled_with_reason`; `removing_triage_disables_drives`; `target_checkbox_updates_triage`; `limits_round_trip`; `unlisted_choice_kept` (an unknown current value is shown and saved unchanged).
- [ ] **Step 2:** Run, expect failure. **Step 3:** Implement with the kit's collapsible and virtual list. A parameter left at its default is not written to `args`. **Step 4:** Run, expect pass; repeat the image check.
- [ ] **Step 5:** Commit: `feat(ui): artifacts, KAPE targets, behaviour and limits`.

### Task 11: Saving and base setup

**Files:** Create `src/view/{save_dialog,base_setup}.rs`; modify `state.rs`, `view/mod.rs`.

- [ ] **Step 1: Write failing tests:** `footer_counts_changes_and_space`; `dialog_lists_changes_notes_and_signature_warning`; `save_needs_acknowledgements` (one checkbox per `Acknowledge` note, `save-confirm` disabled until all are ticked); `block_note_disables_save`; `too_large_lists_biggest_definitions`; `password_absent_from_dialog` (no element text contains it); `open_with_unsaved_changes_asks` (Cancel keeps the edits); `base_missing_shows_setup` (Download and Import, naming v0.77.6 and Velociraptor's GitHub as the source); `success_shows_path_and_hash`.
- [ ] **Step 2:** Run, expect failure. **Step 3:** Implement. Recalculate space on a background task, latest result wins. Nothing is downloaded until the user presses Download. **Step 4:** Run, expect pass; repeat the image check.
- [ ] **Step 5:** Commit: `feat(ui): save flow and base setup`.

### Task 11b: Upload destinations

Added 2026-12-28 at the user's request. Spec: "Upload destination".

**Files:** Create core `src/settings/upload.rs`, app `src/view/upload.rs`; modify `settings/{mod,read,apply,validate,changes}.rs`, `state.rs`, `view/mod.rs`, `examples/convert.rs`.

**Interfaces - Produces:**
```rust
pub struct Upload { pub destination: Destination, pub args: BTreeMap<String, String> }   // Settings::upload; Debug prints the destination and field names only
pub struct UploadField { pub name: &'static str, pub label: &'static str, pub required: bool, pub secret: bool, pub multiline: bool, pub boolean: bool }
pub fn upload_fields(d: Destination) -> &'static [UploadField];
// Field gains Upload(&'static str) for problems
```

Element ids: `upload`, `upload:<field>`. The section "Upload destination" sits with the detail sections and shows the destination in its header.

- [ ] **Step 1: Write failing core tests:** `reads_each_destination` (the base query of each of the 7, and an older release's); `unchanged_destination_is_byte_identical` (including unknown fields and non-string values); `switching_uses_the_base_query_and_only_its_fields`; `switching_back_restores_the_original_args`; `required_fields_block`; `field_forms` (sas_url and url need https or http and a host; http warns; server_address is `\\server\share`; endpoint for SFTP is host:port; GCSKey parses as JSON with project_id; privatekey is PEM, and one with a passphrase is refused if it can be recognised; S3 needs key and secret together); `delete_when_done_with_upload_warns`; `upload_without_zip_protection_warns`; `empty_hostkey_warns` (the server's identity isn't checked); `noverifycert_warns`; `secrets_never_in_debug_changes_or_problems`.
- [ ] **Step 2: Write failing UI tests:** `destination_shows_its_fields`; `secret_fields_masked`; `credential_warning_visible`; `view_only_disables_upload`; `destination_in_save_dialog` (its name, never a credential).
- [ ] **Step 3:** Run, expect failure. **Step 4:** Implement. **Step 5:** Extend the ignored real-exe test: one save per destination with awkward characters in every field, each read back identically by the official exe.
- [ ] **Step 6:** `convert` gains `--upload <type>` with `target_args` as JSON on stdin, for the VM test. Never credentials on the command line.
- [ ] **Step 7:** Repeat the image check. Commit: `feat: upload destinations`.
- [ ] **Step 8 (controller):** in the VM run, upload to an SMB share and an SFTP server on test VMs, and to local stand-ins for the others where practical. Record which were tested.

### Task 12: Release build and final check

**Files:** Create `README.md`; modify `crates/velorepack/src/main.rs` (`windows_subsystem = "windows"`, icon, version resource).

- [ ] **Step 1:** Run `cargo tree -p velorepack -e normal` and confirm it has no `gpui-fast`. Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`, then the `--ignored` tests with both variables set. Expected: all clean.
- [ ] **Step 2:** Write the README: what it does, first-run base setup including offline import, the password and signature warnings, supported collectors, and how a developer moves to a newer Velociraptor (`Pin`, `xtask gen-data`, tests, VM checklist).
- [ ] **Step 3:** Run `cargo build --release`. In the real app, open the sample, make all five changes and save. Read the result back with the base exe's `config show --embedded_config`.
- [ ] **Step 4:** Commit: `docs: README and release build`.
- [ ] **Step 5: User gate.** The user completes the final VM run in `docs/vm-checklist.md`. The first version is done only when it passes.
