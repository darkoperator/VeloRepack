//! `cargo xtask gen-data` writes the JSON that `velorepack-core` compiles in (see its
//! `catalog` module). It runs only exes whose hash is pinned here, and only with `query`.
//!
//! `cargo xtask bundle-mac` and `release-mac` build the app for macOS (see `bundle`).

mod bundle;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "usage: cargo xtask gen-data --base <v0.77.6 exe> --old-base <0.74.5 exe> --triage <zip>\n       \
     cargo xtask bundle-mac\n       \
     cargo xtask release-mac";

/// velociraptor-v0.77.6-windows-amd64.exe
const BASE_SHA256: &str = "7b7e345f920fdb5cce6929f65be94e581d292d6f9d834d9c65b9cacbad732863";
/// velociraptor-v0.74.5-windows-amd64.exe
const OLD_BASE_SHA256: &str = "f39d1164fba6a6aeb9759f98bcb6424a96cd6b06833d66714e1be3fc249cd544";

const QUERY: &str = "SELECT name, aliases, type, tools, description, parameters, precondition \
                     FROM artifact_definitions()";

const TRIAGE_URL: &str = "https://triage.velocidex.com/artifacts/Velociraptor_Triage_v0.1.zip";
const TRIAGE_FILE: &str = "Windows.Triage.Targets.yaml";
const SIZE_FILTER: &str = "WHERE Size > 0";
/// How the shipped definition differs from upstream's, recorded with it.
const TRIAGE_CHANGE: &str = "The line `WHERE Size > 0` was removed from the query of the source \
                             Uploads. Windows can list a file as empty while a program is writing \
                             it, and such files were matched but not collected.";
/// Most bytes accepted from the zip entry once decompressed (10 MB).
const MAX_DEFINITION: u64 = 10 * 1024 * 1024;
/// What Velociraptor needs to run the definition.
const TRIAGE_KEPT: [&str; 5] = ["name", "description", "export", "parameters", "sources"];
/// Documentation and how the GUI shows results.
const TRIAGE_DROPPED: [&str; 2] = ["reference", "column_types"];

const BASE_TAG: &str = "v0.77.6";
const TAGS: [&str; 23] = [
    "v0.74", "v0.74.2", "v0.74.3", "v0.74.4", "v0.74.5", "v0.75", "v0.75.1", "v0.75.2", "v0.75.5",
    "v0.75.6", "v0.75.7", "v0.76", "v0.76.1", "v0.76.2", "v0.76.4", "v0.76.6", "v0.76.7",
    "v0.77.1", "v0.77.2", "v0.77.3", "v0.77.4", "v0.77.5", BASE_TAG,
];
/// `Destination` variant and the hidden parameter that holds its upload function.
const CLOUD: [(&str, &str); 6] = [
    ("S3", "S3Collection"),
    ("Gcs", "GCSCollection"),
    ("Azure", "AzureSASURL"),
    ("Smb", "SMBCollection"),
    ("Sftp", "SFTPCollection"),
    ("WebDav", "WebDAVCollection"),
];

fn main() -> std::process::ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<()> {
    if args == ["bundle-mac"] {
        return bundle::run();
    }
    if args == ["release-mac"] {
        return bundle::release();
    }
    let [base, old_base, triage_zip] = parse_args(&args).ok_or(USAGE)?;

    let new = artifacts(&base, BASE_SHA256)?;
    let old = artifacts(&old_base, OLD_BASE_SHA256)?;
    let catalog = catalog(&new);
    let changed = changed(&old, &new);
    let triage = triage(&triage_zip)?;
    let templates = templates()?;

    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/velorepack-core/data");
    fs::create_dir_all(&data)?;
    let lines: Vec<String> = catalog.iter().map(Value::to_string).collect();
    for (file, text) in [
        ("catalog.json", format!("[\n{}\n]", lines.join(",\n"))),
        ("changed_0745.json", serde_json::to_string_pretty(&changed)?),
        ("triage.json", triage.to_string()),
        ("templates.json", serde_json::to_string_pretty(&templates)?),
    ] {
        fs::write(data.join(file), text + "\n")?;
        println!("{file}: {} bytes", fs::metadata(data.join(file))?.len());
    }
    Ok(())
}

/// The three paths, in the order base, old base, triage zip.
fn parse_args(args: &[String]) -> Option<[PathBuf; 3]> {
    let (command, rest) = args.split_first()?;
    if command != "gen-data" || rest.len() != 6 {
        return None;
    }
    let value = |flag: &str| {
        let pair = rest.chunks(2).find(|pair| pair[0] == flag)?;
        Some(PathBuf::from(&pair[1]))
    };
    Some([value("--base")?, value("--old-base")?, value("--triage")?])
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Every artifact definition built into the exe, which must have the pinned hash.
fn artifacts(exe: &Path, pinned: &str) -> Result<Vec<Value>> {
    // Made absolute so that a bare file name is never looked up on PATH instead.
    let exe = std::path::absolute(exe)?;
    let found = sha256(&fs::read(&exe)?);
    if found != pinned {
        return Err(format!("{}: SHA-256 is {found}, not {pinned}", exe.display()).into());
    }
    let output = Command::new(&exe)
        .args(["query", "--format", "json", QUERY])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("query failed ({}): {stderr}", output.status).into());
    }
    let rows = parse_rows(&output.stdout)?;
    if rows.len() < 100 {
        return Err(format!("query returned only {} artifacts", rows.len()).into());
    }
    Ok(rows)
}

/// `query --format json` prints one array after another.
fn parse_rows(output: &[u8]) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    for batch in serde_json::Deserializer::from_slice(output).into_iter::<Vec<Value>>() {
        rows.extend(batch?);
    }
    Ok(rows)
}

fn items<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map_or(&[], Vec::as_slice)
}

fn string(value: &Value, key: &str) -> String {
    text(&value[key])
}

/// Anything that isn't a string is written as JSON, so nothing is lost.
fn text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The client artifacts by name. Velociraptor also lists each alias as a copy that names
/// itself in `aliases`; those copies are left out.
fn clients(rows: &[Value]) -> BTreeMap<String, &Value> {
    let lists = |row: &Value, name: &str| items(row, "aliases").iter().any(|a| a == name);
    let aliased: BTreeSet<String> = rows
        .iter()
        .filter(|row| !lists(row, &string(row, "name")))
        .flat_map(|row| items(row, "aliases").iter().map(text))
        .collect();
    rows.iter()
        .filter(|row| string(row, "type").eq_ignore_ascii_case("client"))
        .map(|row| (string(row, "name"), row))
        .filter(|(name, row)| !(lists(row, name) && aliased.contains(name)))
        .collect()
}

/// Adds `value` unless it is empty.
fn put(map: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    let value = value.into();
    let empty = value.as_str() == Some("") || value.as_array().is_some_and(Vec::is_empty);
    if !empty {
        map.insert(key.into(), value);
    }
}

fn catalog(rows: &[Value]) -> Vec<Value> {
    let param = |param: &Value| {
        let mut out = Map::new();
        put(&mut out, "name", string(param, "name"));
        put(&mut out, "kind", string(param, "type"));
        put(&mut out, "default", string(param, "default"));
        put(&mut out, "description", string(param, "description"));
        let choices: Vec<String> = items(param, "choices").iter().map(text).collect();
        put(&mut out, "choices", choices);
        Value::Object(out)
    };
    clients(rows)
        .into_iter()
        .map(|(name, row)| {
            let mut out = Map::new();
            put(&mut out, "name", name);
            let aliases: Vec<String> = items(row, "aliases").iter().map(text).collect();
            put(&mut out, "aliases", aliases);
            put(&mut out, "description", string(row, "description"));
            let params: Vec<Value> = items(row, "parameters").iter().map(param).collect();
            put(&mut out, "params", params);
            let tools: Vec<String> = items(row, "tools")
                .iter()
                .map(|tool| string(tool, "name"))
                .collect();
            put(&mut out, "tools", tools);
            Value::Object(out)
        })
        .collect()
}

/// A default as it reads in a sentence, or `None` if it is too long to quote.
fn quoted(value: &str) -> Option<&str> {
    match value {
        "" => Some("(empty)"),
        v if v.len() <= 80 && !v.contains('\n') => Some(v),
        _ => None,
    }
}

/// What differs in the artifacts both versions have, by the new version's name.
fn changed(old: &[Value], new: &[Value]) -> BTreeMap<String, Vec<String>> {
    let new = clients(new);
    let mut changed: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, was) in clients(old) {
        let now = new.get_key_value(&name).or_else(|| {
            new.iter()
                .find(|(_, row)| items(row, "aliases").iter().any(|a| *a == *name))
        });
        let Some((name, now)) = now else { continue };
        let mut sentences = Vec::new();
        for was in items(was, "parameters") {
            let param = string(was, "name");
            let Some(now) = items(now, "parameters")
                .iter()
                .find(|p| string(p, "name") == param)
            else {
                continue;
            };
            let (from, to) = (string(was, "default"), string(now, "default"));
            if from != to {
                sentences.push(match (quoted(&from), quoted(&to)) {
                    (Some(from), Some(to)) => {
                        format!("default of {param} changed from {from} to {to}")
                    }
                    _ => format!("default of {param} changed"),
                });
            }
            for choice in items(was, "choices") {
                if !items(now, "choices").contains(choice) {
                    sentences.push(format!("choice {} of {param} was removed", text(choice)));
                }
            }
        }
        if !sentences.is_empty() {
            let known = changed.entry(name.clone()).or_default();
            sentences.retain(|s| !known.contains(s));
            known.extend(sentences);
        }
    }
    changed
}

fn triage(zip: &Path) -> Result<Value> {
    let bytes = fs::read(zip)?;
    let mut definition = triage_definition(&read_definition(&bytes)?)?;
    remove_size_filter(&mut definition)?;
    Ok(json!({
        "source_url": TRIAGE_URL,
        "zip_sha256": sha256(&bytes),
        "changed_from_upstream": TRIAGE_CHANGE,
        "definition": definition,
    }))
}

/// The YAML of the triage definition inside the zip.
fn read_definition(zip: &[u8]) -> Result<String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip))?;
    let mut yaml = Vec::new();
    // One byte over the limit is enough to know, whatever size the archive declares.
    archive
        .by_name(TRIAGE_FILE)?
        .take(MAX_DEFINITION + 1)
        .read_to_end(&mut yaml)?;
    if yaml.len() as u64 > MAX_DEFINITION {
        return Err(format!("{TRIAGE_FILE} is over the 10 MB limit").into());
    }
    Ok(String::from_utf8(yaml)?)
}

fn triage_definition(yaml: &str) -> Result<Value> {
    let mut all: Map<String, Value> = serde_yaml_ng::from_str(yaml)?;
    if let Some(key) = all
        .keys()
        .find(|k| !TRIAGE_KEPT.contains(&k.as_str()) && !TRIAGE_DROPPED.contains(&k.as_str()))
    {
        return Err(format!("{TRIAGE_FILE} has a new field, {key}: keep it or drop it?").into());
    }
    let mut definition = Map::new();
    for key in TRIAGE_KEPT {
        let value = all
            .remove(key)
            .ok_or_else(|| format!("{TRIAGE_FILE} has no {key}"))?;
        definition.insert(key.into(), value);
    }
    // Velociraptor's fields are text; YAML reads an unquoted number or boolean as one.
    let params = definition["parameters"]
        .as_array_mut()
        .ok_or("parameters is not a list")?;
    for param in params.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(default) = param.get_mut("default") {
            *default = text(default).into();
        }
        if let Some(Value::Array(choices)) = param.get_mut("choices") {
            for choice in choices {
                *choice = text(choice).into();
            }
        }
    }
    Ok(definition.into())
}

/// Removes the line of the `Uploads` source that skips files listed as empty; see `TRIAGE_CHANGE`.
fn remove_size_filter(definition: &mut Value) -> Result<()> {
    let query = definition["sources"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .find(|source| source["name"] == "Uploads")
        .and_then(|source| source.get_mut("query"))
        .ok_or_else(|| format!("{TRIAGE_FILE} has no Uploads query"))?;
    let old = text(query);
    let (filters, kept): (Vec<&str>, Vec<&str>) = old
        .split_inclusive('\n')
        .partition(|line| line.trim() == SIZE_FILTER);
    if filters.len() != 1 {
        return Err(format!(
            "{TRIAGE_FILE} has the line {SIZE_FILTER} {} times in Uploads, not once",
            filters.len()
        )
        .into());
    }
    *query = kept.concat().into();
    Ok(())
}

struct Template {
    destination: &'static str,
    tags: Vec<&'static str>,
    query: String,
}

/// The `Collector` queries every release can produce, without repeats.
fn templates() -> Result<Value> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .user_agent("velorepack-xtask")
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .into();
    let mut templates: Vec<Template> = Vec::new();
    let mut fetch_binary = String::new();
    for tag in TAGS {
        let url = format!(
            "https://raw.githubusercontent.com/Velocidex/velociraptor/{tag}/\
             artifacts/definitions/Server/Utils/CreateCollector.yaml"
        );
        let yaml = agent
            .get(&url)
            .call()
            .and_then(|mut r| r.body_mut().read_to_string())
            .map_err(|e| format!("no template for tag {tag}: {e} ({url})"))?;
        let artifact: Value = serde_yaml_ng::from_str(&yaml)?;
        for (destination, query) in compose(&artifact).map_err(|e| format!("tag {tag}: {e}"))? {
            let collapsed = collapse(&query);
            match templates
                .iter_mut()
                .find(|t| t.destination == destination && collapse(&t.query) == collapsed)
            {
                Some(known) => {
                    known.tags.push(tag);
                    if tag == BASE_TAG {
                        known.query = query;
                    }
                }
                None => templates.push(Template {
                    destination,
                    tags: vec![tag],
                    query,
                }),
            }
        }
        if tag == BASE_TAG {
            fetch_binary = hidden(&artifact, "FetchBinaryOverride")
                .ok_or("the base has no FetchBinaryOverride")?
                .into();
        }
    }
    let in_base: BTreeSet<&str> = templates
        .iter()
        .filter(|t| t.tags.contains(&BASE_TAG))
        .map(|t| t.destination)
        .collect();
    if in_base.len() != CLOUD.len() + 1 {
        return Err(format!("{BASE_TAG} only has templates for {in_base:?}").into());
    }
    let templates: Vec<Value> = templates
        .into_iter()
        .map(|t| json!({"destination": t.destination, "tags": t.tags, "query": t.query}))
        .collect();
    Ok(json!({
        "base_tag": BASE_TAG,
        "fetch_binary": fetch_binary,
        "templates": templates,
    }))
}

fn collapse(query: &str) -> String {
    query.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The default of a parameter of `Server.Utils.CreateCollector`.
fn hidden<'a>(artifact: &'a Value, name: &str) -> Option<&'a str> {
    items(artifact, "parameters")
        .iter()
        .find(|p| p["name"] == name)?["default"]
        .as_str()
}

/// The queries one release builds, after checking that its own source query joins the parts
/// the same way.
fn compose(artifact: &Value) -> Result<Vec<(&'static str, String)>> {
    let part = |name: &str| hidden(artifact, name).ok_or_else(|| format!("no {name}"));
    let common = part("CommonCollections")?;
    let mut queries = vec![("Zip", format!("{common}{}", part("StandardCollection")?))];
    let mut joins = BTreeSet::from(["CommonCollections + StandardCollection".to_string()]);
    for (destination, own) in CLOUD {
        let Some(upload) = hidden(artifact, own) else {
            continue;
        };
        queries.push((
            destination,
            format!("{upload}{common}{}", part("CloudCollection")?),
        ));
        joins.insert(format!("{own} + CommonCollections + CloudCollection"));
    }
    let found: BTreeSet<String> = items(artifact, "sources")
        .iter()
        .filter_map(|source| source["query"].as_str())
        .flat_map(str::lines)
        .filter_map(|line| line.split_once(" AS Value")?.0.split_once("SELECT "))
        .map(|(_, joined)| joined.trim().to_string())
        .filter(|joined| joined != "\"\"")
        .collect();
    if found != joins {
        return Err(format!("the query joins {found:?}, expected {joins:?}").into());
    }
    Ok(queries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(name: &str, aliases: &[&str], params: Value) -> Value {
        json!({"name": name, "aliases": aliases, "type": "client", "parameters": params})
    }

    #[test]
    fn rows_come_from_consecutive_arrays() {
        let rows = parse_rows(b"[\n{\"name\":\"A\"}\n][{\"name\":\"B\"}]\n").unwrap();
        assert_eq!(rows.len(), 2);
        assert!(parse_rows(b"[1][").is_err());
    }

    #[test]
    fn alias_copies_are_left_out() {
        let rows = [
            client("Generic.New", &["Windows.Old"], json!([])),
            client("Windows.Old", &["Windows.Old"], json!([])),
            client("Lonely.Self", &["Lonely.Self"], json!([])),
            json!({"name": "Server.A", "type": "server"}),
        ];
        let names: Vec<String> = clients(&rows).into_keys().collect();
        assert_eq!(names, ["Generic.New", "Lonely.Self"]);
    }

    #[test]
    fn changes_name_defaults_and_removed_choices() {
        let param = |name: &str, default: &str, choices: &[&str]| json!({"name": name, "default": default, "choices": choices});
        let old = [client(
            "Windows.Old",
            &[],
            json!([
                param("A", "", &[]),
                param("B", "x", &["x", "y"]),
                param("Long", "a\nb", &[]),
                param("Gone", "1", &[]),
            ]),
        )];
        let new = [client(
            "Generic.New",
            &["Windows.Old"],
            json!([
                param("A", "2", &[]),
                param("B", "x", &["x"]),
                param("Long", "c", &[]),
            ]),
        )];
        assert_eq!(
            changed(&old, &new)["Generic.New"],
            [
                "default of A changed from (empty) to 2",
                "choice y of B was removed",
                "default of Long changed",
            ]
        );
    }

    /// A zip whose definition is `len` bytes of comment.
    fn zipped(len: usize) -> Vec<u8> {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(TRIAGE_FILE, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&vec![b'#'; len]).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn a_definition_of_exactly_the_limit_is_read() {
        let zip = zipped(10 * 1024 * 1024);
        assert_eq!(read_definition(&zip).unwrap().len(), 10 * 1024 * 1024);
    }

    #[test]
    fn a_definition_over_the_limit_is_refused() {
        let zip = zipped(10 * 1024 * 1024 + 1);
        // It is small on disk: only decompressing it shows the size.
        assert!(zip.len() < 100_000, "{}", zip.len());
        let err = read_definition(&zip).unwrap_err().to_string();
        assert!(err.contains("10 MB"), "{err}");
    }

    #[test]
    fn triage_defaults_become_text_and_new_fields_stop_the_run() {
        let yaml = "name: N\ndescription: d\nexport: e\nsources: []\nreference: [r]\n\
                    parameters:\n- {name: P, default: 0}\n- {name: Q, choices: [true, Y]}\n";
        let definition = triage_definition(yaml).unwrap();
        assert_eq!(definition["parameters"][0]["default"], "0");
        assert_eq!(definition["parameters"][1]["choices"], json!(["true", "Y"]));
        assert!(definition.get("reference").is_none());
        let err = triage_definition(&format!("{yaml}precondition: x\n")).unwrap_err();
        assert!(err.to_string().contains("precondition"));
    }

    #[test]
    fn only_the_size_filter_of_uploads_is_removed() {
        let definition = |uploads: &str| {
            json!({"name": "N", "sources": [
                {"name": "Other", "query": "a\n  WHERE Size > 0\nb\n"},
                {"name": "Uploads", "query": uploads},
            ]})
        };
        let mut good = definition("a\n  WHERE Size > 0\n  b\n\n");
        remove_size_filter(&mut good).unwrap();
        assert_eq!(good, definition("a\n  b\n\n"));

        for (uploads, found) in [
            ("a\nb\n", "0 times"),
            ("a\n  WHERE Size > 0 AND B\n", "0 times"),
            ("WHERE Size > 0\na\n  WHERE Size > 0\n", "2 times"),
        ] {
            let err = remove_size_filter(&mut definition(uploads)).unwrap_err();
            assert!(err.to_string().contains(found), "{err}");
        }
        let err = remove_size_filter(&mut json!({"sources": []})).unwrap_err();
        assert!(err.to_string().contains("Uploads"), "{err}");
    }

    #[test]
    fn a_new_way_of_joining_the_template_is_refused() {
        let artifact = |query: &str| {
            json!({
                "parameters": [
                    {"name": "CommonCollections", "default": "c\n"},
                    {"name": "StandardCollection", "default": "s\n"},
                ],
                "sources": [{"query": query}],
            })
        };
        let good = "a = { SELECT CommonCollections + StandardCollection AS Value\n\
                    z = { SELECT \"\" AS Value  FROM scope()";
        assert_eq!(
            compose(&artifact(good)).unwrap(),
            [("Zip", "c\ns\n".to_string())]
        );
        let new = format!("{good}\nb = {{ SELECT NewCollection + CommonCollections AS Value");
        assert!(compose(&artifact(&new)).is_err());
    }
}
