//! Rebuilds the definitions every collector carries the way the base release writes them.
//!
//! The parameters are those of the base's `Server.Utils.CreateCollector`, and so are the defaults
//! of those an old collector lacks, except for `LIMITS`. Since 0.74.5 it has
//! only gained `Remapping`.

use serde_json::{Map, Value, json};

use super::{FETCH_BINARY, Notes, shown, vql_parts};
use crate::catalog::{Catalog, Destination};
use crate::config::{COLLECTOR, CollectorConfig, list, name_of, named};

/// Without these an old collector ran unlimited, and 0 keeps it so. The base would limit progress
/// to 1800 seconds, which could stop a long memory capture.
const LIMITS: [&str; 3] = ["CpuLimit", "ProgressTimeout", "Timeout"];

/// A parameter's name, type (empty for none) and default, if it has one.
type Param = (&'static str, &'static str, Option<Value>);

fn collector_params() -> [Param; 15] {
    [
        ("Artifacts", "json_array", Some(json!("[]"))),
        ("Parameters", "json", Some(json!("{}"))),
        ("encryption_scheme", "", Some(json!("None"))),
        ("encryption_args", "json", Some(json!("{}"))),
        ("Level", "int", Some(json!(5))),
        (REMAPPING, "", Some(json!(""))),
        ("Concurrency", "int", Some(json!(2))),
        ("Format", "", Some(json!("jsonl"))),
        ("OutputPrefix", "", Some(json!(""))),
        (
            "FilenameTemplate",
            "",
            Some(json!("Collection-%Hostname%-%TIMESTAMP%")),
        ),
        ("CpuLimit", "int", Some(json!(0))),
        ("ProgressTimeout", "int", Some(json!(0))),
        ("Timeout", "int", Some(json!(0))),
        ("DeleteOnExit", "bool", Some(json!(false))),
        ("target_args", "json", Some(json!("{}"))),
    ]
}

/// New since 0.75, and without effect when empty.
const REMAPPING: &str = "Remapping";

fn fetch_binary_params() -> [Param; 6] {
    [
        ("SleepDuration", "int", Some(json!("0"))),
        ("ToolName", "", None),
        ("ToolInfo", "", None),
        ("TemporaryOnly", "bool", None),
        ("Version", "", None),
        ("IsExecutable", "bool", Some(json!("Y"))),
    ]
}

pub(super) fn rebuild(c: &mut CollectorConfig, cat: &Catalog, notes: &mut Notes) {
    let old = c.definition(COLLECTOR);
    let known = known_destination(c, cat);
    let destination = known.unwrap_or_else(|| old.map_or(Destination::Zip, uploads_to));
    if known.is_some() {
        notes.info(
            "collector-query",
            format!(
                "The collector's main query was updated for Velociraptor {}. Its settings, \
                 including where results go, were kept.",
                shown(cat.base_version())
            ),
        );
    } else {
        notes.acknowledge(
            "custom-query",
            format!(
                "The collector's main query is not a standard one. It was replaced with the \
                 standard query for {}, so any custom steps are gone.",
                described(destination)
            ),
        );
    }

    let old_params = old.map_or(&[][..], |def| list(def, "parameters"));
    let missing: Vec<&str> = collector_params()
        .into_iter()
        .map(|(name, ..)| name)
        .filter(|name| *name != REMAPPING && named(old_params, name).is_none())
        .collect();
    let (limits, added): (Vec<&str>, Vec<&str>) =
        missing.into_iter().partition(|name| LIMITS.contains(name));
    if !limits.is_empty() {
        notes.info(
            "no-limits",
            format!(
                "This collector set no {}, so the new one has no such limit either. You can set \
                 one under Limits and format.",
                limits.join(", ")
            ),
        );
    }
    if !added.is_empty() {
        notes.info(
            "new-settings",
            format!(
                "The new version has settings this collector lacked: {}. They have standard \
                 values, so check them under Limits and format.",
                added.join(", ")
            ),
        );
    }
    if c.param_text("encryption_scheme")
        .eq_ignore_ascii_case("pgp")
    {
        notes.info(
            "pgp",
            "PGP protection is no longer supported. Choose another way to protect the zip before \
             saving.",
        );
    }

    let query = cat.collector_query(destination);
    let collector = standard_collector(old, &query);
    let fetch = definition(
        FETCH_BINARY,
        c.definition(FETCH_BINARY),
        &fetch_binary_params(),
        cat.fetch_binary_query(),
    );
    c.put_definition(collector);
    c.put_definition(fetch);
}

/// The destination, if the collector runs exactly what some known release built.
pub(crate) fn known_destination(c: &CollectorConfig, cat: &Catalog) -> Option<Destination> {
    c.definition(COLLECTOR)
        .filter(|def| only_has_a_query(def))
        .and_then(|_| cat.recognise(c.collector_query()))
}

/// The `Collector` definition running `query` alone, with the parameters that `old` has.
pub(crate) fn standard_collector(old: Option<&Value>, query: &str) -> Value {
    definition(COLLECTOR, old, &collector_params(), query)
}

/// A definition with the base's parameters and query, keeping the parameters `old` has.
fn definition(name: &str, old: Option<&Value>, base: &[Param], query: &str) -> Value {
    let mut params = old.map_or(&[][..], |def| list(def, "parameters")).to_vec();
    for (name, kind, default) in base {
        let at = params.iter().position(|p| name_of(p) == Some(name));
        let at = at.unwrap_or_else(|| {
            let mut param = Map::from_iter([("name".to_owned(), json!(name))]);
            if let Some(default) = default {
                param.insert("default".into(), default.clone());
            }
            params.push(Value::Object(param));
            params.len() - 1
        });
        let Some(param) = params[at].as_object_mut() else {
            continue;
        };
        if kind.is_empty() {
            param.shift_remove("type");
        } else {
            param.insert("type".into(), json!(kind));
        }
    }
    json!({"name": name, "parameters": params, "sources": [{"query": query}]})
}

/// Whether the definition runs nothing besides the query of its one source.
fn only_has_a_query(def: &Value) -> bool {
    let query = list(def, "sources").first().map(|source| &source["query"]);
    list(def, "sources").len() == 1
        && query.is_some_and(Value::is_string)
        && vql_parts(&without_split_queries(def))
            .iter()
            .filter(|part| !part.trim().is_empty())
            .count()
            == 1
}

/// Velociraptor derives `queries` from `query`, so beside it they add nothing.
fn without_split_queries(def: &Value) -> Value {
    let mut def = def.clone();
    for source in def["sources"].as_array_mut().into_iter().flatten() {
        if let Some(source) = source.as_object_mut() {
            source.shift_remove("queries");
        }
    }
    def
}

/// Where an unknown query uploads to, told by the function it calls.
fn uploads_to(def: &Value) -> Destination {
    let calls = |function: &str| vql_parts(def).iter().any(|vql| vql.contains(function));
    [
        ("upload_s3(", Destination::S3),
        ("upload_gcs(", Destination::Gcs),
        ("upload_azure(", Destination::Azure),
        ("upload_smb(", Destination::Smb),
        ("upload_sftp(", Destination::Sftp),
        ("upload_webdav(", Destination::WebDav),
    ]
    .into_iter()
    .find(|(function, _)| calls(function))
    .map_or(Destination::Zip, |(_, destination)| destination)
}

fn described(destination: Destination) -> &'static str {
    match destination {
        Destination::Zip => "saving a local zip",
        Destination::S3 => "uploading to Amazon S3",
        Destination::Gcs => "uploading to Google Cloud Storage",
        Destination::Azure => "uploading to Azure",
        Destination::Smb => "uploading to an SMB share",
        Destination::Sftp => "uploading over SFTP",
        Destination::WebDav => "uploading over WebDAV",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::Severity;
    use super::super::fixtures::*;
    use crate::catalog::Destination;
    use crate::config::CollectorConfig;

    fn named<'a>(c: &'a CollectorConfig, def: &str, param: &str) -> &'a Value {
        let params = c.definition(def).unwrap()["parameters"].as_array().unwrap();
        params.iter().find(|p| p["name"] == param).unwrap()
    }

    #[test]
    fn cloud_kept() {
        let target = json!({"bucket": "b", "credentialsKey": "AKIASECRET1",
                            "credentialsSecret": "SECRET2"})
        .to_string();
        let (c, notes) = upgraded(|c| {
            c.set_collector_query(cat().collector_query(Destination::S3));
            c.set_param("target_args", json!(target));
        });
        assert_eq!(c.collector_query(), cat().collector_query(Destination::S3));
        assert_eq!(c.param("target_args"), Some(&json!(target)));
        assert!(!format!("{notes:?}").contains("SECRET"));
        assert_eq!(serious(&notes), [""; 0]);
    }

    #[test]
    fn custom_query_acknowledged() {
        let (c, notes) = upgraded(|c| {
            let query = format!("{}\nSELECT 'SECRET1' FROM scope()", c.collector_query());
            c.set_collector_query(query);
        });
        assert_eq!(c.collector_query(), cat().collector_query(Destination::Zip));
        assert_eq!(serious(&notes), ["custom-query"]);
        let custom = note(&notes, "custom-query");
        assert_eq!(custom.severity, Severity::Acknowledge);
        assert!(!custom.text.contains("SECRET1"));
    }

    #[test]
    fn edited_cloud_query_keeps_its_destination() {
        for (call, destination) in [
            ("upload_s3(", Destination::S3),
            ("upload_gcs(", Destination::Gcs),
            ("upload_azure(", Destination::Azure),
            ("upload_smb(", Destination::Smb),
            ("upload_sftp(", Destination::Sftp),
            ("upload_webdav(", Destination::WebDav),
        ] {
            let (c, notes) = upgraded(|c| {
                c.set_collector_query(format!("SELECT {call}file=X) FROM scope()"));
            });
            assert_eq!(
                c.collector_query(),
                cat().collector_query(destination),
                "{call}"
            );
            assert_eq!(serious(&notes), ["custom-query"]);
        }
    }

    #[test]
    fn logic_outside_the_query_is_custom_too() {
        let query = cat().collector_query(Destination::Zip);
        for extra in [
            json!({"export": "LET X <= upload_gcs(file=1)", "sources": [{"query": query}]}),
            json!({"sources": [{"query": query}, {"query": "SELECT upload_gcs(file=1)"}]}),
            json!({"sources": [{"query": query, "precondition": "SELECT upload_gcs(file=1)"}]}),
            json!({"sources": [{"queries": ["SELECT 1", "SELECT upload_gcs(file=1)"]}]}),
        ] {
            let (c, notes) = upgraded(|c| {
                let mut def = c.definition("Collector").unwrap().clone();
                def.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                c.put_definition(def);
            });
            assert_eq!(serious(&notes), ["custom-query"], "{extra}");
            assert_eq!(c.collector_query(), cat().collector_query(Destination::Gcs));
            assert!(c.definition("Collector").unwrap().get("export").is_none());
        }
    }

    #[test]
    fn values_and_unknown_parameters_are_kept() {
        let (c, notes) = upgraded(|c| {
            c.set_param("Timeout", json!(77));
            c.set_param("Unknown", json!("kept"));
        });
        assert_eq!(c.param("Timeout"), Some(&json!(77)));
        assert_eq!(c.param("Unknown"), Some(&json!("kept")));
        assert_eq!(c.param("Format"), Some(&json!("csv")));
        assert_eq!(
            named(&c, "Collector", "Remapping"),
            &json!({"name": "Remapping", "default": ""})
        );
        assert!(!has(&notes, "new-settings") && !has(&notes, "no-limits"));
    }

    #[test]
    fn missing_parameters_get_defaults_but_never_a_limit() {
        let (c, notes) = upgraded(|c| {
            let mut def = c.definition("Collector").unwrap().clone();
            def["parameters"]
                .as_array_mut()
                .unwrap()
                .retain(|p| p["name"] == "Artifacts" || p["name"] == "Parameters");
            c.put_definition(def);
        });
        // Zero is no limit; the base's own default would stop a long memory capture.
        for name in ["ProgressTimeout", "Timeout", "CpuLimit"] {
            assert_eq!(
                named(&c, "Collector", name),
                &json!({"name": name, "type": "int", "default": 0})
            );
        }
        assert_eq!(c.param_text("Format"), "jsonl");
        assert_eq!(c.param_text("Level"), "5");
        assert_eq!(c.param_text("encryption_scheme"), "None");
        let added = &note(&notes, "new-settings").text;
        assert!(added.contains("Format") && added.contains("Concurrency"));
        for name in ["Remapping", "Timeout", "CpuLimit"] {
            assert!(!added.contains(name), "{added}");
        }
        let limits = &note(&notes, "no-limits").text;
        assert!(limits.contains("CpuLimit, ProgressTimeout, Timeout"));
    }

    #[test]
    fn fetch_binary_is_rebuilt_with_its_values() {
        let name = "Generic.Utils.FetchBinary";
        let (c, _) = upgraded(|c| {
            c.put_definition(json!({"name": name, "export": "old", "parameters": [
                {"name": "SleepDuration", "default": "9"}, {"name": "Extra", "default": "x"},
            ], "sources": [{"query": "old"}]}));
        });
        let def = c.definition(name).unwrap();
        assert_eq!(
            def["sources"],
            json!([{"query": cat().fetch_binary_query()}])
        );
        assert!(def.get("export").is_none());
        assert_eq!(
            named(&c, name, "SleepDuration"),
            &json!({"name": "SleepDuration", "default": "9", "type": "int"})
        );
        assert_eq!(named(&c, name, "Extra")["default"], "x");
        assert_eq!(named(&c, name, "IsExecutable")["default"], "Y");
    }
}
