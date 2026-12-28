//! A lossless model over a collector's settings. Fields this code does not know about are kept.

use std::collections::HashSet;
use std::fmt;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};

use crate::Error;
use crate::container::MAX_PLAIN;

/// The settings of one collector. Holds passwords and keys, so it has no `Debug`.
#[derive(Clone, PartialEq)]
pub struct CollectorConfig {
    /// An object whose `autoexec` is an object; `parse` checks both.
    root: Value,
}

/// The definition that carries the collector's own parameters and query.
pub(crate) const COLLECTOR: &str = "Collector";

/// Most `[` and `{` accepted in YAML. The parser's time grows with the square of the flow
/// nesting depth; real settings have a few hundred of these.
const MAX_YAML_BRACKETS: usize = 50_000;

impl CollectorConfig {
    /// Reads JSON or YAML. Refuses known fields of the wrong type, which the accessors would
    /// otherwise read as empty and the setters overwrite.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PLAIN {
            return Err(Error::ConfigTooBig);
        }
        let root = match serde_json::from_slice(bytes) {
            Ok(root) => root,
            Err(_) => parse_yaml(bytes)?,
        };
        if !root.get("autoexec").is_some_and(Value::is_object) {
            let found = root
                .as_object()
                .map(|map| map.keys().cloned().collect())
                .unwrap_or_default();
            return Err(Error::NoAutoexec { found });
        }
        validate(&root["autoexec"])?;
        Ok(Self { root })
    }

    /// The settings as JSON.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.root.to_string().into_bytes()
    }

    pub fn argv(&self) -> Vec<String> {
        strings(&self.root["autoexec"]["argv"])
    }

    pub fn set_argv(&mut self, argv: Vec<String>) {
        self.root["autoexec"]["argv"] = json!(argv);
    }

    /// The default of a `Collector` parameter.
    pub fn param(&self, name: &str) -> Option<&Value> {
        named(list(self.definition(COLLECTOR)?, "parameters"), name)?.get("default")
    }

    /// Sets the default of a `Collector` parameter, adding the parameter if needed.
    pub fn set_param(&mut self, name: &str, default: Value) {
        self.param_entry(name, None)
            .insert("default".into(), default);
    }

    /// A parameter's default as text; missing or null is empty.
    pub fn param_text(&self, name: &str) -> String {
        text(self.param(name))
    }

    pub fn artifacts(&self) -> Vec<String> {
        self.param("Artifacts")
            .map(|v| strings(&decoded(v)))
            .unwrap_or_default()
    }

    pub fn set_artifacts(&mut self, names: &[String]) {
        let default = json!(names).to_string();
        self.param_entry("Artifacts", Some("json_array"))
            .insert("default".into(), default.into());
    }

    /// Arguments per artifact name.
    pub fn artifact_args(&self) -> Map<String, Value> {
        match self.param("Parameters").map(decoded) {
            Some(Value::Object(args)) => args,
            _ => Map::new(),
        }
    }

    pub fn set_artifact_args(&mut self, args: &Map<String, Value>) {
        let default = Value::Object(args.clone()).to_string();
        self.param_entry("Parameters", Some("json"))
            .insert("default".into(), default.into());
    }

    /// What the upload function of the query is given.
    pub fn target_args(&self) -> Map<String, Value> {
        match self.param("target_args").map(decoded) {
            Some(Value::Object(args)) => args,
            _ => Map::new(),
        }
    }

    pub fn set_target_args(&mut self, args: &Map<String, Value>) {
        let default = Value::Object(args.clone()).to_string();
        self.param_entry("target_args", Some("json"))
            .insert("default".into(), default.into());
    }

    pub fn definition(&self, name: &str) -> Option<&Value> {
        named(self.definitions(), name)
    }

    /// Replaces the definition of the same name where it stands, or appends it.
    pub fn put_definition(&mut self, def: Value) {
        let definitions = self.definitions_mut();
        let slot = name_of(&def).and_then(|name| position(definitions, name));
        match slot {
            Some(at) => definitions[at] = def,
            None => definitions.push(def),
        }
    }

    pub fn remove_definition(&mut self, name: &str) {
        self.definitions_mut()
            .retain(|def| name_of(def) != Some(name));
    }

    pub fn definition_names(&self) -> Vec<String> {
        self.definitions()
            .iter()
            .filter_map(name_of)
            .map(str::to_owned)
            .collect()
    }

    /// The VQL of the `Collector` definition's first source.
    pub fn collector_query(&self) -> &str {
        self.definition(COLLECTOR)
            .and_then(|def| list(def, "sources").first()?.get("query")?.as_str())
            .unwrap_or_default()
    }

    pub fn set_collector_query(&mut self, q: String) {
        let sources = array_at(self.collector_mut(), "sources");
        if sources.is_empty() {
            sources.push(Value::Null);
        }
        let source = object(&mut sources[0]);
        // `queries` is the old query split into statements; left in place it would be stale.
        source.shift_remove("queries");
        source.insert("query".into(), q.into());
    }

    fn definitions(&self) -> &[Value] {
        list(&self.root["autoexec"], "artifact_definitions")
    }

    fn definitions_mut(&mut self) -> &mut Vec<Value> {
        array_at(object(&mut self.root["autoexec"]), "artifact_definitions")
    }

    fn collector_mut(&mut self) -> &mut Map<String, Value> {
        object(entry_named(self.definitions_mut(), COLLECTOR))
    }

    /// The named `Collector` parameter, added with type `kind` if absent.
    fn param_entry(&mut self, name: &str, kind: Option<&str>) -> &mut Map<String, Value> {
        let params = array_at(self.collector_mut(), "parameters");
        let is_new = position(params, name).is_none();
        let param = object(entry_named(params, name));
        if let (true, Some(kind)) = (is_new, kind) {
            param.insert("type".into(), kind.into());
        }
        param
    }
}

/// The fields of a definition, besides its text, parameters and sources, that decide whether and
/// how it runs. `config show` leaves out empty ones and otherwise keeps them as they are.
const EXECUTION_FIELDS: [&str; 8] = [
    "aliases",
    "type",
    "required_permissions",
    "implied_permissions",
    "impersonate",
    "resources",
    "tools",
    "imports",
];

/// Checks that Velociraptor's readback of a saved collector says what was intended. Fields that
/// do not affect what runs, such as descriptions, are ignored. The error says where they differ, never what either side holds.
pub fn semantically_equal(
    intended: &CollectorConfig,
    readback: &CollectorConfig,
) -> Result<(), String> {
    if intended.argv() != readback.argv() {
        return Err("argv differs".into());
    }
    let (ours, theirs) = (intended.definitions(), readback.definitions());
    if !ours.iter().map(name_of).eq(theirs.iter().map(name_of)) {
        return Err("artifact_definitions differ in number, name or order".into());
    }
    for (ours, theirs) in ours.iter().zip(theirs) {
        definition_kept(ours, theirs)?;
    }
    Ok(())
}

/// Whether two definitions have the same parameters and run the same VQL in the same way.
pub(crate) fn same_definition(a: &Value, b: &Value) -> bool {
    definition_kept(a, b).is_ok() && definition_kept(b, a).is_ok()
}

/// Checks that `theirs` has all that `ours` has; parameters it adds are ignored.
fn definition_kept(ours: &Value, theirs: &Value) -> Result<(), String> {
    let def = name_of(ours).unwrap_or("(unnamed)");
    for field in ["export", "precondition"] {
        if trimmed(ours, field) != trimmed(theirs, field) {
            return Err(format!("{def}.{field} differs"));
        }
    }
    for field in EXECUTION_FIELDS {
        if ours.get(field).and_then(set_part) != theirs.get(field).and_then(set_part) {
            return Err(format!("{def}.{field} differs"));
        }
    }
    for param in list(ours, "parameters") {
        let Some(name) = name_of(param) else { continue };
        let Some(other) = named(list(theirs, "parameters"), name) else {
            return Err(format!("{def}.{name} is missing"));
        };
        if text(param.get("type")) != text(other.get("type")) {
            return Err(format!("{def}.{name}.type differs"));
        }
        if !same_default(param.get("default"), other.get("default")) {
            return Err(format!("{def}.{name} differs"));
        }
    }
    let (ours, theirs) = (list(ours, "sources"), list(theirs, "sources"));
    if ours.len() != theirs.len() {
        return Err(format!("{def}.sources differ in number"));
    }
    for (i, (ours, theirs)) in ours.iter().zip(theirs).enumerate() {
        for field in ["name", "precondition", "query"] {
            if trimmed(ours, field) != trimmed(theirs, field) {
                return Err(format!("{def}.sources[{i}].{field} differs"));
            }
        }
        // Velociraptor derives `queries` from `query`, so it only matters on its own.
        let split = |source| {
            list(source, "queries")
                .iter()
                .map(|q| q.as_str().map(str::trim))
                .collect::<Vec<_>>()
        };
        if trimmed(ours, "query").is_empty() && split(ours) != split(theirs) {
            return Err(format!("{def}.sources[{i}].queries differs"));
        }
    }
    Ok(())
}

/// Checks the type of every known field that is present; null counts as absent.
fn validate(autoexec: &Value) -> Result<(), Error> {
    if !strings_or_null(&autoexec["argv"]) {
        return Err(malformed("argv"));
    }
    let mut names = HashSet::new();
    let definitions = mappings(&autoexec["artifact_definitions"], "artifact_definitions")?;
    for (i, def) in definitions.iter().enumerate() {
        let Some(name) = name_of(def) else {
            return Err(malformed(format!("artifact_definitions[{i}].name")));
        };
        if !names.insert(name) {
            return Err(Error::DuplicateDefinition(name.into()));
        }
        for field in ["export", "precondition"] {
            if !string_or_null(&def[field]) {
                return Err(malformed(format!("{name}.{field}")));
            }
        }
        validate_parameters(name, &def["parameters"])?;
        validate_sources(name, &def["sources"])?;
    }
    Ok(())
}

fn validate_parameters(def: &str, parameters: &Value) -> Result<(), Error> {
    let at = format!("{def}.parameters");
    for (i, param) in mappings(parameters, &at)?.iter().enumerate() {
        let Some(name) = name_of(param) else {
            return Err(malformed(format!("{at}[{i}].name")));
        };
        if !string_or_null(&param["type"]) {
            return Err(malformed(format!("{def}.{name}.type")));
        }
        if def == COLLECTOR && !collector_default_is_valid(name, &param["default"]) {
            return Err(malformed(format!("{def}.{name}")));
        }
    }
    Ok(())
}

fn validate_sources(def: &str, sources: &Value) -> Result<(), Error> {
    let at = format!("{def}.sources");
    for (i, source) in mappings(sources, &at)?.iter().enumerate() {
        for field in ["name", "precondition", "query"] {
            if !string_or_null(&source[field]) {
                return Err(malformed(format!("{at}[{i}].{field}")));
            }
        }
        if !strings_or_null(&source["queries"]) {
            return Err(malformed(format!("{at}[{i}].queries")));
        }
    }
    Ok(())
}

/// Whether a `Collector` parameter that is read as JSON holds the right shape of it.
fn collector_default_is_valid(name: &str, default: &Value) -> bool {
    if !matches!(
        name,
        "Artifacts" | "Parameters" | "encryption_args" | "target_args"
    ) {
        return true;
    }
    if default.is_null() || default.as_str() == Some("") {
        return true;
    }
    // A string that is not JSON stays a string, which no arm below accepts.
    match (name, decoded(default)) {
        (_, Value::Null) => true,
        ("Artifacts", list @ Value::Array(_)) => strings_or_null(&list),
        ("Parameters", Value::Object(args)) => args.values().all(Value::is_object),
        ("encryption_args" | "target_args", Value::Object(_)) => true,
        _ => false,
    }
}

fn malformed(at: impl Into<String>) -> Error {
    Error::Malformed(at.into())
}

fn string_or_null(value: &Value) -> bool {
    value.is_string() || value.is_null()
}

fn strings_or_null(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().all(Value::is_string),
        other => other.is_null(),
    }
}

/// The items of a list of mappings; null is an empty list.
fn mappings<'a>(value: &'a Value, at: &str) -> Result<&'a [Value], Error> {
    let items = match value {
        Value::Array(items) => items.as_slice(),
        Value::Null => &[],
        _ => return Err(malformed(at)),
    };
    match items.iter().position(|item| !item.is_object()) {
        Some(i) => Err(malformed(format!("{at}[{i}]"))),
        None => Ok(items),
    }
}

/// The array under `key`, or nothing if it is missing or not an array.
pub(crate) fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub(crate) fn name_of(value: &Value) -> Option<&str> {
    value.get("name")?.as_str()
}

fn position(items: &[Value], name: &str) -> Option<usize> {
    items.iter().position(|item| name_of(item) == Some(name))
}

pub(crate) fn named<'a>(items: &'a [Value], name: &str) -> Option<&'a Value> {
    position(items, name).map(|at| &items[at])
}

/// The item called `name`, appended if there is none.
fn entry_named<'a>(items: &'a mut Vec<Value>, name: &str) -> &'a mut Value {
    let at = position(items, name).unwrap_or_else(|| {
        items.push(json!({ "name": name }));
        items.len() - 1
    });
    &mut items[at]
}

/// The value as an object, replacing anything else (null, after `parse`) with an empty one.
fn object(value: &mut Value) -> &mut Map<String, Value> {
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
    value.as_object_mut().expect("just made an object")
}

/// The array under `key`, replacing anything else (null or absent, after `parse`) with an empty one.
fn array_at<'a>(map: &'a mut Map<String, Value>, key: &str) -> &'a mut Vec<Value> {
    let value = map.entry(key).or_insert(Value::Null);
    if !value.is_array() {
        *value = Value::Array(Vec::new());
    }
    value.as_array_mut().expect("just made an array")
}

/// The strings in an array; anything else is skipped.
fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// Velociraptor holds some JSON inside strings; real JSON is returned as it is.
pub(crate) fn decoded(value: &Value) -> Value {
    value
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| value.clone())
}

/// Missing or null is empty.
pub(crate) fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// Defaults compare as text, unless one side is real JSON rather than JSON in a string.
fn same_default(a: Option<&Value>, b: Option<&Value>) -> bool {
    let is_json = |v: Option<&Value>| v.is_some_and(|v| v.is_array() || v.is_object());
    if is_json(a) || is_json(b) {
        a.map(decoded) == b.map(decoded)
    } else {
        text(a) == text(b)
    }
}

/// The value without what Velociraptor treats as not set: empty text, zero, false, and lists and
/// mappings with nothing in them. `None` if nothing is left.
fn set_part(value: &Value) -> Option<Value> {
    match value {
        Value::Null | Value::Bool(false) => None,
        Value::String(s) if s.is_empty() => None,
        // 5 and 5.0 are the same limit.
        Value::Number(n) => n.as_f64().filter(|n| *n != 0.0).map(Value::from),
        Value::Array(items) if items.is_empty() => None,
        Value::Array(items) => Some(
            items
                .iter()
                .map(|item| set_part(item).unwrap_or_default())
                .collect(),
        ),
        Value::Object(map) => {
            let set: Map<String, Value> = map
                .iter()
                .filter_map(|(key, value)| Some((key.clone(), set_part(value)?)))
                .collect();
            (!set.is_empty()).then_some(Value::Object(set))
        }
        other => Some(other.clone()),
    }
}

fn trimmed<'a>(value: &'a Value, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
}

/// YAML aliases let a small document expand without limit, so the values built from it are
/// counted: one unit each plus the length of any text, up to `MAX_PLAIN`.
fn parse_yaml(bytes: &[u8]) -> Result<Value, Error> {
    let brackets = bytes.iter().filter(|&&b| b == b'[' || b == b'{');
    if brackets.count() > MAX_YAML_BRACKETS {
        return Err(Error::Damaged("the settings are nested too deeply"));
    }
    let mut budget = Some(MAX_PLAIN);
    let parsed = Bounded(&mut budget).deserialize(serde_yaml_ng::Deserializer::from_slice(bytes));
    match parsed {
        _ if budget.is_none() => Err(Error::ConfigTooBig),
        Ok(value) => Ok(value),
        // The parser's own message can quote the input, so it is dropped.
        Err(_) => Err(Error::Damaged("the settings are not valid JSON or YAML")),
    }
}

/// Builds a `Value` while spending from a budget, which becomes `None` when overspent.
struct Bounded<'a>(&'a mut Option<usize>);

impl Bounded<'_> {
    fn spend<E: serde::de::Error>(&mut self, cost: usize) -> Result<(), E> {
        *self.0 = self.0.and_then(|left| left.checked_sub(cost));
        self.0.map(drop).ok_or_else(|| E::custom("too large"))
    }

    fn leaf<E: serde::de::Error>(mut self, value: Value) -> Result<Value, E> {
        self.spend(1 + value.as_str().map_or(0, str::len))?;
        Ok(value)
    }
}

impl<'de> DeserializeSeed<'de> for Bounded<'_> {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, from: D) -> Result<Value, D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Bounded<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON-like value")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        self.leaf(Value::Null)
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Value, E> {
        self.leaf(v.into())
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Value, E> {
        self.leaf(v.into())
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
        self.leaf(v.into())
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        let number = Number::from_f64(v).ok_or_else(|| E::custom("not a finite number"))?;
        self.leaf(Value::Number(number))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Value, E> {
        self.leaf(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Value, A::Error> {
        self.spend::<A::Error>(1)?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Bounded(self.0))? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        self.spend::<A::Error>(1)?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            self.spend::<A::Error>(1 + key.len())?;
            let value = map.next_value_seed(Bounded(self.0))?;
            if object.insert(key, value).is_some() {
                return Err(A::Error::custom("repeated key"));
            }
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample;

    fn parse(v: Value) -> CollectorConfig {
        CollectorConfig::parse(v.to_string().as_bytes()).unwrap_or_else(|e| panic!("{e}"))
    }

    fn refusal(bytes: &[u8]) -> Error {
        CollectorConfig::parse(bytes).err().expect("accepted")
    }

    /// A minimal config with one `Collector` parameter.
    fn with_param(name: &str, default: Value) -> CollectorConfig {
        parse(json!({"autoexec": {"artifact_definitions": [
            {"name": "Collector", "parameters": [{"name": name, "default": default}]}
        ]}}))
    }

    /// Like the sample, after `change` has edited the raw JSON.
    fn edited(change: impl FnOnce(&mut Value)) -> CollectorConfig {
        let mut v: Value = serde_json::from_slice(&sample().to_bytes()).unwrap();
        change(&mut v["autoexec"]);
        parse(json!({"autoexec": v["autoexec"]}))
    }

    #[test]
    fn sample_reads() {
        let c = sample();
        assert_eq!(c.artifacts().len(), 17);
        assert_eq!(c.param_text("Format"), "csv");
        assert_eq!(
            c.argv(),
            ["artifacts", "collect", "Collector", "-v", "--require_admin"]
        );
        assert_eq!(
            c.artifact_args()["Windows.KapeFiles.Targets"]["ServerTriage"],
            "Y"
        );
        assert_eq!(
            c.definition_names(),
            [
                "Custom.TSIR.SystemOverview",
                "Collector",
                "Generic.Utils.FetchBinary"
            ]
        );
        assert!(c.collector_query().contains("FROM collect("));
    }

    #[test]
    fn unknown_fields_survive() {
        let mut c = parse(json!({
            "extra_root": 1,
            "autoexec": {"extra_autoexec": 2, "artifact_definitions": [{
                "name": "Collector", "extra_def": 3,
                "parameters": [{"name": "Format", "default": "csv", "extra_param": 4}],
            }]},
        }));
        c.set_param("Format", json!("jsonl"));
        let v: Value = serde_json::from_slice(&c.to_bytes()).unwrap();
        assert_eq!(v["extra_root"], 1);
        assert_eq!(v["autoexec"]["extra_autoexec"], 2);
        let def = &v["autoexec"]["artifact_definitions"][0];
        assert_eq!(def["extra_def"], 3);
        assert_eq!(def["parameters"][0]["extra_param"], 4);
        assert_eq!(def["parameters"][0]["default"], "jsonl");
        assert!(CollectorConfig::parse(&c.to_bytes()).is_ok_and(|again| again == c));
    }

    #[test]
    fn key_order_is_kept() {
        let text = r#"{"autoexec":{"z":1,"a":2},"b":3}"#;
        let c = CollectorConfig::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.to_bytes(), text.as_bytes());
    }

    #[test]
    fn yaml_parses_like_json() {
        let json = sample();
        let value: Value = serde_json::from_slice(&json.to_bytes()).unwrap();
        let yaml = serde_yaml_ng::to_string(&value).unwrap();
        let c = CollectorConfig::parse(yaml.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.artifacts(), json.artifacts());
        assert_eq!(c.argv(), json.argv());
        assert_eq!(c.artifact_args(), json.artifact_args());
        assert!(c == json);
    }

    #[test]
    fn client_config_refused_without_values() {
        let err = refusal(b"Client:\n  nonce: SECRET1");
        assert!(matches!(&err, Error::NoAutoexec { found } if found == &["Client"]));
        let shown = format!("{err} {err:?}");
        assert!(shown.contains("Client"));
        assert!(!shown.contains("SECRET1") && !shown.contains("nonce"));
    }

    #[test]
    fn documents_without_an_autoexec_mapping_are_refused() {
        for text in ["SECRET1", "- SECRET1", "autoexec: SECRET1", "[1]", "null"] {
            let err = refusal(text.as_bytes());
            assert!(matches!(err, Error::NoAutoexec { .. }), "{text}");
            assert!(!err.to_string().contains("SECRET1"));
        }
    }

    #[test]
    fn unparseable_input_is_damaged_without_values() {
        for bytes in [
            b"autoexec: {SECRET1".as_slice(),
            b"\xff\xfe\x00SECRET1",
            b"autoexec: {}\n---\nautoexec: {}",
            b"autoexec:\n  ? [SECRET1]\n  : 1",
            b"autoexec:\n  SECRET1: 1\n  SECRET1: 2",
            b"",
        ] {
            let err = refusal(bytes);
            assert!(matches!(err, Error::Damaged(_)), "{err}");
            assert!(!format!("{err} {err:?}").contains("SECRET1"));
        }
    }

    #[test]
    fn input_over_the_limit_is_refused() {
        let mut big = br#"{"autoexec":{}}"#.to_vec();
        big.resize(MAX_PLAIN + 1, b' ');
        assert!(matches!(refusal(&big), Error::ConfigTooBig));
    }

    #[test]
    fn yaml_alias_expansion_is_refused() {
        // Nine levels of nine aliases each: 9^9 copies if expanded.
        let mut bomb = String::from("autoexec: {}\na0: &a0 [x,x,x,x,x,x,x,x,x]\n");
        for i in 1..9 {
            let refs = vec![format!("*a{}", i - 1); 9].join(",");
            bomb += &format!("a{i}: &a{i} [{refs}]\n");
        }
        refusal(bomb.as_bytes());

        // Few aliases of one large value: within any count limit, far over the size limit.
        let mut wide = format!("autoexec: {{}}\na: &a {}\nb:\n", "x".repeat(1 << 20));
        wide += &"- *a\n".repeat(20);
        assert!(matches!(refusal(wide.as_bytes()), Error::ConfigTooBig));
    }

    #[test]
    fn deep_nesting_is_refused() {
        for (open, close) in [("[", "]"), ("{a: ", "}"), ("- ", "")] {
            let text = format!(
                "autoexec:\n {}{}",
                open.repeat(10_000),
                close.repeat(10_000)
            );
            refusal(text.as_bytes());
        }
    }

    #[test]
    fn flow_nesting_that_would_stall_the_parser_is_refused_early() {
        // Parsing this would take hours.
        let text = format!("autoexec: {}", "[".repeat(MAX_PLAIN - 10));
        assert!(matches!(refusal(text.as_bytes()), Error::Damaged(_)));
    }

    #[test]
    fn non_string_scalar_keys_do_not_panic() {
        let c = CollectorConfig::parse(b"autoexec:\n  1: a\n  true: b\n  ~: c");
        assert!(c.is_ok_and(|c| c.argv().is_empty()));
    }

    /// Every case must be refused at `location`, without repeating anything it holds.
    fn assert_malformed(location: &str, autoexecs: impl IntoIterator<Item = Value>) {
        for autoexec in autoexecs {
            let err = refusal(json!({ "autoexec": autoexec }).to_string().as_bytes());
            assert!(
                matches!(&err, Error::Malformed(at) if at == location),
                "{location}: {err} for {autoexec}"
            );
            assert!(!format!("{err} {err:?}").contains("SECRET"), "{err}");
        }
    }

    /// An `autoexec` with one definition.
    fn one_def(def: Value) -> Value {
        json!({ "artifact_definitions": [def] })
    }

    fn collector_default(name: &str, default: Value) -> Value {
        one_def(json!({"name": "Collector", "parameters": [{"name": name, "default": default}]}))
    }

    #[test]
    fn argv_must_be_a_list_of_strings() {
        assert_malformed(
            "argv",
            [
                json!({"argv": "SECRET"}),
                json!({"argv": 1}),
                json!({"argv": ["SECRET", 1]}),
                json!({"argv": [null]}),
            ],
        );
    }

    #[test]
    fn definitions_must_be_a_list_of_named_mappings() {
        let defs = |v: Value| json!({ "artifact_definitions": v });
        assert_malformed(
            "artifact_definitions",
            [defs(json!("SECRET")), defs(json!({"name": "SECRET"}))],
        );
        assert_malformed(
            "artifact_definitions[0]",
            [defs(json!(["SECRET"])), defs(json!([null]))],
        );
        assert_malformed(
            "artifact_definitions[1].name",
            [
                defs(json!([{"name": "A"}, {"export": "SECRET"}])),
                defs(json!([{"name": "A"}, {"name": ["SECRET"]}])),
            ],
        );
    }

    #[test]
    fn definition_names_must_be_unique() {
        let text = json!({"autoexec": {"artifact_definitions": [
            {"name": "Twice", "export": "SECRET"}, {"name": "Twice"}
        ]}})
        .to_string();
        let err = refusal(text.as_bytes());
        assert!(matches!(&err, Error::DuplicateDefinition(name) if name == "Twice"));
        assert!(!format!("{err} {err:?}").contains("SECRET"));
    }

    #[test]
    fn export_must_be_a_string() {
        assert_malformed(
            "D.export",
            [one_def(json!({"name": "D", "export": ["SECRET"]}))],
        );
    }

    #[test]
    fn parameters_must_be_a_list_of_named_mappings() {
        let def = |v: Value| one_def(json!({"name": "D", "parameters": v}));
        assert_malformed("D.parameters", [def(json!(1)), def(json!({"a": "SECRET"}))]);
        assert_malformed("D.parameters[0]", [def(json!(["SECRET"]))]);
        assert_malformed(
            "D.parameters[0].name",
            [
                def(json!([{"default": "SECRET"}])),
                def(json!([{"name": 1, "default": "SECRET"}])),
            ],
        );
        assert_malformed(
            "D.P.type",
            [def(json!([{"name": "P", "type": ["SECRET"]}]))],
        );
    }

    #[test]
    fn sources_must_be_a_list_of_mappings_with_text_queries() {
        let def = |v: Value| one_def(json!({"name": "D", "sources": v}));
        assert_malformed("D.sources", [def(json!(1)), def(json!("SECRET"))]);
        assert_malformed("D.sources[0]", [def(json!([1])), def(json!(["SECRET"]))]);
        for field in ["name", "precondition", "query"] {
            assert_malformed(
                &format!("D.sources[0].{field}"),
                [def(json!([{ field: ["SECRET"] }]))],
            );
        }
        assert_malformed(
            "D.sources[0].queries",
            [
                def(json!([{"queries": "SECRET"}])),
                def(json!([{"queries": ["SECRET", 1]}])),
            ],
        );
    }

    #[test]
    fn collector_artifacts_must_be_a_list_of_strings() {
        assert_malformed(
            "Collector.Artifacts",
            [
                json!("SECRET"),
                json!(r#"{"a":"SECRET"}"#),
                json!(r#"["SECRET",1]"#),
                json!(["SECRET", 1]),
                json!(5),
            ]
            .map(|v| collector_default("Artifacts", v)),
        );
    }

    #[test]
    fn collector_json_parameters_must_hold_mappings() {
        for name in ["Parameters", "encryption_args", "target_args"] {
            assert_malformed(
                &format!("Collector.{name}"),
                [
                    json!("SECRET"),
                    json!(r#"["SECRET"]"#),
                    json!(r#"{"SECRET""#),
                    json!(["SECRET"]),
                    json!(false),
                ]
                .map(|v| collector_default(name, v)),
            );
        }
    }

    #[test]
    fn each_artifacts_arguments_must_be_a_mapping() {
        assert_malformed(
            "Collector.Parameters",
            [
                json!(r#"{"A":"SECRET"}"#),
                json!({"A": {}, "B": ["SECRET"]}),
                json!({"A": null}),
            ]
            .map(|v| collector_default("Parameters", v)),
        );
    }

    #[test]
    fn absent_null_and_empty_read_as_empty() {
        let mut autoexecs = vec![
            json!({}),
            json!({"argv": null, "artifact_definitions": null}),
            one_def(json!({"name": "Collector"})),
            one_def(
                json!({"name": "Collector", "export": null, "parameters": null, "sources": null}),
            ),
            one_def(json!({"name": "Collector", "sources": [
                {"name": null, "precondition": null, "query": null, "queries": null}
            ]})),
            one_def(
                json!({"name": "Collector", "parameters": [{"name": "Artifacts", "type": null}]}),
            ),
        ];
        for name in ["Artifacts", "Parameters", "encryption_args", "target_args"] {
            autoexecs.push(collector_default(name, json!(null)));
            autoexecs.push(collector_default(name, json!("")));
        }
        for autoexec in autoexecs {
            let c = parse(json!({ "autoexec": autoexec }));
            assert!(c.argv().is_empty());
            assert!(c.artifacts().is_empty());
            assert!(c.artifact_args().is_empty());
            assert!(c.param("Format").is_none());
            assert_eq!(c.param_text("Format"), "");
            assert_eq!(c.collector_query(), "");
            assert!(c.definition("Missing").is_none());
            assert_eq!(semantically_equal(&c, &c), Ok(()));
        }
    }

    #[test]
    fn other_definitions_keep_content_of_any_shape() {
        let c = parse(json!({"autoexec": {"artifact_definitions": [{
            "name": "D", "tools": 1, "extra": [null],
            "parameters": [{"name": "Artifacts", "default": "not a list", "extra": {}}],
            "sources": [{"notebook": "x"}],
        }]}}));
        assert_eq!(c.definition("D").unwrap()["extra"], json!([null]));
    }

    #[test]
    fn setters_fill_absent_and_null_fields() {
        for autoexec in [
            json!({}),
            json!({"argv": null, "artifact_definitions": null}),
            one_def(json!({"name": "Collector", "parameters": null, "sources": null})),
        ] {
            let mut c = parse(json!({ "autoexec": autoexec }));
            c.set_param("Format", json!("csv"));
            c.set_collector_query("SELECT 1 FROM scope()".into());
            assert_eq!(c.param_text("Format"), "csv");
            assert_eq!(c.collector_query(), "SELECT 1 FROM scope()");
            assert_eq!(c.definition_names(), ["Collector"]);
            assert!(CollectorConfig::parse(&c.to_bytes()).is_ok());
        }
    }

    /// `put_definition` takes any value, so the accessors cannot rely on what `parse` checked.
    #[test]
    fn accessors_tolerate_a_malformed_definition() {
        let mut c = parse(json!({"autoexec": {}}));
        c.put_definition(json!({"name": "Collector", "sources": [1], "parameters": [
            1, {"name": "Artifacts", "default": 5}, {"name": "Parameters", "default": "[1]"}
        ]}));
        assert!(c.artifacts().is_empty());
        assert!(c.artifact_args().is_empty());
        assert_eq!(c.collector_query(), "");
        assert_eq!(semantically_equal(&c, &c), Ok(()));
    }

    #[test]
    fn missing_null_and_empty_types_are_equal() {
        let typed = |kind: Value| {
            parse(json!({"autoexec": one_def(
                json!({"name": "D", "parameters": [{"name": "P", "type": kind}]})
            )}))
        };
        let untyped = parse(json!({"autoexec": one_def(
            json!({"name": "D", "parameters": [{"name": "P"}]})
        )}));
        for kind in [json!(null), json!("")] {
            assert_eq!(semantically_equal(&untyped, &typed(kind.clone())), Ok(()));
            assert_eq!(semantically_equal(&typed(kind), &untyped), Ok(()));
        }
        assert_eq!(
            semantically_equal(&typed(json!("json_array")), &untyped),
            Err("D.P.type differs".into())
        );
    }

    #[test]
    fn param_text_shows_scalars() {
        for (default, text) in [
            (json!(5), "5"),
            (json!(false), "false"),
            (json!(null), ""),
            (json!("Y"), "Y"),
            (json!({"password": ""}), r#"{"password":""}"#),
        ] {
            assert_eq!(with_param("P", default).param_text("P"), text);
        }
    }

    #[test]
    fn lists_are_read_from_text_or_real_json() {
        let real = with_param("Artifacts", json!(["A", "B"]));
        let text = with_param("Artifacts", json!(r#"["A","B"]"#));
        assert_eq!(real.artifacts(), ["A", "B"]);
        assert_eq!(text.artifacts(), ["A", "B"]);
        let args = with_param("Parameters", json!({"A": {"x": "Y"}}));
        assert_eq!(args.artifact_args()["A"]["x"], "Y");
    }

    #[test]
    fn setters_write_what_the_getters_read() {
        let mut c = parse(json!({"autoexec": {}}));
        c.set_argv(vec!["a".into(), "b".into()]);
        c.set_artifacts(&["A".into(), "B".into()]);
        let mut args = Map::new();
        args.insert("A".into(), json!({"x": "Y"}));
        c.set_artifact_args(&args);
        assert_eq!(c.argv(), ["a", "b"]);
        assert_eq!(c.artifacts(), ["A", "B"]);
        assert_eq!(c.artifact_args(), args);
        // Velociraptor holds both as JSON inside a string, typed so it decodes them.
        assert!(c.param("Artifacts").is_some_and(Value::is_string));
        assert!(c.param("Parameters").is_some_and(Value::is_string));
        let def = c.definition("Collector").unwrap();
        assert_eq!(def["parameters"][0]["type"], "json_array");
        assert_eq!(def["parameters"][1]["type"], "json");
    }

    #[test]
    fn definitions_are_replaced_in_place_appended_and_removed() {
        let mut c = sample();
        c.put_definition(json!({"name": "Collector", "description": "new"}));
        c.put_definition(json!({"name": "Extra"}));
        assert_eq!(
            c.definition_names(),
            [
                "Custom.TSIR.SystemOverview",
                "Collector",
                "Generic.Utils.FetchBinary",
                "Extra"
            ]
        );
        assert_eq!(c.definition("Collector").unwrap()["description"], "new");
        c.remove_definition("Collector");
        assert!(c.definition("Collector").is_none());
        assert_eq!(c.definition_names().len(), 3);
    }

    #[test]
    fn new_query_replaces_the_split_queries() {
        let mut c = parse(json!({"autoexec": {"artifact_definitions": [
            {"name": "Collector", "sources": [{"name": "s", "query": "old", "queries": ["old"]}]}
        ]}}));
        c.set_collector_query("new".into());
        let source = &c.definition("Collector").unwrap()["sources"][0];
        assert_eq!(source, &json!({"name": "s", "query": "new"}));
    }

    #[test]
    fn equality_ignores_number_vs_text() {
        for (a, b) in [
            (json!(0), json!("0")),
            (json!(null), json!("")),
            (json!(false), json!("false")),
            (
                json!({"a": "", "b": 1}),
                json!("{\n \"b\": 1, \"a\": \"\"\n}"),
            ),
        ] {
            let (a, b) = (with_param("P", a), with_param("P", b));
            assert_eq!(semantically_equal(&a, &b), Ok(()));
            assert_eq!(semantically_equal(&b, &a), Ok(()));
        }
    }

    #[test]
    fn equality_ignores_what_velociraptor_adds_or_drops() {
        let readback = edited(|a| {
            a["org_id"] = json!("root");
            let defs = a["artifact_definitions"].as_array_mut().unwrap();
            for def in defs {
                let def = def.as_object_mut().unwrap();
                def.insert("built_in".into(), json!(true));
                def.remove("tools");
                def.remove("export");
                for source in def["sources"].as_array_mut().unwrap() {
                    let source = source.as_object_mut().unwrap();
                    source.remove("notebook");
                    source.remove("queries");
                    if source.get("precondition") == Some(&json!("")) {
                        source.remove("precondition");
                    }
                    let query = source["query"].as_str().unwrap().trim().to_owned();
                    source["query"] = json!(format!("\n{query}\n\n"));
                }
            }
            // An empty default is left out entirely.
            a["artifact_definitions"][1]["parameters"][7]
                .as_object_mut()
                .unwrap()
                .remove("default");
            a["artifact_definitions"][1]["parameters"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name": "Added", "default": "x"}));
        });
        assert_eq!(semantically_equal(&sample(), &readback), Ok(()));
    }

    #[test]
    fn inequality_names_field_not_value() {
        let a = with_param("encryption_args", json!(r#"{"password":"SECRET1"}"#));
        let b = with_param("encryption_args", json!(r#"{"password":"SECRET2"}"#));
        let err = semantically_equal(&a, &b).unwrap_err();
        assert!(err.contains("Collector.encryption_args"), "{err}");
        assert!(!err.contains("SECRET"), "{err}");
    }

    #[test]
    fn inequality_is_found_and_located() {
        type Change = fn(&mut Value);
        let cases: [(Change, &str); 10] = [
            (
                |a| {
                    let param = &mut a["artifact_definitions"][1]["parameters"][0];
                    param.as_object_mut().unwrap().remove("type");
                },
                "Collector.Artifacts.type",
            ),
            (|a| a["argv"] = json!(["SECRET"]), "argv"),
            (
                |a| a["artifact_definitions"].as_array_mut().unwrap().swap(0, 2),
                "artifact_definitions",
            ),
            (
                |a| {
                    a["artifact_definitions"].as_array_mut().unwrap().pop();
                },
                "artifact_definitions",
            ),
            (
                |a| {
                    let params = &mut a["artifact_definitions"][1]["parameters"];
                    params.as_array_mut().unwrap().remove(0);
                },
                "Collector.Artifacts",
            ),
            (
                |a| a["artifact_definitions"][1]["export"] = json!("SECRET"),
                "Collector.export",
            ),
            (
                |a| a["artifact_definitions"][1]["sources"][0]["query"] = json!("SECRET"),
                "Collector.sources[0].query",
            ),
            (
                |a| a["artifact_definitions"][0]["sources"][2]["precondition"] = json!(""),
                "Custom.TSIR.SystemOverview.sources[2].precondition",
            ),
            (
                |a| a["artifact_definitions"][0]["sources"][0]["name"] = json!("SECRET"),
                "Custom.TSIR.SystemOverview.sources[0].name",
            ),
            (
                |a| {
                    let sources = &mut a["artifact_definitions"][0]["sources"];
                    sources.as_array_mut().unwrap().pop();
                },
                "Custom.TSIR.SystemOverview.sources",
            ),
        ];
        for (change, location) in cases {
            let err = semantically_equal(&sample(), &edited(change)).unwrap_err();
            assert!(err.starts_with(location), "{location}: {err}");
            assert!(!err.contains("SECRET"), "{err}");
        }
    }

    #[test]
    fn everything_that_affects_execution_is_compared() {
        let make = |field: &str, value: Value| {
            parse(json!({"autoexec": {"artifact_definitions": [{"name": "D", field: value}]}}))
        };
        for (field, value, empty) in [
            (
                "precondition",
                json!("SELECT 'SECRET' FROM scope()"),
                json!(""),
            ),
            ("export", json!("LET X <= 'SECRET'"), json!("")),
            ("type", json!("SECRET"), json!("")),
            ("impersonate", json!("SECRET"), json!("")),
            ("aliases", json!(["SECRET"]), json!([])),
            ("imports", json!(["SECRET"]), json!([])),
            ("required_permissions", json!(["SECRET"]), json!([])),
            ("implied_permissions", json!(["SECRET"]), json!([])),
            ("tools", json!([{"name": "SECRET"}]), json!([])),
            (
                "resources",
                json!({"timeout": 5}),
                json!({"timeout": 0, "cpu_limit": 0.0}),
            ),
        ] {
            let set = make(field, value.clone());
            assert_eq!(semantically_equal(&set, &set), Ok(()));
            // Velociraptor leaves out what is empty.
            let without = make("name", json!("D"));
            for unset in [&without, &make(field, empty), &make(field, Value::Null)] {
                assert_eq!(semantically_equal(unset, &without), Ok(()), "{field}");
                assert_eq!(semantically_equal(&without, unset), Ok(()), "{field}");
                for (a, b) in [(&set, unset), (unset, &set)] {
                    let err = semantically_equal(a, b).unwrap_err();
                    assert_eq!(err, format!("D.{field} differs"));
                }
            }
        }
        let tool = |tool: Value| make("tools", json!([tool]));
        let plain = tool(json!({"name": "T", "url": "", "serve_locally": false}));
        assert_eq!(
            semantically_equal(&plain, &tool(json!({"name": "T"}))),
            Ok(())
        );
        let other = tool(json!({"name": "T", "url": "u"}));
        assert!(semantically_equal(&plain, &other).is_err());
        let limit = |n: Value| make("resources", json!({"cpu_limit": n}));
        assert_eq!(
            semantically_equal(&limit(json!(5)), &limit(json!(5.0))),
            Ok(())
        );
    }

    #[test]
    fn a_precondition_that_is_not_text_is_refused() {
        let config = json!({"autoexec": {"artifact_definitions": [
            {"name": "D", "precondition": ["SECRET"]}
        ]}});
        let err = refusal(config.to_string().as_bytes());
        assert!(
            matches!(&err, Error::Malformed(at) if at == "D.precondition"),
            "{err:?}"
        );
    }

    #[test]
    fn sources_given_only_as_query_lists_are_compared() {
        let make = |q: &str| {
            parse(json!({"autoexec": {"artifact_definitions": [
                {"name": "D", "sources": [{"queries": [q]}]}
            ]}}))
        };
        assert_eq!(semantically_equal(&make("a"), &make(" a\n")), Ok(()));
        assert!(semantically_equal(&make("a"), &make("b")).is_err());
    }

    #[test]
    #[ignore = "needs VELOREPACK_INTENDED and VELOREPACK_READBACK"]
    fn real_velociraptor_readback() {
        let load = |var: &str| {
            let bytes = std::fs::read(std::env::var(var).expect(var)).unwrap();
            CollectorConfig::parse(&bytes).unwrap_or_else(|e| panic!("{var}: {e}"))
        };
        let intended = load("VELOREPACK_INTENDED");
        let readback = load("VELOREPACK_READBACK");
        assert_eq!(semantically_equal(&intended, &readback), Ok(()));
    }
}
