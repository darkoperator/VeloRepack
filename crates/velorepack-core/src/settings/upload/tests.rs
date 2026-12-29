use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde_json::{Value, json};

use super::super::fixtures::{PEM, cat, read, upgraded};
use super::super::{Change, Problem, changes};
use super::*;
use crate::config::semantically_equal;
use crate::test_support::{KEY_TEXT, pem, private_key, private_key_der};

const SECRET: &str = "hunter2-secret";

/// The fixture as some release built it for this destination.
fn collector(destination: Destination, args: Value) -> CollectorConfig {
    with_query(cat().collector_query(destination), args)
}

fn with_query(query: String, args: Value) -> CollectorConfig {
    let mut c = upgraded();
    c.set_collector_query(query);
    c.set_param("target_args", args);
    c
}

fn args_text(args: Value) -> Value {
    json!(args.to_string())
}

fn written(c: &CollectorConfig) -> Value {
    serde_json::from_str(c.param("target_args").unwrap().as_str().unwrap()).unwrap()
}

/// Changes the settings of `c` and writes them back.
fn edit(c: &mut CollectorConfig, change: impl FnOnce(&mut Settings, &Settings)) {
    let before = read(c);
    let mut s = before.clone();
    change(&mut s, &before);
    s.apply(c, cat());
}

fn gcs_key() -> String {
    json!({"type": "service_account", "project_id": "p", "private_key": SECRET}).to_string()
}

/// Each part of a key behind its length.
fn framed(parts: &[&[u8]]) -> Vec<u8> {
    let part = |part: &&[u8]| [&(part.len() as u32).to_be_bytes(), *part].concat();
    parts.iter().flat_map(part).collect()
}

/// A number of this many bytes whose first bit is set, so that it needs a zero byte ahead.
fn number(len: usize) -> Vec<u8> {
    [&[0][..], &vec![0x87; len]].concat()
}

/// The parts of a made-up host key that follow its type.
fn key_values(kind: &str) -> Vec<Vec<u8>> {
    let point = |len| [&[4][..], &vec![7; len]].concat();
    match kind {
        "ssh-rsa" => vec![vec![1, 0, 1], number(256)],
        "ssh-dss" => vec![number(128), number(20), number(128), number(128)],
        "ecdsa-sha2-nistp256" => vec![b"nistp256".into(), point(64)],
        "ecdsa-sha2-nistp384" => vec![b"nistp384".into(), point(96)],
        "ecdsa-sha2-nistp521" => vec![b"nistp521".into(), point(132)],
        _ => vec![vec![7; 32]],
    }
}

fn blob_of(kind: &str, values: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = vec![kind.as_bytes()];
    parts.extend(values.iter().map(Vec::as_slice));
    framed(&parts)
}

fn key_blob(kind: &str) -> Vec<u8> {
    blob_of(kind, &key_values(kind))
}

fn host_key(kind: &str) -> String {
    format!("{kind} {}", BASE64_STANDARD.encode(key_blob(kind)))
}

/// Arguments that are complete and well formed, with every field given.
fn complete(destination: Destination) -> Vec<(&'static str, String)> {
    let all: &[(&str, &str)] = match destination {
        Destination::Zip => &[],
        Destination::S3 => &[
            ("bucket", "b"),
            ("credentialsKey", SECRET),
            ("credentialsSecret", SECRET),
            ("credentialsToken", SECRET),
            ("region", "eu-west-1"),
            ("endpoint", "https://s3.example.com:9000"),
            ("s3UploadRoot", "cases/"),
            ("serverSideEncryption", "aws:kms"),
            ("kmsEncryptionKey", SECRET),
            ("noverifycert", "true"),
        ],
        Destination::Gcs => &[("bucket", "b"), ("GCSKey", "key")],
        Destination::Azure => &[("sas_url", "https://a.example.com/c?sig=hunter2-secret")],
        Destination::Smb => &[
            ("server_address", r"\\srv\share"),
            ("username", "up"),
            ("password", SECRET),
        ],
        Destination::Sftp => &[
            ("endpoint", "sftp.example.com:22"),
            ("user", "up"),
            ("privatekey", "key"),
            ("path", "/in"),
            ("hostkey", "key"),
        ],
        Destination::WebDav => &[
            ("url", "https://dav.example.com/in"),
            ("basic_auth_user", "up"),
            ("basic_auth_password", SECRET),
            ("user_agent", "x"),
        ],
    };
    let value = |name: &str, value: &str| match name {
        "GCSKey" => gcs_key(),
        "privatekey" => private_key(),
        "hostkey" => host_key("ecdsa-sha2-nistp256"),
        _ => value.to_owned(),
    };
    all.iter().map(|(n, v)| (*n, value(n, v))).collect()
}

/// The fixture's settings switched to this destination with these arguments.
fn switched(destination: Destination, args: &[(&'static str, String)]) -> (Settings, Settings) {
    let before = read(&upgraded());
    let mut s = before.clone();
    s.set_destination(&before, Some(destination));
    for (name, value) in args {
        s.set_upload_arg(&before, name, value);
    }
    (before, s)
}

fn found(now: &Settings, before: &Settings, field: Field) -> Vec<(bool, String)> {
    let problems = now.validate(before).into_iter();
    let here = problems.filter(|p| p.field == field);
    here.map(|p| (p.blocking, p.text)).collect()
}

/// The problems of one argument after replacing it in complete ones.
fn with_value(d: Destination, name: &'static str, value: &str) -> Vec<bool> {
    let mut args = complete(d);
    args.retain(|(n, _)| *n != name);
    args.push((name, value.into()));
    let (before, s) = switched(d, &args);
    let found = found(&s, &before, Field::Upload(name));
    found.into_iter().map(|(blocking, _)| blocking).collect()
}

const BLOCKS: &[bool] = &[true];
const WARNS: &[bool] = &[false];
const FINE: &[bool] = &[];

#[test]
fn fields_follow_the_schema() {
    for destination in Destination::ALL {
        let fields = upload_fields(destination);
        let given: Vec<_> = complete(destination).into_iter().map(|(n, _)| n).collect();
        assert_eq!(fields.iter().map(|f| f.name).collect::<Vec<_>>(), given);
        // Every argument that the query reads, and no other.
        let query = cat().collector_query(destination);
        for field in fields {
            assert!(
                query
                    .to_lowercase()
                    .contains(&format!("args.{}", field.name).to_lowercase())
            );
        }
    }
    let secret: BTreeSet<&str> = Destination::ALL
        .into_iter()
        .flat_map(upload_fields)
        .filter(|f| f.secret)
        .map(|f| f.name)
        .collect();
    let expected = [
        "GCSKey",
        "basic_auth_password",
        "credentialsKey",
        "credentialsSecret",
        "credentialsToken",
        "kmsEncryptionKey",
        "password",
        "privatekey",
        "sas_url",
    ];
    assert_eq!(secret.into_iter().collect::<Vec<_>>(), expected);
}

#[test]
fn reads_each_destination() {
    for destination in Destination::ALL {
        let args = args_text(json!({"bucket": "b", "mine": 5}));
        let upload = read(&collector(destination, args)).upload.unwrap();
        assert_eq!(upload.destination, destination);
        assert_eq!(upload.value("bucket"), "b");
        assert_eq!(upload.value("mine"), "5");
    }
    // As 0.74.5 built it, before WebDAV existed.
    let base = cat().collector_query(Destination::S3);
    let old = cat()
        .queries(Destination::S3)
        .into_iter()
        .find(|q| *q != base);
    let c = with_query(old.unwrap().into(), json!("{}"));
    assert_eq!(read(&c).upload.unwrap().destination, Destination::S3);
}

#[test]
fn unchanged_destination_is_byte_identical() {
    for args in [
        json!("{ \"bucket\" : \"b\", \"noverifycert\": \"Y\", \"mine\": [1], \"region\": \"\" }"),
        json!({"bucket": "b", "noverifycert": true, "mine": null, "endpoint": 7}),
        json!(""),
        json!(null),
    ] {
        for query in cat().queries(Destination::S3) {
            let before = with_query(query.into(), args.clone());
            let mut after = before.clone();
            edit(&mut after, |s, _| s.output_folder = r"D:\Out".into());
            assert_eq!(after.param("target_args"), before.param("target_args"));
            assert_eq!(after.collector_query(), before.collector_query());
            edit(&mut after, |s, _| s.output_folder.clear());
            assert!(after.to_bytes() == before.to_bytes());
        }
    }
}

#[test]
fn editing_one_argument_leaves_the_others_as_they_were() {
    let args =
        json!({"bucket": "b", "noverifycert": "Y", "mine": [1], "region": "", "endpoint": 7});
    let mut c = collector(Destination::S3, args_text(args));
    edit(&mut c, |s, before| s.set_upload_arg(before, "bucket", "c"));
    assert_eq!(
        written(&c),
        json!({"bucket": "c", "noverifycert": "Y", "mine": [1], "region": "", "endpoint": 7})
    );
    edit(&mut c, |s, before| s.set_upload_arg(before, "endpoint", ""));
    assert!(written(&c).get("endpoint").is_none());
    edit(&mut c, |s, before| {
        s.set_upload_arg(before, "noverifycert", "false")
    });
    assert_eq!(written(&c)["noverifycert"], json!(false));
    edit(&mut c, |s, before| {
        s.set_upload_arg(before, "noverifycert", "true")
    });
    assert_eq!(written(&c)["noverifycert"], json!(true));
    assert_eq!(written(&c)["mine"], json!([1]));
}

/// VQL takes any text that is not empty for true, even "N".
#[test]
fn a_switch_is_read_the_way_the_query_does() {
    for (value, on) in [
        (json!(true), "true"),
        (json!("Y"), "true"),
        (json!("N"), "true"),
        (json!("false"), "true"),
        (json!(false), "false"),
        (json!(""), "false"),
        (json!(null), "false"),
    ] {
        let mut c = collector(Destination::S3, args_text(json!({"noverifycert": value})));
        let original = c.clone();
        assert_eq!(
            read(&c).upload.unwrap().value("noverifycert"),
            on,
            "{value}"
        );
        // Switching it twice is no change.
        edit(&mut c, |s, before| {
            let other = if on == "true" { "false" } else { "true" };
            s.set_upload_arg(before, "noverifycert", other);
            assert!(s != before);
            s.set_upload_arg(before, "noverifycert", on);
            assert!(s == before);
        });
        assert!(c == original);
    }
}

#[test]
fn switching_uses_the_base_query_and_only_its_fields() {
    let mut c = collector(
        Destination::S3,
        args_text(json!({"bucket": "b", "credentialsKey": SECRET, "mine": 1})),
    );
    for destination in Destination::ALL.into_iter().skip(1).rev() {
        let args = complete(destination);
        edit(&mut c, |s, before| {
            s.set_destination(before, None);
            assert!(s == before, "there is no query of its own to go back to");
            s.set_destination(before, Some(destination));
            for (name, value) in &args {
                s.set_upload_arg(before, name, value);
            }
            s.set_upload_arg(before, "no_such_field", "x");
        });
        assert_eq!(c.collector_query(), cat().collector_query(destination));
        let expected: Map<String, Value> = args
            .into_iter()
            .map(|(name, value)| {
                let is_switch = name == "noverifycert";
                (
                    name.to_owned(),
                    if is_switch { json!(true) } else { json!(value) },
                )
            })
            .collect();
        assert_eq!(written(&c), Value::Object(expected), "{destination:?}");
        assert_eq!(read(&c).upload.unwrap().destination, destination);
    }
    edit(&mut c, |s, before| {
        s.set_destination(before, Some(Destination::Zip))
    });
    assert_eq!(c.param("target_args"), Some(&json!("{}")));
}

#[test]
fn empty_arguments_are_left_out() {
    let mut c = upgraded();
    edit(&mut c, |s, before| {
        s.set_destination(before, Some(Destination::S3));
        s.set_upload_arg(before, "bucket", "b");
        s.set_upload_arg(before, "region", "x");
        s.set_upload_arg(before, "region", "");
        s.set_upload_arg(before, "noverifycert", "true");
        s.set_upload_arg(before, "noverifycert", "false");
    });
    assert_eq!(written(&c), json!({"bucket": "b"}));
}

#[test]
fn switching_back_restores_the_original_args() {
    let args = json!({"bucket": "b", "noverifycert": "Y", "mine": [1]});
    let original = collector(Destination::S3, args_text(args));
    let mut c = original.clone();
    edit(&mut c, |s, before| {
        s.set_destination(before, Some(Destination::Sftp));
        s.set_upload_arg(before, "user", "up");
        s.set_destination(before, Some(Destination::S3));
        assert!(s == before);
    });
    assert!(c.to_bytes() == original.to_bytes());
}

#[test]
fn a_custom_query_is_kept_until_a_destination_is_chosen() {
    let query = format!(
        "{}\nSELECT 1 FROM scope()",
        cat().collector_query(Destination::S3)
    );
    let edited = with_query(query, args_text(json!({"bucket": "b"})));
    // The query is a standard one, but it is not all that runs.
    let mut second = collector(Destination::Zip, json!("{}"));
    let mut def = second.definition(COLLECTOR).unwrap().clone();
    def["export"] = json!("LET X <= upload_s3(file='x')");
    second.put_definition(def);
    for original in [edited, second] {
        assert_eq!(read(&original).upload, None);
        let mut c = original.clone();
        edit(&mut c, |s, before| {
            s.set_upload_arg(before, "bucket", "x");
            s.set_destination(before, Some(Destination::Azure));
            s.set_destination(before, None);
            assert!(s == before);
        });
        assert!(c.to_bytes() == original.to_bytes());

        let mut chosen = Settings::read(&c, cat());
        edit(&mut c, |s, before| {
            s.set_destination(before, Some(Destination::Azure));
            s.set_upload_arg(before, "sas_url", "https://a.example.com/c");
            chosen = s.clone();
        });
        assert_eq!(
            c.collector_query(),
            cat().collector_query(Destination::Azure)
        );
        assert_eq!(c.definition(COLLECTOR).unwrap().get("export"), None);
        assert_eq!(written(&c), json!({"sas_url": "https://a.example.com/c"}));
        assert!(read(&c) == chosen);
        // The other parameters are still there.
        for name in ["Format", "Artifacts", "Parameters", "FilenameTemplate"] {
            assert_eq!(c.param(name), original.param(name), "{name}");
        }
    }
}

#[test]
fn an_absent_parameter_is_added_with_its_type() {
    let mut c = upgraded();
    let mut def = c.definition(COLLECTOR).unwrap().clone();
    let params = def["parameters"].as_array_mut().unwrap();
    params.retain(|p| p["name"] != "target_args");
    c.put_definition(def);
    edit(&mut c, |s, before| {
        s.set_destination(before, Some(Destination::Azure));
        s.set_upload_arg(before, "sas_url", "https://a.example.com/c");
    });
    let def = c.definition(COLLECTOR).unwrap();
    let param = def["parameters"].as_array().unwrap().last().unwrap();
    assert_eq!(
        (&param["name"], &param["type"]),
        (&json!("target_args"), &json!("json"))
    );
}

#[test]
fn what_is_written_reads_back() {
    for destination in Destination::ALL {
        let mut c = upgraded();
        let (_, s) = switched(destination, &complete(destination));
        s.apply(&mut c, cat());
        assert!(read(&c) == s, "{destination:?}");
        let again = CollectorConfig::parse(&c.to_bytes()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(semantically_equal(&c, &again), Ok(()));
        let blocking = |p: &Problem| p.blocking;
        assert!(
            !s.validate(&read(&upgraded())).iter().any(blocking),
            "{destination:?}"
        );
    }
}

#[test]
fn required_fields_block() {
    for destination in Destination::ALL {
        for field in upload_fields(destination) {
            for value in ["", "  "] {
                let mut args = complete(destination);
                args.retain(|(n, _)| *n != field.name);
                args.push((field.name, value.into()));
                let (before, s) = switched(destination, &args);
                let missing = (true, format!("{} is required.", field.label));
                let found = found(&s, &before, Field::Upload(field.name));
                assert_eq!(found.contains(&missing), field.required, "{}", field.name);
            }
        }
    }
    // Also if the collector came like that.
    let s = read(&collector(Destination::Smb, json!("{}")));
    for name in ["server_address", "username", "password"] {
        assert!(found(&s, &s, Field::Upload(name))[0].0, "{name}");
    }
}

#[test]
fn field_forms() {
    use Destination::*;
    for (destination, name) in [(Azure, "sas_url"), (WebDav, "url")] {
        for value in [
            "https://x.example.com/c?sp=c&sig=x",
            "HTTPS://x",
            "https://[::1]:8443/x",
            "https://10.0.0.1:443",
        ] {
            assert_eq!(with_value(destination, name, value), FINE, "{value}");
        }
        assert_eq!(with_value(destination, name, "http://x/c"), WARNS);
        for value in [
            "x.example.com/c",
            "ftp://x/c",
            "https://",
            "https:///c",
            "https://?sig=x",
            "https://:443/c",
            "https://x:abc/",
            "https://x:0/",
            "https://a b/c",
            "https:x",
            " https://x/c",
            "https://up:pw@x/c",
        ] {
            assert_eq!(with_value(destination, name, value), BLOCKS, "{value}");
        }
    }

    for value in [
        r"\\srv\share",
        r"\\srv:445\share",
        r"\\10.0.0.1:445\up$",
        r"\\srv\a share",
        r"\\srv\share\sub",
        r"\\srv:445\share\a folder\sub.2",
    ] {
        assert_eq!(with_value(Smb, "server_address", value), FINE, "{value}");
    }
    for value in [
        r"srv\share",
        r"\\srv",
        r"\\srv\",
        r"\\\share",
        r"\\srv\share\",
        r"\\srv\share\\sub",
        r"\\srv\share\sub\",
        r"\\srv\share\..\sub",
        r"\\srv\share\a:b",
        r"\\srv\share/sub",
        r"\\srv:0\share",
        r"\\srv:x\share",
        "//srv/share",
        r"C:\share",
        r"\\srv\a|b",
        "https://srv/share",
    ] {
        assert_eq!(with_value(Smb, "server_address", value), BLOCKS, "{value}");
    }

    for value in ["srv:22", "10.0.0.1:2222", "[::1]:22"] {
        assert_eq!(with_value(Sftp, "endpoint", value), FINE, "{value}");
    }
    for value in [
        "srv",
        "srv:",
        ":22",
        "srv:0",
        "srv:65536",
        "srv:+22",
        "sftp://srv:22",
        "a@srv:22",
        "::1:22",
        "s v:22",
    ] {
        assert_eq!(with_value(Sftp, "endpoint", value), BLOCKS, "{value}");
    }

    for value in ["https://minio.example.com:9000", "s3.example.com"] {
        assert_eq!(with_value(S3, "endpoint", value), FINE, "{value}");
    }
    assert_eq!(with_value(S3, "endpoint", "http://minio:9000"), WARNS);
    assert_eq!(with_value(S3, "endpoint", "https://up:pw@minio"), BLOCKS);

    for value in [
        "{}",
        "x",
        r#"{"project_id": ""}"#,
        r#"{"project_id": 5}"#,
        r#"["project_id"]"#,
    ] {
        assert_eq!(with_value(Gcs, "GCSKey", value), BLOCKS, "{value}");
    }
}

/// A made-up OpenSSH key in its binary form.
fn openssh(cipher: &str, keys: u32) -> Vec<u8> {
    openssh_with(cipher, cipher, "", keys)
}

fn openssh_with(cipher: &str, derivation: &str, options: &str, keys: u32) -> Vec<u8> {
    openssh_of("ssh-ed25519", [cipher, derivation, options], keys)
}

fn openssh_of(kind: &str, encryption: [&str; 3], keys: u32) -> Vec<u8> {
    let start = framed(&encryption.map(str::as_bytes));
    let end = framed(&[&key_blob(kind), &[7; 136]]);
    [b"openssh-key-v1\0", &start[..], &keys.to_be_bytes(), &end].concat()
}

#[test]
fn private_key_forms() {
    let check = |value: &str| with_value(Destination::Sftp, "privatekey", value);
    let der = private_key_der();
    let long = [&[0x30, 0x82, 1, 3, 2, 1, 0][..], &[7; 256]].concat();
    let openssh_label = "OPENSSH PRIVATE KEY";
    let mut good = vec![
        pem("PRIVATE KEY", &long),
        pem(openssh_label, &openssh("none", 1)),
        // Go ignores blanks in the body.
        private_key().replace(KEY_TEXT, &format!("\t{KEY_TEXT} ")),
        // Some tools say more about the key first.
        format!("Bag Attributes\n    localKeyID: 01\n{}", private_key()),
    ];
    for kind in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
        good.push(pem(kind, &der));
    }
    for value in good {
        assert_eq!(check(&value), FINE, "{value}");
        assert_eq!(check(&value.replace('\n', "\r\n")), FINE, "{value}");
        assert_eq!(check(value.trim_end()), FINE, "{value}");
    }

    let headers = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n";
    let old = pem("RSA PRIVATE KEY", &[7; 40]).replacen("-----\n", &format!("-----\n{headers}"), 1);
    for value in [
        pem("ENCRYPTED PRIVATE KEY", &der),
        old.replace('\n', "\r\n"),
        old,
        pem(openssh_label, &openssh("aes256-ctr", 1)),
        pem(openssh_label, &openssh_with("none", "bcrypt", "salt", 1)),
    ] {
        let mut args = complete(Destination::Sftp);
        args[2].1 = value;
        let (before, s) = switched(Destination::Sftp, &args);
        let found = found(&s, &before, Field::Upload("privatekey"));
        assert!(
            matches!(&found[..], [(true, text)] if text.contains("passphrase")),
            "{found:?}"
        );
    }

    let key = private_key();
    let body = key.lines().nth(1).unwrap();
    let with_body = |new: &str| key.replace(body, new);
    let cut = |bytes: &[u8]| bytes[..bytes.len() - 1].to_vec();
    for value in [
        "PuTTY-User-Key-File-3: ssh-ed25519".to_owned(),
        PEM.to_owned(),
        // Go reads the first block only.
        format!("{PEM}{key}"),
        key.replace("-----END PRIVATE KEY-----", ""),
        key.replace("END PRIVATE", "END RSA PRIVATE"),
        key.replace("PRIVATE", "PUBLIC"),
        key.replace('\n', " "),
        format!("x{key}"),
        // Not base64, or not all of it.
        with_body(""),
        with_body("!!!"),
        with_body(&format!("{body}!!!")),
        with_body(&format!("{body}====")),
        with_body(&body[1..]),
        with_body(&body[..body.len() - 4]),
        // Base64 of something else.
        pem("PRIVATE KEY", b"some text"),
        pem("PRIVATE KEY", &cut(&der)),
        pem("PRIVATE KEY", &[&der[..], &[0]].concat()),
        pem("PRIVATE KEY", &cut(&long)),
        pem("PRIVATE KEY", &[0x30, 0]),
        pem("PRIVATE KEY", &[0x30, 0x80, 2, 1, 0]),
        pem("PRIVATE KEY", &[0x30, 0x89, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
        pem("PRIVATE KEY", &openssh("none", 1)),
        pem(openssh_label, &der),
        pem(openssh_label, &cut(&openssh("none", 1))),
        pem(openssh_label, &openssh("none", 2)),
        pem(openssh_label, &openssh_with("none", "none", "salt", 1)),
        pem(openssh_label, b"openssh-key-v1\0"),
        // A line that is no base64 after a good one.
        pem("PRIVATE KEY", &long).replacen("\nBwc", "\n!!!:garbage\nBwc", 1),
        // Labels that Velociraptor doesn't know.
        pem("DSA PRIVATE KEY", &der),
        // DSA again, in the two newer forms.
        pem(
            "PRIVATE KEY",
            b"\x30\x0e\x02\x01\x00\x30\x09\x06\x07\x2a\x86\x48\xce\x38\x04\x01",
        ),
        pem(
            openssh_label,
            &openssh_of("ssh-dss", ["none", "none", ""], 1),
        ),
        pem("MADE UP PRIVATE KEY", &der),
        pem("ANY PRIVATE KEY", &der),
    ] {
        assert_eq!(check(&value), BLOCKS, "{value}");
    }
}

/// A made-up key whose body has several lines.
fn long_key() -> String {
    let der = [&[0x30, 0x82, 1, 3, 2, 1, 0][..], &[7; 256]].concat();
    pem("PRIVATE KEY", &der)
}

/// The key with this text put in as its line number `at`. Line 0 is the BEGIN line.
fn with_line(at: usize, text: &str) -> String {
    let key = long_key();
    let mut lines: Vec<&str> = key.lines().collect();
    lines.insert(at, text);
    lines.join("\n") + "\n"
}

fn check_key(value: &str) -> Vec<bool> {
    with_value(Destination::Sftp, "privatekey", value)
}

#[test]
fn a_colon_line_within_the_body_is_refused() {
    let end = long_key().lines().count() - 1;
    for line in ["!!!:garbage", "Comment: late", ":"] {
        for at in [2, 3, end] {
            let key = with_line(at, line);
            assert_eq!(check_key(&key), BLOCKS, "{key}");
            assert_eq!(check_key(&key.replace('\n', "\r\n")), BLOCKS, "{key}");
        }
    }
}

#[test]
fn headers_end_where_the_body_starts() {
    for good in [
        "Comment: x\n",
        "Comment: x",
        "Comment: x\nOther:y\n",
        "Comment: x\nOther:y",
        // Only a blank line.
        "",
        // The last one of a name counts.
        "Proc-Type: 4,ENCRYPTED\nProc-Type: 4,CLEAR\n",
        "Comment: ENCRYPTED",
    ] {
        let key = with_line(1, good);
        assert_eq!(check_key(&key), FINE, "{key}");
        assert_eq!(check_key(&key.replace('\n', "\r\n")), FINE, "{key}");
    }
    for bad in [
        // A blank line starts the body.
        "\nComment: x",
        "Comment: x\n\nOther: y",
        // A value goes on in the next line.
        "Comment: x\n  more of it",
    ] {
        let key = with_line(1, bad);
        assert_eq!(check_key(&key), BLOCKS, "{key}");
    }
    let begin = long_key().lines().next().unwrap().to_owned();
    let end = begin.replace("BEGIN", "END");
    assert_eq!(check_key(&format!("{begin}\nComment: x\n{end}\n")), BLOCKS);
}

#[test]
fn encrypted_headers_are_named_with_and_without_the_blank_line() {
    for headers in [
        "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n",
        "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00",
        " Proc-Type : 4,ENCRYPTED\n",
    ] {
        let mut args = complete(Destination::Sftp);
        args[2].1 = with_line(1, headers);
        let (before, s) = switched(Destination::Sftp, &args);
        let found = found(&s, &before, Field::Upload("privatekey"));
        assert!(
            matches!(&found[..], [(true, text)] if text.contains("passphrase")),
            "{headers}: {found:?}"
        );
    }
}

#[test]
fn text_around_the_key_is_ignored() {
    let key = long_key();
    let begin = key.lines().next().unwrap();
    for good in [
        format!("some text\nwith: a colon\n\n{key}"),
        format!("{key}some text\nwith: a colon\n"),
        // A BEGIN line without its end.
        format!("{begin}\n{key}"),
        format!("{key}{begin}\n"),
        key.replace("-----\n", "----- \t\n"),
    ] {
        assert_eq!(check_key(&good), FINE, "{good}");
        assert_eq!(check_key(&good.replace('\n', "\r\n")), FINE, "{good}");
    }
    for bad in [
        format!("some text {key}"),
        format!("{} x\n", key.trim_end()),
        key.replacen("-----\n", "----- x\n", 1),
        // Without a line feed, the carriage return is no part of a line end.
        format!("{}\r", key.trim_end()),
    ] {
        assert_eq!(check_key(&bad), BLOCKS, "{bad:?}");
    }
}

#[test]
fn only_blanks_and_line_ends_may_break_up_the_body() {
    let key = long_key();
    for (gap, expected) in [
        (" ", FINE),
        ("\t", FINE),
        ("\r", FINE),
        ("\n\n", FINE),
        ("\u{b}", BLOCKS),
        ("\u{c}", BLOCKS),
        ("\u{a0}", BLOCKS),
        ("-", BLOCKS),
    ] {
        let value = key.replacen("BwcHBwcH", &format!("BwcH{gap}BwcH"), 1);
        assert_ne!(value, key);
        assert_eq!(check_key(&value), expected, "{gap:?}");
    }
    // Go doesn't mind the bits that are left over.
    let value = key.replace("c=\n", "d=\n");
    assert_ne!(value, key);
    assert_eq!(check_key(&value), FINE);
}

#[test]
fn s3_needs_key_and_secret_together() {
    let check = |names: &[&'static str]| {
        let mut args = vec![("bucket", "b".to_owned())];
        args.extend(names.iter().map(|name| (*name, SECRET.to_owned())));
        let (before, s) = switched(Destination::S3, &args);
        found(&s, &before, Field::Upload("credentialsSecret"))
    };
    let (key, secret, token) = ("credentialsKey", "credentialsSecret", "credentialsToken");
    for fine in [&[][..], &[key, secret], &[key, secret, token]] {
        assert!(check(fine).is_empty(), "{fine:?}");
    }
    for half in [&[key][..], &[secret], &[token], &[key, token]] {
        assert!(matches!(check(half)[..], [(true, _)]), "{half:?}");
    }
}

/// It may work all the same, so only an edit is refused.
#[test]
fn a_malformed_value_the_collector_came_with_only_warns() {
    let c = collector(
        Destination::S3,
        args_text(json!({"bucket": "b", "credentialsKey": SECRET, "endpoint": "https://a:b@c"})),
    );
    let before = read(&c);
    for name in ["credentialsSecret", "endpoint"] {
        let found = found(&before, &before, Field::Upload(name));
        assert!(matches!(found[..], [(false, _)]), "{name}: {found:?}");
    }
    let mut s = before.clone();
    s.set_upload_arg(&before, "endpoint", "https://a:c@c");
    s.set_upload_arg(&before, "credentialsKey", "other");
    for name in ["credentialsSecret", "endpoint"] {
        assert!(found(&s, &before, Field::Upload(name))[0].0, "{name}");
    }
}

#[test]
fn what_never_works_only_warns_if_the_collector_came_with_it() {
    for (destination, name) in [
        (Destination::Sftp, "hostkey"),
        (Destination::Smb, "username"),
        (Destination::Smb, "server_address"),
    ] {
        let mut args = Map::new();
        for (name, value) in complete(destination) {
            args.insert(name.into(), value.into());
        }
        args.insert(name.into(), "//a:b c".into());
        let before = read(&collector(destination, args_text(args.into())));
        let check = |now: &Settings| found(now, &before, Field::Upload(name));
        assert!(matches!(check(&before)[..], [(false, _)]), "{name}");
        let mut s = before.clone();
        s.set_upload_arg(&before, name, "//a:b d");
        assert!(matches!(check(&s)[..], [(true, _)]), "{name}");
    }
}

#[test]
fn delete_when_done_with_upload_warns() {
    let warning = (
        false,
        "The collector deletes the zip even if the upload fails.".to_owned(),
    );
    let check = |destination: Destination, on: bool| {
        let (before, mut s) = switched(destination, &complete(destination));
        s.limits.delete_on_exit = on;
        found(&s, &before, Field::Limits)
    };
    assert_eq!(check(Destination::Smb, true), [warning]);
    assert!(check(Destination::Smb, false).is_empty());
}

#[test]
fn delete_when_done_with_a_local_zip_warns() {
    let warnings = [(
        false,
        "With a local zip this deletes the only copy of the results.".to_owned(),
    )];
    let (before, mut s) = switched(Destination::Zip, &[]);
    assert!(found(&s, &before, Field::Limits).is_empty());
    s.limits.delete_on_exit = true;
    assert_eq!(found(&s, &before, Field::Limits), warnings);

    // Where a query of its own leaves the results is not known.
    s.upload = None;
    assert!(found(&s, &before, Field::Limits).is_empty());

    let mut c = upgraded();
    c.set_param("DeleteOnExit", json!("Y"));
    let came = read(&c);
    assert_eq!(found(&came, &came, Field::Limits), warnings);
}

#[test]
fn upload_without_zip_protection_warns() {
    let check = |destination: Destination, protection: Protection| {
        let (before, mut s) = switched(destination, &complete(destination));
        s.protection = protection;
        found(&s, &before, Field::Protection)
    };
    assert!(matches!(
        check(Destination::Sftp, Protection::None)[..],
        [(false, _)]
    ));
    assert!(check(Destination::Sftp, Protection::Password("x".into())).is_empty());
    assert!(check(Destination::Zip, Protection::None).is_empty());
}

#[test]
fn empty_hostkey_warns() {
    assert_eq!(with_value(Destination::Sftp, "hostkey", ""), WARNS);
}

/// Velociraptor compares the whole text, so anything else than `<type> <base64>` never matches.
/// Velociraptor asks for a server's ECDSA key before any other.
fn expected_of(kind: &str) -> &'static [bool] {
    if kind.starts_with("ecdsa") {
        FINE
    } else {
        WARNS
    }
}

#[test]
fn a_host_key_that_velociraptor_ranks_below_others_warns() {
    let text = |kind: &str| {
        let mut args = complete(Destination::Sftp);
        args.retain(|(name, _)| *name != "hostkey");
        args.push(("hostkey", host_key(kind)));
        let (before, s) = switched(Destination::Sftp, &args);
        found(&s, &before, Field::Upload("hostkey"))
    };
    for kind in ["ssh-ed25519", "ssh-rsa"] {
        let found = text(kind);
        assert!(
            matches!(&found[..], [(false, text)] if text.contains("If the server has an ECDSA key")),
            "{found:?}"
        );
    }
    let found = text("ssh-dss");
    assert!(
        matches!(&found[..], [(false, text)] if text.contains("always fails")),
        "{found:?}"
    );
}

#[test]
fn hostkey_forms() {
    let check = |value: &str| with_value(Destination::Sftp, "hostkey", value);
    for kind in [
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ] {
        assert_eq!(check(&host_key(kind)), expected_of(kind), "{kind}");
    }
    let key = host_key("ssh-ed25519");
    let base64 = key.split_once(' ').unwrap().1;
    let encoded = |blob: &[u8]| format!("ssh-ed25519 {}", BASE64_STANDARD.encode(blob));
    let blob = key_blob("ssh-ed25519");
    for value in [
        format!("sftp.example.com {key}"),
        format!("[sftp.example.com]:2222 {key}"),
        format!("{key} root@srv"),
        format!(" {key}"),
        format!("{key} "),
        format!("{key}\n"),
        key.replace(' ', "  "),
        key.replace(' ', "\t"),
        " ".into(),
        base64.into(),
        "ssh-ed25519".into(),
        "ssh-ed25519 ".into(),
        "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into(),
        "MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48".into(),
        // Without its padding.
        host_key("ecdsa-sha2-nistp256").trim_end_matches('=').into(),
        format!("ssh-ed25519 {base64}*"),
        // The type in front must be the one inside.
        format!("ssh-rsa {base64}"),
        // How servers sign with an RSA key, not a type of key.
        host_key("rsa-sha2-256"),
        host_key("made-up"),
        // Cut off, or with more behind it.
        encoded(&blob[..blob.len() - 1]),
        encoded(&blob[..4 + "ssh-ed25519".len()]),
        encoded(&blob[..3]),
        encoded(&[&blob[..], &[0]].concat()),
        encoded(&[0xff; 8]),
    ] {
        assert_eq!(check(&value), BLOCKS, "{value:?}");
    }
}

#[test]
fn hostkey_structure() {
    let check = |kind: &str, values: &[Vec<u8>]| {
        let key = BASE64_STANDARD.encode(blob_of(kind, values));
        with_value(Destination::Sftp, "hostkey", &format!("{kind} {key}"))
    };
    for kind in [
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ] {
        let good = key_values(kind);
        assert_eq!(check(kind, &good), expected_of(kind), "{kind}");
        let more = [&good[..], &[vec![7; 32]]].concat();
        assert_eq!(check(kind, &more), BLOCKS, "{kind}: a field more");
        assert_eq!(check(kind, &good[1..]), BLOCKS, "{kind}: a field less");
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at].clear();
            assert_eq!(check(kind, &bad), BLOCKS, "{kind}: field {at} empty");
            bad[at] = [&good[at][..], &[7]].concat();
            // Any longer number can still be one of an RSA key.
            if kind != "ssh-rsa" && !(kind == "ssh-dss" && at > 1) {
                assert_eq!(check(kind, &bad), BLOCKS, "{kind}: field {at} longer");
            }
        }
    }
    let (e, n) = (vec![1, 0, 1], number(256));
    for (e, n) in [
        (vec![0], n.clone()),
        (vec![1], n.clone()),
        (vec![4], n.clone()),
        (vec![0x81], n.clone()),
        (vec![1, 0, 0, 0, 1], n.clone()),
        (vec![0, 1, 0, 1], n.clone()),
        (e.clone(), n[1..].to_vec()),
        (e.clone(), [&[0], &n[..]].concat()),
        (e.clone(), number(64)),
    ] {
        assert_eq!(check("ssh-rsa", &[e.clone(), n]), BLOCKS, "{e:?}");
    }
    let mut point = key_values("ecdsa-sha2-nistp256");
    point[1][0] = 2;
    assert_eq!(check("ecdsa-sha2-nistp256", &point), BLOCKS, "compressed");
    let other = key_values("ecdsa-sha2-nistp384");
    assert_eq!(check("ecdsa-sha2-nistp256", &other), BLOCKS, "curve");
}

/// Velociraptor puts a colon between name and password, and splits at the first one.
#[test]
fn an_smb_user_name_has_no_colon() {
    let check = |value: &str| with_value(Destination::Smb, "username", value);
    for value in ["up", "up@example.com"] {
        assert_eq!(check(value), FINE, "{value}");
    }
    for value in ["a:b", ":up", "up:"] {
        assert_eq!(check(value), BLOCKS, "{value}");
    }
    // Only SMB joins them.
    let sftp = with_value(Destination::Sftp, "user", "a:b");
    assert_eq!(sftp, FINE);
}

/// Velociraptor passes it on whole, and Windows then looks for an account of that name.
#[test]
fn an_smb_user_name_has_no_domain_before_it() {
    let check = |value: &str| with_value(Destination::Smb, "username", value);
    for value in [r"DOM\up", r"DOM\", r"\up", r".\DOM\up", r"..\up"] {
        assert_eq!(check(value), BLOCKS, "{value}");
    }
    // It stands for the computer that the collector runs on.
    assert_eq!(check(r".\up"), WARNS);

    let args = json!({"server_address": r"\\srv\share", "username": r"DOM\up", "password": "x"});
    let s = read(&collector(Destination::Smb, args_text(args)));
    let found = found(&s, &s, Field::Upload("username"));
    assert!(matches!(&found[..], [(false, _)]), "{found:?}");

    let sftp = with_value(Destination::Sftp, "user", r"DOM\up");
    assert_eq!(sftp, FINE);
}

#[test]
fn an_upload_name_without_host_or_time_warns() {
    let check = |destination, template: &str| {
        let (before, mut s) = switched(destination, &complete(destination));
        s.limits.filename_template = template.into();
        found(&s, &before, Field::Limits)
    };
    for template in ["Collection", "Case-%USERNAME%", "FQDN", "%FQDN"] {
        let found = check(Destination::Smb, template);
        assert!(
            matches!(&found[..], [(false, text)] if text.contains("%FQDN%")),
            "{template}: {found:?}"
        );
        assert_eq!(check(Destination::Zip, template), [], "{template}");
    }
    for template in ["x-%fqdn%", "%Hostname%", "%TIMESTAMP%-x", "%COMPUTERNAME%"] {
        assert_eq!(check(Destination::Smb, template), [], "{template}");
    }
}

#[test]
fn noverifycert_warns() {
    assert_eq!(with_value(Destination::S3, "noverifycert", "true"), WARNS);
    assert_eq!(with_value(Destination::S3, "noverifycert", ""), FINE);
}

fn lines(before: &Settings, after: &Settings) -> Vec<String> {
    let line = |c: Change| format!("{}: {}", c.label, c.detail);
    let changes = changes(before, after, &upgraded(), cat());
    changes.into_iter().map(line).collect()
}

#[test]
fn changes_name_the_destination_and_each_field() {
    let (before, s) = switched(Destination::Sftp, &complete(Destination::Sftp));
    assert_eq!(
        lines(&before, &s),
        [
            "Upload destination: Local zip to SFTP",
            "Upload: Server: set to sftp.example.com:22",
            "Upload: User name: set to up",
            "Upload: Private key: set",
            "Upload: Folder: set to /in",
            &format!(
                "Upload: Host key: set to {}",
                host_key("ecdsa-sha2-nistp256")
            ),
        ]
    );
    assert_eq!(
        lines(&s, &before),
        ["Upload destination: SFTP to Local zip"]
    );
    let mut other = s.clone();
    other.set_upload_arg(&before, "user", "down");
    other.set_upload_arg(&before, "path", "");
    other.set_upload_arg(&before, "privatekey", "other");
    assert_eq!(
        lines(&s, &other),
        [
            "Upload: User name: up to down",
            "Upload: Private key: changed",
            "Upload: Folder: removed",
        ]
    );
    let (_, on) = switched(Destination::S3, &[("noverifycert", "true".into())]);
    let (_, off) = switched(Destination::S3, &[]);
    assert_eq!(
        lines(&off, &on),
        ["Upload: Skip the certificate check: off to on"]
    );
    let mut custom = before.clone();
    custom.upload = None;
    assert_eq!(
        lines(&custom, &before),
        ["Upload destination: Custom to Local zip"]
    );
}

#[test]
fn secrets_never_in_debug_changes_or_problems() {
    let base = read(&upgraded());
    for destination in Destination::ALL {
        for field in upload_fields(destination).iter().filter(|f| !f.boolean) {
            let hidden: &[String] = &match field.name {
                name if field.secret => vec![
                    SECRET.to_owned(),
                    complete(destination)
                        .into_iter()
                        .find(|(n, _)| *n == name)
                        .unwrap()
                        .1,
                ],
                // Whatever the field, an address can hold a user name and a password.
                _ => [
                    "https://up:PW@x/",
                    "https://x/?t=PW",
                    "PW@srv:22",
                    "sftp://PW@srv",
                ]
                .iter()
                .filter(|v| v.contains("://") || ["url", "endpoint"].contains(&field.name))
                .map(|v| v.replace("PW", SECRET))
                .collect(),
            };
            for value in hidden {
                let mut args = complete(destination);
                args.retain(|(n, _)| *n != field.name);
                args.push((field.name, value.clone()));
                let (_, s) = switched(destination, &args);
                assert!(is_private(field, value), "{}", field.name);
                let (_, plain) = switched(destination, &complete(destination));
                let problems = s.validate(&base);
                let mut shown = format!("{s:?} {:?} {problems:?}", s.upload);
                for (a, b) in [(&base, &s), (&s, &base), (&plain, &s), (&s, &plain)] {
                    shown += &lines(a, b).join("\n");
                }
                assert!(!shown.contains(SECRET), "{}: {shown}", field.name);
                assert!(!shown.contains(KEY_TEXT), "{}", field.name);
                assert!(shown.contains(field.name));
            }
        }
    }
    // An argument that this app doesn't know.
    let c = collector(Destination::Smb, args_text(json!({"mine": SECRET})));
    let s = read(&c);
    let shown = format!("{s:?} {:?} {:?}", lines(&base, &s), lines(&s, &base));
    assert!(shown.contains("mine") && !shown.contains(SECRET), "{shown}");
}
