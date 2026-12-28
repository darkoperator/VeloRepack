//! What the arguments of an upload must look like. Nothing is contacted to check them.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde_json::Value;

use super::{Upload, UploadField};
use crate::catalog::Destination;

/// Whether this value must not be shown. The editor and the summary both follow this rule. An
/// address can hold credentials too: before an `@`, or in its query.
pub fn is_private(field: &UploadField, value: &str) -> bool {
    let is_address =
        ["url", "endpoint", "server_address"].contains(&field.name) || value.contains("://");
    field.secret || (is_address && value.contains(['@', '?', '#']))
}

/// Why a value that is not empty can't work. The text never repeats it.
pub(super) fn fault(
    destination: Destination,
    field: &UploadField,
    value: &str,
) -> Option<&'static str> {
    match (destination, field.name) {
        (_, "sas_url" | "url") => web_address_fault(value),
        (Destination::S3, "endpoint") if value.contains("://") => web_address_fault(value),
        (Destination::S3, "endpoint") if value.contains('@') => Some(CREDENTIALS_IN_ADDRESS),
        (Destination::Sftp, "endpoint") => (!host(value).is_some_and(|port| port.is_some()))
            .then_some("Enter the server and its port, such as sftp.example.com:22."),
        (_, "server_address") => (!is_share(value))
            .then_some(r"Enter the share as \\server\share or \\server\share\folder."),
        // It joins user name and password with a colon and splits them at the first one.
        (Destination::Smb, "username") => value
            .contains(':')
            .then_some("Velociraptor can't log in with a user name that contains a colon."),
        (_, "hostkey") => (!is_host_key(value)).then_some(
            "Enter only the key type and the whole key, such as \"ssh-ed25519 AAAA…\". Remove any host \
             name before them and any comment after them. A fingerprint doesn't work.",
        ),
        (_, "GCSKey") => (!is_service_account(value)).then_some(
            "This is not a service account key. Choose the JSON file from Google Cloud, which \
             has a project_id.",
        ),
        (_, "privatekey") => private_key_fault(value),
        _ => None,
    }
}

/// S3 takes key and secret together, and a token only beside them.
pub(super) fn half_credentials(upload: &Upload) -> Option<&'static str> {
    let given = |name| !upload.value(name).is_empty();
    let (key, secret) = (given("credentialsKey"), given("credentialsSecret"));
    (key != secret || (given("credentialsToken") && !key))
        .then_some("Enter both the access key ID and the secret access key, or neither.")
}

const CREDENTIALS_IN_ADDRESS: &str = "Leave the user name and password out of the address.";

/// Whether everything sent to this address can be read on the way.
pub(super) fn is_unencrypted(value: &str) -> bool {
    scheme(value).is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http"))
}

fn scheme(address: &str) -> Option<(&str, &str)> {
    address.split_once("://")
}

fn web_address_fault(value: &str) -> Option<&'static str> {
    let rest = scheme(value).filter(|(scheme, _)| {
        ["https", "http"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    });
    let authority = rest.map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(rest));
    if authority.is_some_and(|a| a.contains('@')) {
        return Some(CREDENTIALS_IN_ADDRESS);
    }
    let is_valid = authority.is_some_and(|a| host(a).is_some()) && !has_blanks(value);
    (!is_valid).then_some("Enter a full address that starts with https://.")
}

fn has_blanks(text: &str) -> bool {
    text.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// Reads `host` or `host:port`. Returns the port, if there is one.
fn host(text: &str) -> Option<Option<u16>> {
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (address, rest) = rest.split_once(']')?;
            address.parse::<std::net::Ipv6Addr>().ok()?;
            (
                address,
                rest.strip_prefix(':').or(rest.is_empty().then_some("")),
            )
        }
        None => match text.split_once(':') {
            Some((host, port)) => (host, Some(port).filter(|p| !p.is_empty())),
            None => (text, Some("")),
        },
    };
    let is_name = !host.is_empty() && !has_blanks(host) && !host.contains(['/', '\\', '@']);
    let port = match port? {
        "" => None,
        port if port.bytes().all(|b| b.is_ascii_digit()) => {
            Some(port.parse().ok().filter(|port| *port > 0)?)
        }
        _ => return None,
    };
    is_name.then_some(port)
}

/// Whether it is `\\server\share`, with or without a port and folders below the share.
fn is_share(value: &str) -> bool {
    let parts = value.strip_prefix(r"\\").map(|v| v.split_once('\\'));
    let Some(Some((server, path))) = parts else {
        return false;
    };
    let is_name = |name: &str| {
        !name.is_empty()
            && ![".", ".."].contains(&name)
            && !name.contains(['/', ':', '*', '?', '"', '<', '>', '|'])
            && !name.contains(char::is_control)
    };
    path.split('\\').all(is_name) && host(server).is_some()
}

/// Whether it is `<key type> <base64>` and nothing else. Velociraptor compares the whole text
/// with what the server sends, so any other form never matches.
fn is_host_key(value: &str) -> bool {
    const TYPES: [&str; 6] = [
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ];
    let Some((kind, key)) = value.split_once(' ').filter(|(k, _)| TYPES.contains(k)) else {
        return false;
    };
    // This refuses blanks, and base64 that Velociraptor would write differently.
    let blob = BASE64_STANDARD.decode(key).ok();
    let parts = blob.as_deref().and_then(key_parts);
    parts.is_some_and(|parts| parts.len() > 1 && parts[0] == kind.as_bytes())
}

/// Splits a public key into its parts, each of which comes behind its length. `None` if it was
/// cut off.
fn key_parts(mut blob: &[u8]) -> Option<Vec<&[u8]>> {
    let mut parts = Vec::new();
    while !blob.is_empty() {
        let (len, rest) = blob.split_first_chunk::<4>()?;
        let (part, rest) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
        parts.push(part);
        blob = rest;
    }
    Some(parts)
}

fn is_service_account(value: &str) -> bool {
    let key: Option<Value> = serde_json::from_str(value).ok();
    let project = key.as_ref().and_then(|key| key.get("project_id")?.as_str());
    project.is_some_and(|project| !project.is_empty())
}

/// Velociraptor reads the first PEM block only and has no place for a passphrase.
fn private_key_fault(pem: &str) -> Option<&'static str> {
    const NOT_A_KEY: Option<&str> = Some(
        "This is not a private key in PEM format. It starts with \"-----BEGIN\" and \
         \"PRIVATE KEY-----\".",
    );
    const PASSPHRASE: Option<&str> = Some(
        "This private key has a passphrase, which Velociraptor can't use. Choose a key without \
         one.",
    );
    let block = pem.split_once("-----BEGIN ").and_then(|(_, rest)| {
        let (kind, rest) = rest.split_once("-----")?;
        let (body, _) = rest.split_once(&format!("-----END {kind}-----"))?;
        Some((kind, body.trim())).filter(|(_, body)| !body.is_empty())
    });
    let Some((kind, body)) = block.filter(|(kind, _)| kind.ends_with("PRIVATE KEY")) else {
        return NOT_A_KEY;
    };
    let is_encrypted =
        kind.starts_with("ENCRYPTED") || body.contains("4,ENCRYPTED") || is_encrypted_openssh(body);
    if is_encrypted { PASSPHRASE } else { None }
}

/// An OpenSSH key starts with a fixed word and then the name of its cipher, here in base64.
fn is_encrypted_openssh(body: &str) -> bool {
    /// `openssh-key-v1` and a zero byte.
    const START: &str = "b3BlbnNzaC1rZXktdjEA";
    /// The cipher `none` with its length ahead, and the first byte of what follows.
    const NO_CIPHER: &str = "AAAABG5vbmUA";
    let body: String = body.split_whitespace().collect();
    body.strip_prefix(START)
        .is_some_and(|rest| !rest.starts_with(NO_CIPHER))
}
