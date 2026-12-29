//! What the arguments of an upload must look like. Nothing is contacted to check them.

use serde_json::Value;

use super::keys::{is_host_key, private_key_fault};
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

fn is_service_account(value: &str) -> bool {
    let key: Option<Value> = serde_json::from_str(value).ok();
    let project = key.as_ref().and_then(|key| key.get("project_id")?.as_str());
    project.is_some_and(|project| !project.is_empty())
}
