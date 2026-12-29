//! Fetching the pinned release over HTTPS.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};
use ureq::Agent;
use ureq::config::ConfigBuilder;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::typestate::AgentScope;

use super::hex;
use crate::Error;

/// Longest wait for a connection, and for each read after that.
const TIMEOUT: Duration = Duration::from_secs(30);

/// An agent that refuses anything but HTTPS, on redirects too, and uses the Windows
/// TLS stack, certificate store and proxy setting.
pub(super) fn agent() -> Agent {
    config().build().into()
}

fn config() -> ConfigBuilder<AgentScope> {
    // Spelled out because a build of the whole workspace also enables ureq's defaults.
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    Agent::config_builder()
        .https_only(true)
        .tls_config(tls)
        .user_agent("VeloRepack")
        .accept_encoding("identity")
        .timeout_resolve(Some(TIMEOUT))
        .timeout_connect(Some(TIMEOUT))
        .timeout_per_read(Some(TIMEOUT))
        .timeout_per_write(Some(TIMEOUT))
}

/// Downloads `url` into `out` and checks its hash. Gives up beyond `max_len` bytes.
pub(super) fn fetch(
    agent: &Agent,
    url: &str,
    sha256: &str,
    max_len: u64,
    out: &mut File,
    progress: &dyn Fn(u64, Option<u64>),
    cancel: &AtomicBool,
) -> Result<(), Error> {
    let stop_if_cancelled = || match cancel.load(Ordering::Relaxed) {
        true => Err(Error::Cancelled),
        false => Ok(()),
    };
    stop_if_cancelled()?;
    let response = agent.get(url).call().map_err(failure)?;
    let mut body = response.into_body();
    let total = body.content_length();
    if total.is_some_and(|total| total > max_len) {
        return Err(too_large());
    }
    let mut reader = body.as_reader();
    let mut hasher = Sha256::new();
    let mut done = 0;
    let mut chunk = vec![0; 64 * 1024];
    progress(done, total);
    loop {
        stop_if_cancelled()?;
        let n = reader.read(&mut chunk).map_err(|e| failure(e.into()))?;
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > max_len {
            return Err(too_large());
        }
        hasher.update(&chunk[..n]);
        out.write_all(&chunk[..n])?;
        progress(done, total);
    }
    stop_if_cancelled()?;
    if hex(&hasher.finalize()) != sha256 {
        return Err(Error::Download(
            "the file received is not the official release",
        ));
    }
    Ok(())
}

fn too_large() -> Error {
    Error::Download("the file is larger than the official release")
}

/// Says what went wrong in fixed words. The HTTP crate's own text is never passed on: it
/// can repeat a redirect address with an access token, or what a proxy answered.
fn failure(error: ureq::Error) -> Error {
    use ureq::Error as E;
    Error::Download(match error {
        E::StatusCode(code) => return Error::DownloadStatus(code),
        E::Timeout(_) => "the connection timed out",
        E::HostNotFound => "the server's address could not be found",
        E::RequireHttpsOnly(_) => "the address does not use HTTPS",
        E::BadUri(_) | E::RedirectFailed | E::TooManyRedirects => {
            "the server redirected to an address that could not be used"
        }
        E::InvalidProxyUrl | E::ConnectProxyFailed(_) => {
            "the proxy could not be used. Check the Windows proxy settings"
        }
        E::Tls(_) | E::TlsRequired | E::NativeTls(_) | E::Pem(_) | E::Der(_) => {
            "a secure connection could not be made"
        }
        E::ConnectionFailed => "could not connect to the server",
        E::Io(e) => match e.kind() {
            ErrorKind::UnexpectedEof => "the connection closed before the file was complete",
            ErrorKind::TimedOut => "the connection timed out",
            ErrorKind::ConnectionRefused
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable => "could not connect to the server",
            _ => "the connection failed",
        },
        // Includes a malformed redirect, which the crate reports as a protocol error.
        _ => "the server sent an answer or redirect that could not be understood",
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io;
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    use ureq::Proxy;
    use ureq::unversioned::resolver::DefaultResolver;
    use ureq::unversioned::transport::{
        Buffers, ConnectionDetails, Connector, NextTimeout, TcpConnector, Transport,
    };

    /// Answers one request with `response`; the thread returns the request's text.
    pub(in crate::base) fn serve(response: Vec<u8>) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                request.push(byte[0]);
            }
            // A client that cancels hangs up early, so this may fail.
            let _ = stream.write_all(&response);
            String::from_utf8(request).unwrap()
        });
        (address, server)
    }

    pub(in crate::base) fn ok(body: &[u8]) -> Vec<u8> {
        with_length(body, body.len())
    }

    fn with_length(body: &[u8], length: usize) -> Vec<u8> {
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
        let mut response = response.into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn redirect(to: &str) -> Vec<u8> {
        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }

    /// The production agent, except that it may talk to the local listener.
    pub(in crate::base) fn local_agent() -> Agent {
        config().https_only(false).proxy(None).build().into()
    }

    static NEVER: AtomicBool = AtomicBool::new(false);

    fn sha256(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }

    /// Fetches into a scratch file and returns what arrived.
    fn fetch_all(agent: &Agent, url: &str, sha256: &str, max_len: u64) -> Result<Vec<u8>, Error> {
        let mut out = tempfile::tempfile().unwrap();
        fetch(agent, url, sha256, max_len, &mut out, &|_, _| (), &NEVER)?;
        let mut got = Vec::new();
        io::Seek::rewind(&mut out).unwrap();
        out.read_to_end(&mut got).unwrap();
        Ok(got)
    }

    fn reason(result: Result<Vec<u8>, Error>) -> &'static str {
        match result {
            Err(Error::Download(reason)) => reason,
            other => panic!("expected a download error, got {other:?}"),
        }
    }

    #[test]
    fn downloads_and_reports_progress() {
        let body = vec![7; 300_000];
        let (address, server) = serve(ok(&body));
        let mut out = tempfile::tempfile().unwrap();
        let seen = RefCell::new(Vec::new());
        fetch(
            &local_agent(),
            &format!("http://{address}/file"),
            &sha256(&body),
            300_000,
            &mut out,
            &|done, total| seen.borrow_mut().push((done, total)),
            &NEVER,
        )
        .unwrap();
        assert_eq!(out.metadata().unwrap().len(), 300_000);
        let seen = seen.into_inner();
        assert_eq!(seen.first(), Some(&(0, Some(300_000))));
        assert_eq!(seen.last(), Some(&(300_000, Some(300_000))));
        assert!(seen.is_sorted() && seen.len() > 2);

        let request = server.join().unwrap().to_ascii_lowercase();
        assert!(request.contains("\r\nuser-agent: velorepack\r\n"));
    }

    #[test]
    fn rejects_a_wrong_hash() {
        let (address, _server) = serve(ok(b"something else"));
        let url = format!("http://{address}/");
        let reason = reason(fetch_all(&local_agent(), &url, &sha256(b"expected"), 100));
        assert!(reason.contains("official"), "{reason}");
    }

    #[test]
    fn rejects_a_truncated_body() {
        let (address, _server) = serve(with_length(b"half", 8));
        let url = format!("http://{address}/");
        let reason = reason(fetch_all(&local_agent(), &url, &sha256(b"half"), 100));
        assert!(reason.contains("before the file was complete"), "{reason}");
    }

    #[test]
    fn rejects_a_body_over_the_limit() {
        let body = [1; 101];
        // With and without the length being announced.
        let mut unannounced = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        unannounced.extend(body);
        for response in [ok(&body), unannounced] {
            let (address, _server) = serve(response);
            let url = format!("http://{address}/");
            let reason = reason(fetch_all(&local_agent(), &url, &sha256(&body), 100));
            assert!(reason.contains("larger"), "{reason}");
        }
    }

    #[test]
    fn reports_the_http_status() {
        let (address, _server) =
            serve(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec());
        let url = format!("http://{address}/");
        let error = fetch_all(&local_agent(), &url, "", 100).unwrap_err();
        assert!(matches!(error, Error::DownloadStatus(404)));
        assert!(error.to_string().contains("404"));
    }

    #[test]
    fn stops_between_chunks_when_cancelled() {
        let body = vec![7; 1_000_000];
        let (address, _server) = serve(ok(&body));
        let cancel = AtomicBool::new(false);
        let last = RefCell::new(0);
        let result = fetch(
            &local_agent(),
            &format!("http://{address}/"),
            &sha256(&body),
            1_000_000,
            &mut tempfile::tempfile().unwrap(),
            &|done, _| {
                *last.borrow_mut() = done;
                cancel.store(done > 0, Ordering::Relaxed);
            },
            &cancel,
        );
        assert!(matches!(result, Err(Error::Cancelled)));
        assert!(last.into_inner() < 1_000_000);
    }

    #[test]
    fn a_cancel_after_the_last_byte_still_counts() {
        let (address, _server) = serve(ok(b"file"));
        let cancel = AtomicBool::new(false);
        let result = fetch(
            &local_agent(),
            &format!("http://{address}/"),
            &sha256(b"file"),
            100,
            &mut tempfile::tempfile().unwrap(),
            &|done, _| cancel.store(done == 4, Ordering::Relaxed),
            &cancel,
        );
        assert!(matches!(result, Err(Error::Cancelled)));
    }

    /// Fails if anything connected to the listener.
    fn assert_untouched(listener: &TcpListener) {
        listener.set_nonblocking(true).unwrap();
        let error = listener.accept().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn refuses_plain_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let reason = reason(fetch_all(&agent(), &url, "", 100));
        assert!(reason.contains("HTTPS"), "{reason}");
        assert_untouched(&listener);
    }

    /// Claims that a plain connection is TLS, so that `https://` URLs reach the listener.
    #[derive(Debug)]
    struct PretendTls<T>(T);

    impl<T: Transport> Connector<T> for PretendTls<()> {
        type Out = PretendTls<T>;
        fn connect(
            &self,
            _: &ConnectionDetails,
            chained: Option<T>,
        ) -> Result<Option<Self::Out>, ureq::Error> {
            Ok(chained.map(PretendTls))
        }
    }

    impl<T: Transport> Transport for PretendTls<T> {
        fn buffers(&mut self) -> &mut dyn Buffers {
            self.0.buffers()
        }
        fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
            self.0.transmit_output(n, timeout)
        }
        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
            self.0.await_input(timeout)
        }
        fn is_open(&mut self) -> bool {
            self.0.is_open()
        }
        fn is_tls(&self) -> bool {
            true
        }
    }

    #[test]
    fn follows_redirects_only_to_https() {
        // The production configuration, HTTPS enforcement included.
        let agent = Agent::with_parts(
            config().proxy(None).build(),
            Connector::<()>::chain(TcpConnector::default(), PretendTls(())),
            DefaultResolver::default(),
        );

        let (target, _server) = serve(ok(b"file"));
        let (address, _redirecting) = serve(redirect(&format!("https://{target}/")));
        let got = fetch_all(
            &agent,
            &format!("https://{address}/"),
            &sha256(b"file"),
            100,
        );
        assert_eq!(got.unwrap(), b"file");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain = format!("http://{}/", listener.local_addr().unwrap());
        let (address, _redirecting) = serve(redirect(&plain));
        let reason = reason(fetch_all(&agent, &format!("https://{address}/"), "", 100));
        assert!(reason.contains("HTTPS"), "{reason}");
        assert_untouched(&listener);
    }

    const SECRET: &str = "s3ntinel";

    /// Fails if any text reachable from the error holds `SECRET`.
    fn assert_no_secret(error: &Error) {
        let mut next: Option<&dyn std::error::Error> = Some(error);
        while let Some(error) = next {
            let text = format!("{error} {error:?} {error:#?}");
            assert!(!text.contains(SECRET), "{text}");
            next = error.source();
        }
    }

    #[test]
    fn errors_never_repeat_a_redirect_address() {
        let mut not_utf8 = format!("https://127.0.0.1/?token={SECRET}").into_bytes();
        not_utf8.push(0xff);
        for location in [
            not_utf8,
            format!("https://[{SECRET}").into_bytes(),
            format!("nonsense://user:{SECRET}@127.0.0.1/").into_bytes(),
            // Nothing listens on port 1.
            format!("http://user:{SECRET}@127.0.0.1:1/?token={SECRET}").into_bytes(),
        ] {
            let mut response = b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: ".to_vec();
            response.extend(&location);
            response.extend(b"\r\n\r\n");
            let (address, server) = serve(response);
            let url = format!("http://{address}/");
            let error = fetch_all(&local_agent(), &url, "", 100).unwrap_err();
            server.join().unwrap();
            assert!(matches!(error, Error::Download(_)), "{error:?}");
            assert_no_secret(&error);
        }

        // Refused by the production agent before it connects.
        let url = format!("http://user:{SECRET}@127.0.0.1:1/?token={SECRET}");
        assert_no_secret(&fetch_all(&agent(), &url, "", 100).unwrap_err());
    }

    #[test]
    fn errors_never_repeat_the_proxy_or_its_answer() {
        let answers = [
            format!("HTTP/1.1 407 {SECRET}\r\nX-Note: {SECRET}\r\nContent-Length: 0\r\n\r\n"),
            format!("{SECRET} is not HTTP\r\n\r\n"),
        ];
        for answer in answers {
            let (address, server) = serve(answer.into_bytes());
            let proxy = Proxy::new(&format!("http://user:{SECRET}@{address}")).unwrap();
            let agent = config().proxy(Some(proxy)).build().into();
            let error = fetch_all(&agent, "https://127.0.0.1:1/", "", 100).unwrap_err();
            assert!(server.join().unwrap().starts_with("CONNECT "));
            assert!(matches!(error, Error::Download(_)), "{error:?}");
            assert_no_secret(&error);
        }
    }

    /// ureq's own text for these is not fixed, whatever put the secret there.
    #[test]
    fn errors_never_repeat_text_from_the_http_crate() {
        let secret = || SECRET.to_owned();
        for error in [
            ureq::Error::BadUri(secret()),
            ureq::Error::RequireHttpsOnly(secret()),
            ureq::Error::ConnectProxyFailed(secret()),
            ureq::Error::Io(io::Error::other(secret())),
            ureq::Error::Io(io::Error::new(ErrorKind::UnexpectedEof, secret())),
            ureq::Error::Other(secret().into()),
        ] {
            assert_no_secret(&failure(error));
        }
    }
}
