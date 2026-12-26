//! The proxy that the environment names for `wss://` servers. A Cowboy agent's
//! machine has no other way to the internet.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::http::Uri;

use crate::connection::ClientError;

const CONNECT: Duration = Duration::from_secs(15);
const MAX_HEAD: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Proxy {
    at: String,
    /// The server, with its port.
    to: String,
}

/// By `HTTPS_PROXY` and `NO_PROXY`, in either spelling. Only for `wss://`, and
/// only a proxy that is spoken to over plain HTTP without a password.
pub(crate) fn for_url(url: &str, env: impl Fn(&str) -> Option<String>) -> Option<Proxy> {
    let var = |upper: &str| {
        let value = env(upper).or_else(|| env(&upper.to_lowercase()));
        value.filter(|value| !value.is_empty())
    };
    let url: Uri = url.parse().ok()?;
    let host = url.host()?;
    if url.scheme_str() != Some("wss") {
        return None;
    }
    let skipped = var("NO_PROXY").unwrap_or_default();
    let skips = |name: &str| {
        let name = name.trim().trim_start_matches("*.").trim_start_matches('.');
        let under = host
            .strip_suffix(name)
            .is_some_and(|rest| rest.ends_with('.'));
        name == "*" || !name.is_empty() && (host.eq_ignore_ascii_case(name) || under)
    };
    if skipped.split(',').any(skips) {
        return None;
    }
    let proxy = var("HTTPS_PROXY")?;
    let proxy: Uri = proxy.parse().ok()?;
    if proxy.scheme_str().is_some_and(|scheme| scheme != "http") {
        return None;
    }
    Some(Proxy {
        at: format!("{}:{}", proxy.host()?, proxy.port_u16().unwrap_or(80)),
        to: format!("{host}:{}", url.port_u16().unwrap_or(443)),
    })
}

impl Proxy {
    /// A connection that the proxy has joined with the server.
    pub(crate) async fn connect(&self) -> Result<TcpStream, ClientError> {
        let joined = timeout(CONNECT, self.join()).await;
        let joined = joined.unwrap_or_else(|_| Err("it did not answer".to_owned()));
        joined.map_err(|why| ClientError::Ws(format!("the proxy {}: {why}", self.at)))
    }

    async fn join(&self) -> Result<TcpStream, String> {
        let stream = TcpStream::connect(&self.at).await;
        let mut stream = stream.map_err(|error| error.to_string())?;
        let ask = format!("CONNECT {0} HTTP/1.1\r\nHost: {0}\r\n\r\n", self.to);
        let asked = stream.write_all(ask.as_bytes()).await;
        asked.map_err(|error| error.to_string())?;
        // Byte by byte, for what comes after the head is the server's.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() == MAX_HEAD {
                return Err("its answer is too long".to_owned());
            }
            head.push(stream.read_u8().await.map_err(|error| error.to_string())?);
        }
        let head = String::from_utf8_lossy(&head);
        let status = head.lines().next().unwrap_or_default();
        match status.split(' ').nth(1) {
            Some("200") => Ok(stream),
            _ => Err(format!("it answered {status}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn found(url: &str, env: &[(&str, &str)]) -> Option<Proxy> {
        for_url(url, |name| {
            let of = env.iter().find(|(key, _)| *key == name);
            of.map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn the_environment_names_the_proxy_and_what_goes_without_it() {
        let url = "wss://chat.test/ws";
        let to = |at: &str, to: &str| {
            Some(Proxy {
                at: at.to_owned(),
                to: to.to_owned(),
            })
        };
        let proxy = ("HTTPS_PROXY", "http://127.0.0.1:3128");
        assert_eq!(found(url, &[]), None);
        assert_eq!(found(url, &[("HTTPS_PROXY", "")]), None);
        assert_eq!(found(url, &[proxy]), to("127.0.0.1:3128", "chat.test:443"));
        let lower = ("https_proxy", "http://proxy.test/");
        let other = "wss://chat.test:8443/ws";
        assert_eq!(
            found(other, &[lower]),
            to("proxy.test:80", "chat.test:8443")
        );
        assert_eq!(found("ws://chat.test/ws", &[proxy]), None);
        assert_eq!(found(url, &[("HTTPS_PROXY", "https://proxy.test")]), None);
        for (skipped, through) in [
            ("localhost,127.0.0.1,::1", true),
            ("other.test, chat.test", false),
            (".test", false),
            ("*.test", false),
            ("*", false),
            ("at.test", true),
        ] {
            let env = [proxy, ("NO_PROXY", skipped)];
            assert_eq!(found(url, &env).is_some(), through, "{skipped}");
        }
    }

    #[tokio::test]
    async fn the_proxy_joins_it_with_the_server_or_says_why_not() {
        for (answer, joined) in [
            ("HTTP/1.1 200 Connection Established\r\n\r\nhello", true),
            ("HTTP/1.1 403 Forbidden\r\nA: b\r\n\r\n", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = Proxy {
                at: listener.local_addr().unwrap().to_string(),
                to: "chat.test:443".to_owned(),
            };
            let serve = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut asked = [0; 1024];
                let read = stream.read(&mut asked).await.unwrap();
                let expected = b"CONNECT chat.test:443 HTTP/1.1\r\nHost: chat.test:443\r\n\r\n";
                assert_eq!(&asked[..read], expected);
                stream.write_all(answer.as_bytes()).await.unwrap();
            };
            let (stream, ()) = tokio::join!(proxy.connect(), serve);
            match stream {
                Ok(mut stream) => {
                    assert!(joined);
                    let mut rest = String::new();
                    stream.read_to_string(&mut rest).await.unwrap();
                    assert_eq!(rest, "hello");
                }
                Err(error) => {
                    assert!(!joined);
                    assert!(error.to_string().contains("403 Forbidden"), "{error}");
                }
            }
        }
    }
}
