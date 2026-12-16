//! One proxy for every connection the process makes to Signal: HTTP and
//! websockets, gRPC and CDSI. Set it once, before the first connection; there
//! is no direct fallback afterwards.
//!
//! Only `http://ip:port` (HTTP CONNECT) for now. Target names are sent to the
//! proxy as names and the proxy is given as an IP address, so nothing is ever
//! resolved locally.

use std::sync::OnceLock;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

static PROXY: OnceLock<Proxy> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    url: Url,
    host: String,
    port: u16,
}

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("unsupported proxy scheme '{0}': use http://ip:port")]
    UnsupportedScheme(String),
    #[error("the proxy URL needs a host and a port")]
    MissingHostOrPort,
    #[error("give the proxy as an IP address, not '{0}': its name would be looked up locally")]
    HostNotIp(String),
    #[error("the proxy URL is not valid: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error("a different proxy is set already")]
    AlreadySet,
}

impl Proxy {
    pub fn parse(url: &str) -> Result<Self, ProxyError> {
        let url = Url::parse(url)?;
        if url.scheme() != "http" {
            return Err(ProxyError::UnsupportedScheme(url.scheme().to_owned()));
        }
        let (Some(host), Some(port)) = (url.host(), url.port()) else {
            return Err(ProxyError::MissingHostOrPort);
        };
        let host = match host {
            url::Host::Ipv4(ip) => ip.to_string(),
            url::Host::Ipv6(ip) => ip.to_string(),
            url::Host::Domain(name) => {
                return Err(ProxyError::HostNotIp(name.to_owned()))
            },
        };
        Ok(Self { host, port, url })
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// A TCP stream to `host:port` through the proxy (HTTP CONNECT).
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
    ) -> std::io::Result<TcpStream> {
        use std::io::{Error, ErrorKind};
        let mut stream =
            TcpStream::connect((self.host.as_str(), self.port)).await?;
        let request = format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        // Byte by byte: the server says nothing more before our TLS hello, and
        // nothing past the header may be consumed.
        let mut head = Vec::with_capacity(128);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > 8192 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "proxy response header too long",
                ));
            }
            head.push(stream.read_u8().await?);
        }
        let status_line =
            head.split(|&b| b == b'\r').next().unwrap_or_default();
        let mut parts = status_line.split(|&b| b == b' ');
        let ok = parts.next().is_some_and(|v| v.starts_with(b"HTTP/1."))
            && parts.next() == Some(b"200".as_slice());
        if !ok {
            return Err(Error::new(
                ErrorKind::ConnectionRefused,
                format!(
                    "proxy refused CONNECT to {host}:{port}: {}",
                    String::from_utf8_lossy(status_line)
                ),
            ));
        }
        Ok(stream)
    }
}

/// Use `proxy` for every connection from now on. Setting the same proxy again
/// is fine; a different one is refused.
pub fn set(proxy: Proxy) -> Result<(), ProxyError> {
    let set = PROXY.get_or_init(|| proxy.clone());
    if *set == proxy {
        Ok(())
    } else {
        Err(ProxyError::AlreadySet)
    }
}

pub fn get() -> Option<&'static Proxy> {
    PROXY.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_needs_http_host_and_port() {
        let proxy = Proxy::parse("http://10.0.2.2:8118").unwrap();
        assert_eq!((proxy.host(), proxy.port()), ("10.0.2.2", 8118));
        assert!(matches!(
            Proxy::parse("socks5h://127.0.0.1:9050"),
            Err(ProxyError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            Proxy::parse("http://10.0.2.2"),
            Err(ProxyError::MissingHostOrPort)
        ));
        assert!(matches!(
            Proxy::parse("http://localhost:8118"),
            Err(ProxyError::HostNotIp(_))
        ));
        let v6 = Proxy::parse("http://[::1]:8118").unwrap();
        assert_eq!(v6.host(), "::1");
    }

    #[tokio::test]
    async fn connect_tunnels_through_a_proxy() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            socket
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\nhello")
                .await
                .unwrap();
            String::from_utf8(head).unwrap()
        });
        let proxy = Proxy::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let mut stream = proxy.connect("chat.signal.org", 443).await.unwrap();
        let mut rest = [0u8; 5];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"hello", "bytes after the header are left");
        let request = server.await.unwrap();
        assert!(request.starts_with("CONNECT chat.signal.org:443 HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn connect_fails_when_the_proxy_refuses() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            socket
                .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                .await
                .unwrap();
        });
        let proxy = Proxy::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        assert!(proxy.connect("chat.signal.org", 443).await.is_err());
    }
}
