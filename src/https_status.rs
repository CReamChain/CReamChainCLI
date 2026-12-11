use crate::commands::CommandError;
use crate::network::{self, NetResponse};
use crate::tls;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const STATUS_PATH: &str = "/v1/status";
const MAX_HEADERS: usize = 8192;
const MAX_BODY: usize = 8192;

pub fn serve(
    data_dir: &Path,
    listen: &str,
    cert: &Path,
    key: &Path,
) -> Result<String, CommandError> {
    let config = tls::https_server_config(cert, key).map_err(http_error)?;
    network::serve_https_status(data_dir, listen, config)
}

pub(crate) fn handle_client(
    data_dir: &Path,
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    deadline: Instant,
) -> Result<(), CommandError> {
    let mut stream = tls::server_stream(socket, config, deadline).map_err(http_error)?;
    let headers = read_headers(&mut BufReader::new(&mut stream)).map_err(http_error)?;
    let request = headers.split("\r\n").next().unwrap_or_default();
    let (status, body) = match request.split(' ').collect::<Vec<_>>().as_slice() {
        ["GET", STATUS_PATH, "HTTP/1.0" | "HTTP/1.1"] => match network::node_status(data_dir) {
            response @ NetResponse::Status { .. } => {
                let body = serde_json::to_vec(&response).map_err(http_error)?;
                if body.len() <= MAX_BODY {
                    ("200 OK", body)
                } else {
                    unavailable()
                }
            }
            _ => unavailable(),
        },
        ["GET", _, "HTTP/1.0" | "HTTP/1.1"] => {
            ("404 Not Found", br#"{"error":"not found"}"#.to_vec())
        }
        [_, _, "HTTP/1.0" | "HTTP/1.1"] => (
            "405 Method Not Allowed",
            br#"{"error":"only GET is supported"}"#.to_vec(),
        ),
        _ => (
            "400 Bad Request",
            br#"{"error":"invalid request"}"#.to_vec(),
        ),
    };
    let mut reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend(body);
    network::write_bounded(&mut stream, &reply, deadline).map_err(http_error)
}

fn unavailable() -> (&'static str, Vec<u8>) {
    (
        "503 Service Unavailable",
        br#"{"error":"status unavailable"}"#.to_vec(),
    )
}

pub fn fetch(
    address: SocketAddr,
    server_name: &str,
    ca: &Path,
) -> Result<NetResponse, CommandError> {
    let name = network::tls_server_name(&address.to_string(), Some(server_name))?;
    let config = tls::https_client_config(ca).map_err(http_error)?;
    let timeout = Duration::from_secs(5);
    let deadline = Instant::now() + timeout;
    let socket = TcpStream::connect_timeout(&address, timeout).map_err(http_error)?;
    let mut stream = tls::client_stream(socket, config, name, deadline).map_err(http_error)?;
    let host = match server_name.parse::<std::net::Ipv6Addr>() {
        Ok(_) => format!("[{server_name}]"),
        Err(_) => server_name.to_owned(),
    };
    let request = format!(
        "GET {STATUS_PATH} HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n",
        address.port()
    );
    network::write_bounded(&mut stream, request.as_bytes(), deadline).map_err(http_error)?;
    let mut reader = BufReader::new(stream);
    let headers = read_headers(&mut reader).map_err(http_error)?;
    let mut lines = headers.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if !matches!(status.split(' ').nth(1), Some("200")) {
        return Err(http_error(format!("unexpected status response: {status}")));
    }
    let mut lengths = lines.filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case("content-length")
            .then_some(value.trim())
    });
    let length = lengths
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| *length <= MAX_BODY && lengths.next().is_none())
        .ok_or_else(|| http_error("missing or invalid Content-Length"))?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(http_error)?;
    match serde_json::from_slice(&body).map_err(http_error)? {
        response @ NetResponse::Status { .. } => Ok(response),
        _ => Err(http_error("unexpected status payload")),
    }
}

fn read_headers(reader: &mut impl BufRead) -> io::Result<String> {
    let mut headers = Vec::new();
    let mut limited = reader.take(MAX_HEADERS as u64);
    while limited.read_until(b'\n', &mut headers)? != 0 {
        if headers.ends_with(b"\r\n\r\n") {
            return String::from_utf8(headers)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "incomplete or oversized HTTP headers",
    ))
}

fn http_error(error: impl std::fmt::Display) -> CommandError {
    CommandError::InvalidInput(format!("HTTPS status: {error}"))
}
