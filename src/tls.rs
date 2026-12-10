use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn at_path(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(File::open(path).map_err(|e| at_path(path, e))?);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| at_path(path, e))?;
    if certs.is_empty() {
        return Err(at_path(path, invalid("PEM file contains no certificates")));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(File::open(path).map_err(|e| at_path(path, e))?);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| at_path(path, e))?
        .ok_or_else(|| at_path(path, invalid("PEM file contains no private key")))
}

fn load_roots(path: &Path) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in load_certs(path)? {
        roots
            .add(certificate)
            .map_err(|e| at_path(path, invalid(e)))?;
    }
    Ok(roots)
}

pub fn server_config(ca: &Path, cert: &Path, key: &Path) -> io::Result<Arc<ServerConfig>> {
    let verifier = WebPkiClientVerifier::builder(Arc::new(load_roots(ca)?))
        .build()
        .map_err(invalid)?;
    let config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certs(cert)?, load_key(key)?)
        .map_err(invalid)?;
    Ok(Arc::new(config))
}

pub fn client_config(ca: &Path, cert: &Path, key: &Path) -> io::Result<Arc<ClientConfig>> {
    let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(load_roots(ca)?)
        .with_client_auth_cert(load_certs(cert)?, load_key(key)?)
        .map_err(invalid)?;
    Ok(Arc::new(config))
}

pub(crate) struct DeadlineSocket {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "network deadline exceeded",
            ));
        }
        Ok(remaining)
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub(crate) trait Transport: Read + Write + Send {
    fn socket(&mut self) -> &mut DeadlineSocket;
}

impl Transport for DeadlineSocket {
    fn socket(&mut self) -> &mut DeadlineSocket {
        self
    }
}

impl Transport for StreamOwned<ClientConnection, DeadlineSocket> {
    fn socket(&mut self) -> &mut DeadlineSocket {
        &mut self.sock
    }
}

impl Transport for StreamOwned<ServerConnection, DeadlineSocket> {
    fn socket(&mut self) -> &mut DeadlineSocket {
        &mut self.sock
    }
}

pub(crate) fn set_deadline(stream: &mut dyn Transport, deadline: Instant) -> io::Result<()> {
    stream.socket().deadline = deadline;
    stream.socket().remaining().map(|_| ())
}

#[cfg(test)]
pub(crate) fn plaintext(stream: TcpStream) -> DeadlineSocket {
    DeadlineSocket {
        stream,
        deadline: Instant::now(),
    }
}

pub(crate) fn server_stream(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    deadline: Instant,
) -> io::Result<impl Transport> {
    let mut socket = DeadlineSocket { stream, deadline };
    let mut connection = ServerConnection::new(config).map_err(invalid)?;
    connection.complete_io(&mut socket)?;
    socket.remaining()?;
    Ok(StreamOwned::new(connection, socket))
}

pub(crate) fn client_stream(
    stream: TcpStream,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    deadline: Instant,
) -> io::Result<impl Transport> {
    let mut socket = DeadlineSocket { stream, deadline };
    let mut connection = ClientConnection::new(config, name).map_err(invalid)?;
    connection.complete_io(&mut socket)?;
    socket.remaining()?;
    Ok(StreamOwned::new(connection, socket))
}
