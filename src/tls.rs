use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::fs::{self, File};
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

fn validate_private_key_file(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|e| at_path(path, e))?;
    if !metadata.file_type().is_file() {
        return Err(at_path(
            path,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS private key is not a regular file",
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(at_path(
                path,
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TLS private key is accessible by group or other users",
                ),
            ));
        }
    }
    Ok(())
}

fn load_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    validate_private_key_file(path)?;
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

pub(crate) fn https_server_config(cert: &Path, key: &Path) -> io::Result<Arc<ServerConfig>> {
    let config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(load_certs(cert)?, load_key(key)?)
        .map_err(invalid)?;
    Ok(Arc::new(config))
}

pub(crate) fn https_client_config(ca: &Path) -> io::Result<Arc<ClientConfig>> {
    let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(load_roots(ca)?)
        .with_no_client_auth();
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn private_key_loader_rejects_directory() {
        assert_eq!(
            load_key(&std::env::temp_dir()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(unix)]
    fn temp_path(name: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("creamchain_tls_{name}_{nonce}"))
    }

    #[cfg(unix)]
    #[test]
    fn private_key_file_accepts_private_regular_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("private");
        std::fs::write(&path, b"fixture").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_private_key_file(&path).is_ok());
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_file_rejects_group_or_other_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("broad");
        std::fs::write(&path, b"fixture").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            validate_private_key_file(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_file_rejects_symlink() {
        let target = temp_path("target");
        let link = temp_path("link");
        std::fs::write(&target, b"fixture").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            validate_private_key_file(&link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let _ = std::fs::remove_file(link);
        let _ = std::fs::remove_file(target);
    }
}
