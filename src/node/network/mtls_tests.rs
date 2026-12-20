use super::*;
use crate::commands;
use std::fs;
use std::process::Command;

struct Fixtures(PathBuf);

impl Fixtures {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("creamchain-mtls-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn openssl(&self, args: &[&str]) {
        let executable =
            std::env::var_os("CREAMCHAIN_TEST_OPENSSL").unwrap_or_else(|| "openssl".into());
        let result = Command::new(executable)
            .current_dir(&self.0)
            .args(args)
            .output()
            .expect("OpenSSL is required for this test; set CREAMCHAIN_TEST_OPENSSL if needed");
        assert!(
            result.status.success(),
            "openssl {}: {}",
            args[0],
            String::from_utf8_lossy(&result.stderr)
        );
    }

    fn issue(&self, name: &str, usage: &str, serial: &str) {
        let extensions = format!("{name}.ext");
        fs::write(self.0.join(&extensions), format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:{name}.test\n")).unwrap();
        let key = format!("{name}.key");
        let csr = format!("{name}.csr");
        self.openssl(&[
            "req",
            "-new",
            "-newkey",
            "ed25519",
            "-noenc",
            "-subj",
            &format!("/CN={name}.test"),
            "-keyout",
            &key,
            "-out",
            &csr,
        ]);
        self.openssl(&[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            "trusted.pem",
            "-CAkey",
            "trusted.key",
            "-set_serial",
            serial,
            "-days",
            "1",
            "-extfile",
            &extensions,
            "-out",
            &format!("{name}.pem"),
        ]);
    }

    fn root(&self, name: &str) {
        self.openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ed25519",
            "-noenc",
            "-subj",
            &format!("/CN=creamchain-{name}-test"),
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.pem"),
        ]);
    }
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn with_server<T>(
    config: &Arc<rustls::ServerConfig>,
    client: impl FnOnce(&str) -> T,
) -> (T, Result<(), CommandError>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let config = Arc::clone(config);
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        handle_client_transport(Path::new("unused"), socket, Some(config))
    });
    let result = client(&addr);
    (result, server.join().unwrap())
}

#[test]
#[ignore = "requires OpenSSL to generate ephemeral test certificates"]
fn mtls_loopback_accepts_trusted_peer_and_rejects_bad_credentials() {
    let fixtures = Fixtures::new();
    fixtures.root("trusted");
    fixtures.root("foreign");
    fixtures.issue("server", "serverAuth", "1");
    fixtures.issue("client", "clientAuth", "2");
    let file = |name| fixtures.0.join(name);
    let server = tls::server_config(
        &file("trusted.pem"),
        &file("server.pem"),
        &file("server.key"),
    )
    .unwrap();
    let client = |ca| {
        PeerTransport::MutualTls(
            tls::client_config(&file(ca), &file("client.pem"), &file("client.key")).unwrap(),
        )
    };
    let trusted = client("trusted.pem");

    fn ping(
        addr: &str,
        transport: &PeerTransport,
        name: &str,
    ) -> Result<NetResponse, CommandError> {
        send_request(addr, &NetRequest::Ping, transport, Some(name))
    }
    let (result, server_result) = with_server(&server, |addr| ping(addr, &trusted, "server.test"));
    assert!(matches!(result.unwrap(), NetResponse::Pong));
    server_result.unwrap();

    for (transport, name, expected) in [
        (&trusted, "wrong.test", "certificate not valid for name"),
        (&client("foreign.pem"), "server.test", "UnknownIssuer"),
    ] {
        let (result, server_result) = with_server(&server, |addr| ping(addr, transport, name));
        let error = result.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
        assert!(
            server_result
                .unwrap_err()
                .to_string()
                .contains("TLS handshake")
        );
    }

    let mut roots = rustls::RootCertStore::empty();
    let mut pem = std::io::BufReader::new(fs::File::open(file("trusted.pem")).unwrap());
    for certificate in rustls_pemfile::certs(&mut pem) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let no_certificate = PeerTransport::MutualTls(Arc::new(
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let (result, server_result) =
        with_server(&server, |addr| ping(addr, &no_certificate, "server.test"));
    assert!(result.is_err());
    let error = server_result.unwrap_err().to_string();
    assert!(error.contains("peer sent no certificates"), "{error}");
}

#[test]
#[ignore = "requires OpenSSL to generate ephemeral test certificates"]
fn https_transfers_persist_and_are_included_in_a_block() {
    let fixtures = Fixtures::new();
    fixtures.root("trusted");
    fixtures.issue("server", "serverAuth", "1");
    let path = |name| fixtures.0.join(name);
    let data = path("validator");
    let key = crate::crypto::generate_signing_key().unwrap();
    let sender = crate::crypto::verifying_key_to_hex(&key.verifying_key());
    let recipient_key = crate::crypto::generate_signing_key().unwrap();
    let recipient = crate::crypto::verifying_key_to_hex(&recipient_key.verifying_key());
    fs::write(
        path("allocations.json"),
        serde_json::to_vec(&[crate::Allocation {
            account: sender.clone(),
            amount: 100,
        }])
        .unwrap(),
    )
    .unwrap();
    commands::cmd_init_with_allocations(
        &data,
        tests::validator_args("validator", "validator-cert", "wallet-test", "transfers"),
        Some(&path("allocations.json")),
    )
    .unwrap();
    let state = storage::load_state(&data).unwrap();
    let signed = |id, amount, manifest: &crate::NetworkManifest| {
        let mut tx = Transaction::new(id, "", &recipient, amount, 1, "");
        tx.sign_transfer(manifest, &key);
        tx
    };
    let start_server = |enabled| {
        let config = tls::https_server_config(&path("server.pem"), &path("server.key")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let data = data.clone();
        let worker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            crate::https_status::handle_client(
                &data,
                socket,
                config,
                Instant::now() + NETWORK_TIMEOUT,
                enabled,
            )
        });
        (address, worker)
    };
    let submit = |tx: &Transaction, enabled| {
        let (address, worker) = start_server(enabled);
        let deadline = Instant::now() + NETWORK_TIMEOUT;
        let mut stream = tls::client_stream(
            TcpStream::connect(address).unwrap(),
            tls::https_client_config(&path("trusted.pem")).unwrap(),
            tls_server_name(&address.to_string(), Some("server.test")).unwrap(),
            deadline,
        )
        .unwrap();
        let body = serde_json::to_string(tx).unwrap();
        let request = format!(
            "POST /v1/transactions HTTP/1.1\r\nHost: server.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        write_bounded(&mut stream, request.as_bytes(), deadline).unwrap();
        let mut reader = std::io::BufReader::new(stream);
        let mut response = String::new();
        std::io::BufRead::read_line(&mut reader, &mut response).unwrap();
        let mut length = None;
        loop {
            let mut line = String::new();
            assert!(std::io::BufRead::read_line(&mut reader, &mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut body = vec![0; length.unwrap()];
        std::io::Read::read_exact(&mut reader, &mut body).unwrap();
        let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
        worker.join().unwrap().unwrap();
        (response, result["result"].as_str().unwrap().to_owned())
    };
    let expect = |tx: &Transaction, enabled, code, result: &str| {
        let (status, actual) = submit(tx, enabled);
        assert_eq!(
            status
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap(),
            code
        );
        assert_eq!(actual, result);
    };
    let tx = signed("payment", 25, &state.manifest);
    expect(&tx, false, 405, "method_not_allowed");
    let mut invalid = tx.clone();
    invalid.amount += 1;
    expect(&invalid, true, 422, "transaction_rejected");
    let mut foreign = state.manifest.clone();
    foreign.genesis_hash = "foreign-genesis".into();
    expect(
        &signed("foreign", 25, &foreign),
        true,
        422,
        "transaction_rejected",
    );
    expect(
        &signed("too-much", 101, &state.manifest),
        true,
        422,
        "transaction_rejected",
    );
    assert!(storage::load_state(&data).unwrap().mempool.is_empty());
    expect(&tx, true, 202, "accepted");
    assert_eq!(
        storage::load_state(&data).unwrap().mempool,
        std::slice::from_ref(&tx)
    );
    expect(&tx, true, 200, "already_pending");
    let (address, worker) = start_server(true);
    let retry =
        crate::https_status::submit_transfer(address, "server.test", &path("trusted.pem"), &tx);
    worker.join().unwrap().unwrap();
    assert_eq!(
        retry.unwrap(),
        crate::https_status::TransferSubmission::AlreadyPending
    );
    expect(
        &signed("payment", 26, &state.manifest),
        true,
        409,
        "id_conflict",
    );
    commands::cmd_propose_block(&data, 150, 0, false, None).unwrap();
    let persisted = storage::load_state(&data).unwrap();
    assert!(persisted.mempool.is_empty());
    assert_eq!(persisted.chain[1].transactions, [tx]);
    assert_eq!(
        persisted
            .blockchain()
            .unwrap()
            .account(&recipient)
            .unwrap()
            .balance,
        25
    );
}

#[test]
#[ignore = "requires OpenSSL to generate ephemeral test certificates"]
fn https_status_accepts_clients_without_a_certificate_and_verifies_server_identity() {
    let fixtures = Fixtures::new();
    fixtures.root("trusted");
    fixtures.root("foreign");
    fixtures.issue("server", "serverAuth", "1");
    let path = |name| fixtures.0.join(name);
    let data = path("node");
    tests::init_validator(&data, "status-node", "status-cert");
    let config = tls::https_server_config(&path("server.pem"), &path("server.key")).unwrap();

    let with_status_server = |name, ca, page: Option<(usize, usize)>| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = Arc::clone(&config);
        let data = data.clone();
        let worker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            crate::https_status::handle_client(
                &data,
                socket,
                config,
                Instant::now() + NETWORK_TIMEOUT,
                false,
            )
        });
        let response = match page {
            Some((start, limit)) => {
                crate::https_status::fetch_blocks(address, name, &path(ca), start, limit)
            }
            None => crate::https_status::fetch(address, name, &path(ca)),
        };
        (response, worker.join().unwrap())
    };

    let (response, server) = with_status_server("server.test", "trusted.pem", None);
    server.unwrap();
    assert!(
        matches!(response.unwrap(), NetResponse::Status { node_id, height: 0, .. } if node_id == "status-node")
    );
    assert!(
        with_status_server("wrong.test", "trusted.pem", None)
            .0
            .is_err()
    );
    assert!(
        with_status_server("server.test", "foreign.pem", None)
            .0
            .is_err()
    );

    let fetch_verified = |manifest: &crate::NetworkManifest| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = Arc::clone(&config);
        let data = data.clone();
        let worker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            crate::https_status::handle_client(
                &data,
                socket,
                config,
                Instant::now() + NETWORK_TIMEOUT,
                false,
            )
            .unwrap();
        });
        let chain = crate::https_status::fetch_verified_chain(
            address,
            "server.test",
            &path("trusted.pem"),
            manifest,
        )
        .unwrap();
        worker.join().unwrap();
        chain
    };
    let initial = crate::load_state(&data).unwrap();
    let genesis = fetch_verified(&initial.manifest);
    let profile = path("wallet-profile");
    genesis.save_checkpoint(&profile).unwrap();
    crate::commands::cmd_propose_block(&data, 150, 0, true, None).unwrap();
    let extended = fetch_verified(&initial.manifest);
    assert_eq!(extended.chain().height(), 1);
    extended.save_checkpoint(&profile).unwrap();
    assert!(
        genesis
            .save_checkpoint(&profile)
            .unwrap_err()
            .contains("shorter or divergent")
    );
    extended.save_checkpoint(&profile).unwrap();
    assert!(extended.check_update_from(&genesis).is_ok());
    assert!(
        genesis
            .check_update_from(&extended)
            .unwrap_err()
            .contains("shorter or divergent")
    );

    let (first, server) = with_status_server("server.test", "trusted.pem", Some((0, 1)));
    server.unwrap();
    let NetResponse::Chain {
        blocks,
        chain_height: 1,
        next_start: Some(1),
        tip_hash,
        ..
    } = first.unwrap()
    else {
        panic!("expected the first page with a continuation cursor");
    };
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].header.index, 0);
    let (last, server) = with_status_server("server.test", "trusted.pem", Some((1, 1)));
    server.unwrap();
    let NetResponse::Chain {
        blocks,
        chain_height: 1,
        next_start: None,
        ..
    } = last.unwrap()
    else {
        panic!("expected the final page");
    };
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].hash, tip_hash);

    for (page, expected) in [((0, 0), "400"), ((2, 1), "404")] {
        let (response, server) = with_status_server("server.test", "trusted.pem", Some(page));
        server.unwrap();
        assert!(response.unwrap_err().to_string().contains(expected));
    }
}

#[test]
#[ignore = "requires OpenSSL to generate ephemeral test certificates"]
fn mtls_ca_refresh_persists_signed_list_and_fails_closed() {
    let fixtures = Fixtures::new();
    fixtures.root("trusted");
    fixtures.issue("server", "serverAuth", "1");
    fixtures.issue("client", "clientAuth", "2");
    let file = |name| fixtures.0.join(name);
    let server_config = tls::server_config(
        &file("trusted.pem"),
        &file("server.pem"),
        &file("server.key"),
    )
    .unwrap();
    let client_config = tls::client_config(
        &file("trusted.pem"),
        &file("client.pem"),
        &file("client.key"),
    )
    .unwrap();
    let source = file("source");
    let target = file("target");
    tests::seed_shared_ca(&source, &target);
    tests::init_validator(&target, "target", "target-cert");
    let before = storage::load_state(&target).unwrap();
    let key = crate::crypto::signing_key_from_hex(
        &fs::read_to_string(storage::ca_key_path(&source)).unwrap(),
    )
    .unwrap();
    let mut revocations = before.revocations.clone();
    revocations
        .revoke(crate::RevocationRecord {
            serial: "other-cert".into(),
            revoked_at: 150,
            effective_at_height: 2,
            reason: "test".into(),
        })
        .unwrap();
    let manifest = &before.manifest;
    revocations.sign(
        &manifest.trusted_ca_id,
        &manifest.network_id,
        &manifest.chain_id,
        &key,
    );

    let response = serialize_json_line(
        &CaResponse::Revocations {
            revocations: revocations.clone(),
        },
        "CA response",
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = thread::spawn(move || {
        for authorized in [false, true] {
            let (socket, _) = listener.accept().unwrap();
            let result = handle_ca_client(
                socket,
                Arc::clone(&server_config),
                &response,
                Instant::now() + NETWORK_TIMEOUT,
            );
            assert_eq!(result.is_ok(), authorized, "{result:?}");
        }
    });
    let path = storage::state_path(&target);
    let initial_bytes = fs::read(&path).unwrap();
    let refresh = |name| {
        crate::commands::cmd_refresh_revocations(
            &target,
            &address,
            Arc::clone(&client_config),
            Some(name),
        )
    };
    assert!(refresh("wrong.test").is_err());
    assert_eq!(fs::read(&path).unwrap(), initial_bytes);
    assert!(refresh("server.test").unwrap().contains("sequence 1"));
    server.join().unwrap();
    let mut expected = before;
    expected.revocations = revocations;
    assert_eq!(storage::load_state(&target).unwrap(), expected);
    let updated_bytes = fs::read(&path).unwrap();
    assert!(refresh("server.test").is_err());
    assert_eq!(fs::read(&path).unwrap(), updated_bytes);
}

#[test]
#[ignore = "requires OpenSSL to generate ephemeral test certificates"]
fn mtls_sync_persists_multipage_chain() {
    let fixtures = Fixtures::new();
    fixtures.root("trusted");
    fixtures.issue("server", "serverAuth", "1");
    fixtures.issue("client", "clientAuth", "2");
    let file = |name| fixtures.0.join(name);
    let server_config = tls::server_config(
        &file("trusted.pem"),
        &file("server.pem"),
        &file("server.key"),
    )
    .unwrap();
    let transport = PeerTransport::MutualTls(
        tls::client_config(
            &file("trusted.pem"),
            &file("client.pem"),
            &file("client.key"),
        )
        .unwrap(),
    );

    let source = file("source");
    let target = file("target");
    tests::seed_shared_ca(&source, &target);
    tests::init_validator(&source, "source", "source-cert");
    tests::init_validator(&target, "target", "target-cert");
    let signer = crate::crypto::generate_signing_key().unwrap();
    let recipient = "a".repeat(60_000);
    for height in 1..=3 {
        for item in 0..6 {
            let mut tx =
                Transaction::new(format!("tx-{height}-{item}"), "", &recipient, 1, item, "");
            tx.sign(&signer);
            submit_tx_internal(&source, tx).unwrap();
        }
        crate::commands::cmd_propose_block(&source, 150 + height, 0, false, None).unwrap();
    }
    let expected = storage::load_state(&source).unwrap();
    let before = storage::load_state(&target).unwrap();
    assert_eq!(before.chain.len(), 1);
    assert_eq!(expected.chain.len(), 4);
    assert!(limits::chain_size(&expected.chain).unwrap() > MAX_JSON_LINE_BYTES);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let deadline = Instant::now() + NETWORK_TIMEOUT;
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "timed out waiting for a sync page"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            handle_client_transport(&source, socket, Some(Arc::clone(&server_config))).unwrap();
        }
    });
    let result = cmd_sync(&target, &address, &transport, Some("server.test"));
    server.join().unwrap();
    assert!(result.unwrap().contains("New height: 3"));
    let after = storage::load_state(&target).unwrap();
    assert_eq!(after.chain, expected.chain);
    assert_eq!(after.revocations, expected.revocations);
    assert_eq!(after.node, before.node);
}
