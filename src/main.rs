use clap::{Args, Parser, Subcommand, ValueEnum};
use creamchain_cli::NodeRole;
use creamchain_cli::commands::CommandError;
use creamchain_cli::commands::{self, InitArgs};
use creamchain_cli::network::PeerTransport;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "creamchain-cli",
    version,
    about = "CReamChain node and command-line interface"
)]
struct Cli {
    /// Path to node data directory (stores state.json)
    #[arg(long, default_value = ".creamchain")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize local node state and genesis block
    Init {
        #[arg(long, default_value = "local-ca")]
        trusted_ca_id: String,
        #[arg(long, conflicts_with = "trusted_ca_public_key_file")]
        trusted_ca_public_key: Option<String>,
        #[arg(long)]
        trusted_ca_public_key_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "provision_local_ca")]
        node_certificate_file: Option<PathBuf>,
        #[arg(long)]
        revocation_list_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        provision_local_ca: bool,
        #[arg(long, default_value = "node-1")]
        node_id: String,
        #[arg(long, value_enum, default_value_t = RoleArg::Validator)]
        role: RoleArg,
        #[arg(long, default_value = "cert-0001")]
        cert_serial: String,
        #[arg(long, default_value_t = 0)]
        cert_not_before: u64,
        #[arg(long, default_value_t = u64::MAX)]
        cert_not_after: u64,
        #[arg(long, default_value_t = 1_700_000_000)]
        timestamp: u64,
        #[arg(long, default_value = "creamchain-local")]
        network_id: String,
        #[arg(long, default_value = "creamchain-main")]
        chain_id: String,
        /// Initialize an account-enabled chain with a JSON array of {account, amount} entries
        #[arg(long)]
        allocations_file: Option<PathBuf>,
    },
    /// Show node/chain status
    Status,
    /// Add a transaction to local mempool
    SubmitTx {
        #[arg(long)]
        id: String,
        /// Sender Ed25519 public key, hex-encoded
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value_t = 0)]
        nonce: u64,
        /// Ed25519 signature over the canonical transaction payload, hex-encoded
        #[arg(long)]
        signature: String,
        /// Broadcast tx to configured peers after local accept
        #[arg(long, default_value_t = false)]
        broadcast: bool,
        #[command(flatten)]
        tls: TlsArgs,
    },
    /// Propose a block from local mempool (authorized validators only)
    ProposeBlock {
        #[arg(long, default_value_t = 1_700_000_100)]
        timestamp: u64,
        #[arg(long, default_value_t = 0)]
        block_nonce: u64,
        #[arg(long, default_value_t = false)]
        allow_empty: bool,
        /// Broadcast proposed block to configured peers
        #[arg(long, default_value_t = false)]
        broadcast: bool,
        #[command(flatten)]
        tls: TlsArgs,
    },
    /// Verify local chain integrity
    Verify,
    /// Run the mTLS JSON-lines node server
    Serve {
        #[arg(long, default_value = "127.0.0.1:7001")]
        listen: String,
        #[command(flatten)]
        tls: TlsArgs,
    },
    /// Serve node status and paged blocks over HTTPS without client certificates
    ServeStatus {
        #[arg(long, default_value = "127.0.0.1:7443")]
        listen: String,
        #[arg(long)]
        tls_cert: PathBuf,
        #[arg(long)]
        tls_key: PathBuf,
        /// Enable signed transfer submission on an account-enabled validator
        #[arg(long)]
        accept_transfers: bool,
    },
    /// Serve a signed revocation list over mTLS (no signing key required)
    CaServe {
        #[arg(long, default_value = "127.0.0.1:7002")]
        listen: String,
        #[arg(long)]
        revocation_list_file: PathBuf,
        #[arg(long)]
        trusted_ca_id: String,
        /// Application CA Ed25519 public key, hex-encoded (not the TLS CA)
        #[arg(long)]
        trusted_ca_public_key: String,
        #[arg(long, default_value = "creamchain-local")]
        network_id: String,
        #[arg(long, default_value = "creamchain-main")]
        chain_id: String,
        #[command(flatten)]
        tls: TlsArgs,
    },
    /// Fetch a signed revocation list from a CA service over mTLS
    RefreshRevocations {
        /// CA service address (host:port)
        #[arg(long)]
        ca_service: String,
        /// Expected TLS server DNS name or IP SAN (defaults to the host in --ca-service)
        #[arg(long)]
        tls_server_name: Option<String>,
        #[command(flatten)]
        tls: TlsArgs,
    },
    /// Add a peer address (host:port)
    PeerAdd {
        #[arg(long)]
        addr: String,
    },
    /// List configured peers
    Peers,
    /// Pull chain from a peer and replace local chain if peer is ahead
    Sync {
        #[arg(long)]
        peer: String,
        /// Expected TLS server DNS name or IP SAN (defaults to the host in --peer)
        #[arg(long)]
        tls_server_name: Option<String>,
        #[command(flatten)]
        tls: TlsArgs,
    },
}

#[derive(Args, Clone, Debug)]
struct TlsArgs {
    #[arg(long)]
    tls_ca: Option<PathBuf>,
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
}

impl TlsArgs {
    fn paths(
        &self,
    ) -> Result<(&std::path::Path, &std::path::Path, &std::path::Path), CommandError> {
        match (
            self.tls_ca.as_deref(),
            self.tls_cert.as_deref(),
            self.tls_key.as_deref(),
        ) {
            (Some(ca), Some(cert), Some(key)) => Ok((ca, cert, key)),
            _ => Err(CommandError::InvalidInput(
                "--tls-ca, --tls-cert, and --tls-key are required together for network operations"
                    .into(),
            )),
        }
    }

    fn client_config(&self) -> Result<std::sync::Arc<rustls::ClientConfig>, CommandError> {
        let (ca, cert, key) = self.paths()?;
        creamchain_cli::tls::client_config(ca, cert, key)
            .map_err(|e| CommandError::InvalidInput(format!("TLS configuration: {e}")))
    }

    fn transport(&self) -> Result<PeerTransport, CommandError> {
        self.client_config().map(PeerTransport::MutualTls)
    }

    fn broadcast(&self, broadcast: bool) -> Result<Option<PeerTransport>, CommandError> {
        if broadcast {
            self.transport().map(Some)
        } else if self.tls_ca.is_some() || self.tls_cert.is_some() || self.tls_key.is_some() {
            Err(CommandError::InvalidInput(
                "TLS options require --broadcast on this command".into(),
            ))
        } else {
            Ok(None)
        }
    }
}

#[derive(Clone, Debug, ValueEnum)]
enum RoleArg {
    Validator,
    Observer,
}

impl From<RoleArg> for NodeRole {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Validator => NodeRole::AuthorizedValidator,
            RoleArg::Observer => NodeRole::Observer,
        }
    }
}

fn run(cli: Cli) -> Result<String, CommandError> {
    match cli.command {
        Commands::Init {
            trusted_ca_id,
            trusted_ca_public_key,
            trusted_ca_public_key_file,
            node_certificate_file,
            revocation_list_file,
            provision_local_ca,
            node_id,
            role,
            cert_serial,
            cert_not_before,
            cert_not_after,
            timestamp,
            network_id,
            chain_id,
            allocations_file,
        } => commands::cmd_init_with_allocations(
            &cli.data_dir,
            InitArgs {
                trusted_ca_id,
                trusted_ca_public_key,
                trusted_ca_public_key_file,
                node_certificate_file,
                revocation_list_file,
                provision_local_ca,
                node_id,
                role: role.into(),
                cert_serial,
                cert_not_before,
                cert_not_after,
                timestamp,
                network_id,
                chain_id,
            },
            allocations_file.as_deref(),
        ),
        Commands::Status => commands::cmd_status(&cli.data_dir),
        Commands::SubmitTx {
            id,
            from,
            to,
            amount,
            nonce,
            signature,
            broadcast,
            tls,
        } => commands::cmd_submit_tx(
            &cli.data_dir,
            commands::SubmitTxArgs {
                id,
                from,
                to,
                amount,
                nonce,
                signature,
                broadcast: tls.broadcast(broadcast)?,
            },
        ),
        Commands::ProposeBlock {
            timestamp,
            block_nonce,
            allow_empty,
            broadcast,
            tls,
        } => commands::cmd_propose_block(
            &cli.data_dir,
            timestamp,
            block_nonce,
            allow_empty,
            tls.broadcast(broadcast)?,
        ),
        Commands::Verify => commands::cmd_verify(&cli.data_dir),
        Commands::Serve { listen, tls } => {
            let (ca, cert, key) = tls.paths()?;
            commands::cmd_serve(&cli.data_dir, &listen, ca, cert, key)
        }
        Commands::ServeStatus {
            listen,
            tls_cert,
            tls_key,
            accept_transfers,
        } => creamchain_cli::https_status::serve_api(
            &cli.data_dir,
            &listen,
            &tls_cert,
            &tls_key,
            accept_transfers,
        ),
        Commands::CaServe {
            listen,
            revocation_list_file,
            trusted_ca_id,
            trusted_ca_public_key,
            network_id,
            chain_id,
            tls,
        } => {
            let (ca, cert, key) = tls.paths()?;
            commands::cmd_ca_serve(
                creamchain_cli::CaServeArgs {
                    revocation_list_file: &revocation_list_file,
                    listen: &listen,
                    trusted_ca_id: &trusted_ca_id,
                    trusted_ca_public_key: &trusted_ca_public_key,
                    network_id: &network_id,
                    chain_id: &chain_id,
                },
                ca,
                cert,
                key,
            )
        }
        Commands::RefreshRevocations {
            ca_service,
            tls_server_name,
            tls,
        } => commands::cmd_refresh_revocations(
            &cli.data_dir,
            &ca_service,
            tls.client_config()?,
            tls_server_name.as_deref(),
        ),
        Commands::PeerAdd { addr } => commands::cmd_peer_add(&cli.data_dir, addr),
        Commands::Peers => commands::cmd_peers(&cli.data_dir),
        Commands::Sync {
            peer,
            tls,
            tls_server_name,
        } => {
            let transport = tls.transport()?;
            commands::cmd_sync(&cli.data_dir, &peer, &transport, tls_server_name.as_deref())
        }
    }
}

fn main() {
    match run(Cli::parse()) {
        Ok(msg) => println!("{msg}"),
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
    }
}
