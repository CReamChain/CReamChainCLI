use clap::{Parser, Subcommand, ValueEnum};
use creamchain_cli::NodeRole;
use creamchain_cli::commands::{self, InitArgs};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "creamchain-cli",
    version,
    about = "CReamChainCLI node (MVP scaffold)"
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
    },
    /// Verify local chain integrity
    Verify,
    /// Run a simple TCP JSON-lines node server
    Serve {
        #[arg(long, default_value = "127.0.0.1:7001")]
        listen: String,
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
    },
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

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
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
        } => commands::cmd_init(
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
        } => commands::cmd_submit_tx(
            &cli.data_dir,
            commands::SubmitTxArgs {
                id,
                from,
                to,
                amount,
                nonce,
                signature,
                broadcast,
            },
        ),
        Commands::ProposeBlock {
            timestamp,
            block_nonce,
            allow_empty,
            broadcast,
        } => commands::cmd_propose_block(
            &cli.data_dir,
            timestamp,
            block_nonce,
            allow_empty,
            broadcast,
        ),
        Commands::Verify => commands::cmd_verify(&cli.data_dir),
        Commands::Serve { listen } => commands::cmd_serve(&cli.data_dir, &listen),
        Commands::PeerAdd { addr } => commands::cmd_peer_add(&cli.data_dir, addr),
        Commands::Peers => commands::cmd_peers(&cli.data_dir),
        Commands::Sync { peer } => commands::cmd_sync(&cli.data_dir, &peer),
    };

    match result {
        Ok(msg) => println!("{msg}"),
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
    }
}
