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
    },
    /// Show node/chain status
    Status,
    /// Add a transaction to local mempool
    SubmitTx {
        #[arg(long)]
        id: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value_t = 0)]
        nonce: u64,
        #[arg(long, default_value = "")]
        signature: String,
    },
    /// Propose a block from local mempool (authorized validators only)
    ProposeBlock {
        #[arg(long, default_value_t = 1_700_000_100)]
        timestamp: u64,
        #[arg(long, default_value_t = 0)]
        block_nonce: u64,
        #[arg(long, default_value = "LOCAL-BLOCK-SIG")]
        signature: String,
        #[arg(long, default_value_t = false)]
        allow_empty: bool,
    },
    /// Verify local chain integrity
    Verify,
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
            node_id,
            role,
            cert_serial,
            cert_not_before,
            cert_not_after,
            timestamp,
        } => commands::cmd_init(
            &cli.data_dir,
            InitArgs {
                trusted_ca_id,
                node_id,
                role: role.into(),
                cert_serial,
                cert_not_before,
                cert_not_after,
                timestamp,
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
        } => commands::cmd_submit_tx(&cli.data_dir, id, from, to, amount, nonce, signature),
        Commands::ProposeBlock {
            timestamp,
            block_nonce,
            signature,
            allow_empty,
        } => commands::cmd_propose_block(
            &cli.data_dir,
            timestamp,
            block_nonce,
            signature,
            allow_empty,
        ),
        Commands::Verify => commands::cmd_verify(&cli.data_dir),
    };

    match result {
        Ok(msg) => println!("{msg}"),
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
    }
}
