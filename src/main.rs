use creamchain_cli::{
    Blockchain, NodeCertificate, NodeIdentity, NodeRole, RevocationList, can_sign_blocks,
    make_genesis_block, startup_banner,
};

fn main() {
    println!("{}", startup_banner());

    // Minimal local demo: trusted CA + one authorized validator + genesis chain.
    let trusted_ca = "local-ca";
    let validator = NodeIdentity {
        node_id: "node-1".to_string(),
        role: NodeRole::AuthorizedValidator,
        certificate: Some(NodeCertificate {
            node_id: "node-1".to_string(),
            issuer_ca_id: trusted_ca.to_string(),
            serial: "cert-0001".to_string(),
            not_before: 0,
            not_after: u64::MAX,
            ca_signature: "CA-SIG:local-ca:node-1:demo".to_string(),
        }),
    };
    let revocations = RevocationList::new();

    match can_sign_blocks(&validator, trusted_ca, &revocations, 1_700_000_000) {
        Ok(()) => {
            let genesis = make_genesis_block(1_700_000_000, &validator.node_id);
            match Blockchain::new(trusted_ca, genesis) {
                Ok(chain) => {
                    println!("Node '{}' is authorized to sign blocks.", validator.node_id);
                    println!("Genesis initialized. Chain height: {}", chain.height());
                }
                Err(err) => eprintln!("Failed to initialize chain: {err}"),
            }
        }
        Err(err) => eprintln!("Node '{}' is NOT authorized: {err}", validator.node_id),
    }
}
