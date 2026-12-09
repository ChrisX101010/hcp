use anyhow::Result;
use clap::{Args, Subcommand};
use hcp_protocol::{ImageRegistry, MeshNode};
use std::sync::Arc;

#[derive(Subcommand, Debug)]
pub enum NodeCmd {
    Start(StartArgs),
    List,
}

#[derive(Args, Debug)]
pub struct StartArgs {
    #[arg(short, long, default_value = "8080")]
    pub port: u16,
    /// Manually connect to a local peer at a loopback address and port.
    #[arg(long)]
    pub connect: Option<String>,
}

pub fn run(cmd: NodeCmd) -> Result<()> {
    match cmd {
        NodeCmd::Start(args) => {
            println!("Starting local legacy HCP mesh on port {}...", args.port);
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async {
                let registry = Arc::new(ImageRegistry::new());
                let mut node = MeshNode::new(args.port, registry);
                if let Some(addr) = args.connect {
                    node.add_initial_peer(addr);
                }
                node.run().await
            })?;
        }
        NodeCmd::List => {
            println!("Peer listing requires a running node daemon.");
        }
    }
    Ok(())
}
