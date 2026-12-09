use anyhow::{bail, Result};
use clap::Args;
use hcp_protocol::{connect_and_ping, run_server, ImageRegistry};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Args, Debug)]
pub struct ServeCmd {
    /// Local address for the legacy registry endpoint.
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// Ping the registry and exit.
    #[arg(long)]
    pub client: bool,
}

pub fn run(cmd: ServeCmd) -> Result<()> {
    if !cmd.bind.ip().is_loopback() {
        bail!("The legacy registry requires a loopback address.");
    }

    let bind = cmd.bind.to_string();
    tokio::runtime::Runtime::new()?.block_on(async {
        if cmd.client {
            let status = connect_and_ping(&bind).await?;
            if status != "ok" {
                bail!("HCP registry returned an unexpected status: {status}");
            }
            println!("HCP registry is reachable at {bind}");
        } else {
            run_server(Arc::new(ImageRegistry::new()), &bind).await?;
        }
        Ok(())
    })
}
