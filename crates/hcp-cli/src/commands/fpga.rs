use anyhow::{bail, Result};
use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum FpgaCmd {
    /// Reserved for deployment. No verified target profiles are available.
    Deploy(DeployCmd),
    /// Show recognized FPGA families and deployment availability.
    List,
}

#[derive(Args, Debug)]
pub struct DeployCmd {
    #[arg(short, long, default_value = "ice40")]
    pub board: String,
    #[arg(short, long)]
    pub image: Option<String>,
    #[arg(long)]
    pub flash: bool,
    #[arg(long)]
    pub verify: bool,
}

pub fn run(cmd: FpgaCmd, _output_dir: &str) -> Result<()> {
    match cmd {
        FpgaCmd::Deploy(deploy) => {
            bail!("FPGA deployment is unavailable for board {}", deploy.board);
        }
        FpgaCmd::List => {
            println!("Recognized FPGA families: ice40, ecp5");
            println!("FPGA deployment is unavailable. No verified target profiles.");
        }
    }
    Ok(())
}
