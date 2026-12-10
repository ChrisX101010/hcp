use anyhow::Result;
use clap::Args;

/// Emit the built-in hardware counter with Hamming SEC-DED protection.
#[derive(Args, Debug)]
pub struct CompileCmd {
    /// External source file (currently unsupported).
    #[arg(short, long)]
    pub input: Option<String>,

    /// ECC scheme for the built-in counter.
    #[arg(short, long, default_value = "hamming-sec-ded")]
    pub ecc: String,

    /// Data width of the counter (1 to 64 bits).
    #[arg(short, long, default_value = "8")]
    pub width: usize,
}

pub fn run(cmd: CompileCmd, output_dir: &str) -> Result<()> {
    let result = hcp_hdl::compile(cmd.input.as_deref(), &cmd.ecc, cmd.width, output_dir)?;
    println!(
        "Compiled built-in counter_ecc to {} (ECC overhead: {:.1}%)",
        result.verilog_path, result.ecc_overhead_pct
    );
    Ok(())
}
