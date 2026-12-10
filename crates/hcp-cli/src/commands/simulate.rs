use anyhow::{ensure, Result};
use clap::Args;
use hcp_sim::SimConfig;

/// Simulate the built-in 8-bit counter with optional SEC-DED faults.
#[derive(Args, Debug)]
pub struct SimulateCmd {
    /// Module to simulate (currently counter_ecc).
    #[arg(short, long)]
    pub module: Option<String>,
    #[arg(short, long, default_value = "20")]
    pub cycles: u64,
    /// Inject one bit error, two bit errors, and two clean cycles in rotation.
    #[arg(long)]
    pub inject_errors: bool,
    /// Open a waveform viewer (currently unavailable).
    #[arg(long)]
    pub view: bool,
    #[arg(short, long)]
    pub output: Option<String>,
}

pub fn run(cmd: SimulateCmd, output_dir: &str) -> Result<()> {
    ensure!(
        matches!(cmd.module.as_deref(), None | Some("counter_ecc")),
        "the simulator supports only the built-in counter_ecc module"
    );
    ensure!(!cmd.view, "opening a waveform viewer is unavailable");
    ensure!(cmd.cycles > 0, "simulation requires at least one cycle");

    let report = hcp_sim::run_simulation(SimConfig {
        cycles: cmd.cycles,
        inject_errors: cmd.inject_errors,
        output_dir: cmd.output.unwrap_or_else(|| output_dir.to_owned()),
    })?;
    println!(
        "Simulated {} cycles: {} corrected, {} uncorrectable",
        report.cycles, report.ecc_corrections, report.ecc_uncorrectable
    );
    if let Some(path) = report.vcd_path {
        println!("Waveform: {}", path);
    }
    Ok(())
}
