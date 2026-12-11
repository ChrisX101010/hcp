use std::path::Path;

use anyhow::{Context, Result};

pub fn run(output_dir: &str) -> Result<()> {
    let root = Path::new(output_dir);
    let sources = root.join("rtl");
    std::fs::create_dir_all(root)?;
    std::fs::create_dir(&sources)
        .with_context(|| format!("create fresh demo directory {}", sources.display()))?;
    let sources_dir = sources.to_str().context("invalid RTL output path")?;
    let compiled = hcp_hdl::compile(None, "hamming-sec-ded", 8, sources_dir)?;
    println!("Compiled built-in counter_ecc to {}", compiled.verilog_path);

    super::package::run(
        super::PackageCmd {
            input: sources,
            output: None,
        },
        output_dir,
    )?;

    let waveform = root.join("waveform");
    let sim_report = hcp_sim::run_simulation(hcp_sim::SimConfig {
        cycles: 20,
        inject_errors: true,
        output_dir: waveform.to_string_lossy().into_owned(),
    })?;
    println!(
        "Software counter simulation: {} cycles, {} corrected, {} uncorrectable",
        sim_report.cycles, sim_report.ecc_corrections, sim_report.ecc_uncorrectable
    );
    if let Some(path) = sim_report.vcd_path {
        println!("Waveform: {path}");
    }
    println!("Local demo artifacts: RTL, verified source package, and software waveform.");
    Ok(())
}
