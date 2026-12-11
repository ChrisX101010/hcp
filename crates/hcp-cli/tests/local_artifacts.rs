use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::Result;
use hcp_package::HardwareImage;

fn hcp(args: &[&str], folder: &Path) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_hcp"))
        .args(args)
        .current_dir(folder)
        .output()?)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn simulate_injects_real_faults_and_writes_waveform() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let output = hcp(
        &[
            "simulate",
            "--cycles",
            "8",
            "--inject-errors",
            "--output",
            "wave",
        ],
        folder.path(),
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("8 cycles: 2 corrected, 2 uncorrectable"));
    let vcd = fs::read_to_string(folder.path().join("wave/simulation.vcd"))?;
    assert!(vcd.contains("$enddefinitions $end\n#0\nb0000000000001 $\n"));
    assert_eq!(vcd.lines().filter(|line| line.starts_with('#')).count(), 8);
    Ok(())
}

#[test]
fn simulate_reports_unsupported_modules_without_creating_output() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let output = hcp(
        &["simulate", "--module", "arbitrary.sv", "--output", "wave"],
        folder.path(),
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("built-in counter_ecc"));
    assert!(!folder.path().join("wave").exists());
    Ok(())
}

#[test]
fn package_writes_verified_layers_and_preserves_existing_image() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let inputs = folder.path().join("sources");
    fs::create_dir(&inputs)?;
    fs::write(inputs.join("b.v"), "module b(); endmodule\n")?;
    fs::write(inputs.join("a.sv"), "module a(); endmodule\n")?;
    let params = ["package", "--input", "sources", "--output", "destination"];
    let output = hcp(&params, folder.path())?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Packaged 2 verified Verilog layers"));
    let destination = folder.path().join("destination/hardware-image.hcp");
    let image = HardwareImage::open(&destination)?;
    assert_eq!(image.list_verilog_files()?, ["a.sv", "b.v"]);
    assert_eq!(image.verify()?.layers_ok, 2);
    let manifest = fs::read(destination.join("hcp.json"))?;
    let output = hcp(&params, folder.path())?;
    assert!(!output.status.success());
    assert_eq!(fs::read(destination.join("hcp.json"))?, manifest);
    Ok(())
}

#[test]
fn package_declines_missing_input_before_creating_output() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let output = hcp(
        &[
            "package",
            "--input",
            "missing.sv",
            "--output",
            "destination",
        ],
        folder.path(),
    )?;
    assert!(!output.status.success());
    assert!(!folder.path().join("destination").exists());
    Ok(())
}

#[test]
fn compile_declines_unsupported_inputs_before_creating_output() -> Result<()> {
    let folder = tempfile::tempdir()?;
    fs::write(folder.path().join("other.sv"), "module other; endmodule\n")?;
    for (flag, value, reason) in [
        ("--input", "other.sv", "external HDL source"),
        ("--ecc", "bch", "supports only hamming-sec-ded"),
        ("--width", "0", "between 1 and 64"),
        ("--width", "65", "between 1 and 64"),
    ] {
        let output = hcp(&["compile", "--output", "rtl", flag, value], folder.path())?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains(reason), "{}", stderr(&output));
        assert!(!folder.path().join("rtl").exists());
    }
    Ok(())
}

#[test]
fn compile_respects_output_directory_and_preserves_existing_files() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let commands = ["compile", "--output", "counter files", "--ecc", "hamming"];
    let output = hcp(&commands, folder.path())?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("ECC overhead: 62.5%"));
    let rtl = folder.path().join("counter files");
    assert!(rtl.join("hamming_enc_8.sv").is_file());
    assert!(rtl.join("hamming_dec_8.sv").is_file());
    let counter = rtl.join("counter_ecc.sv");
    assert!(counter.is_file());
    assert!(hcp(&commands, folder.path())?.status.success());
    fs::write(&counter, "owned existing output")?;
    let output = hcp(&commands, folder.path())?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("existing output differs"));
    assert_eq!(fs::read_to_string(counter)?, "owned existing output");
    Ok(())
}

#[test]
fn demo_runs_local_stages_and_produces_verified_artifacts() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let output = hcp(&["demo", "--output", "demo"], folder.path())?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("20 cycles, 5 corrected, 5 uncorrectable"));
    assert!(!stdout(&output).contains("Published"));
    let root = folder.path().join("demo");
    let hardware = HardwareImage::open(&root.join("hardware-image.hcp"))?;
    assert_eq!(
        hardware.list_verilog_files()?,
        ["counter_ecc.sv", "hamming_dec_8.sv", "hamming_enc_8.sv"]
    );
    assert_eq!(hardware.verify()?.layers_ok, 3);
    assert!(root.join("waveform/simulation.vcd").is_file());
    Ok(())
}

#[test]
fn generated_counter_runs_and_hardware_ecc_corrects_single_bit_errors() -> Result<()> {
    let strict = std::env::var_os("HCP_REQUIRE_IVERILOG").is_some();
    if Command::new("iverilog").arg("-V").output().is_err() {
        assert!(!strict, "strict HDL gate requires Icarus Verilog");
        return Ok(());
    }
    let folder = tempfile::tempdir()?;
    let output = hcp(&["compile", "--output", "rtl"], folder.path())?;
    assert!(output.status.success(), "{}", stderr(&output));
    fs::write(
        folder.path().join("counter_tb.sv"),
        include_str!("counter_ecc_tb.sv"),
    )?;
    let mut iverilog = Command::new("iverilog");
    if cfg!(windows) {
        iverilog.arg("-u");
    }
    let compiled = iverilog
        .args([
            "-g2012",
            "-s",
            "counter_tb",
            "-o",
            "counter.vvp",
            "rtl/hamming_enc_8.sv",
            "rtl/hamming_dec_8.sv",
            "rtl/counter_ecc.sv",
            "counter_tb.sv",
        ])
        .current_dir(folder.path())
        .output()?;
    assert!(compiled.status.success(), "{}", stderr(&compiled));
    let simulation = Command::new("vvp")
        .arg("counter.vvp")
        .current_dir(folder.path())
        .output()?;
    assert!(
        simulation.status.success(),
        "{}\n{}",
        stdout(&simulation),
        stderr(&simulation)
    );
    assert!(stdout(&simulation).contains("HCP_COUNTER_ECC=PASS"));
    Ok(())
}
