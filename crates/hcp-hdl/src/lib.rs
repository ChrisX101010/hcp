//! # HCP HDL Compiler
//!
//! This crate is the compiler pipeline. It takes a Module definition and
//! transforms it through several passes:
//!
//! ```text
//! Module (Rust struct)
//!    │
//!    ▼
//! ECC Pass — injects encoder/decoder for ECC-annotated signals
//!    │
//!    ▼
//! Verilog Backend — emits synthesizable SystemVerilog
//!    │
//!    ▼
//! .sv file → ready for Yosys/Vivado/Quartus
//! ```

pub mod ecc_pass;
pub mod verilog;

pub use ecc_pass::EccPass;
pub use verilog::VerilogEmitter;

// ============================================================================
// CLI Integration: Top-level compile() function
// ============================================================================

use anyhow::{ensure, Context, Result};
use hcp_core::prelude::*;
use hcp_ecc::HammingGenerator;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// Result of emitting the built-in ECC counter and its supporting modules.
#[derive(Debug)]
pub struct CompileResult {
    pub verilog_path: String,
    pub ecc_overhead_pct: f64,
}

/// Emit the built-in Hamming SEC-DED counter. HDL source-file import is unavailable.
pub fn compile(
    input: Option<&str>,
    ecc_scheme: &str,
    width: usize,
    output_dir: &str,
) -> Result<CompileResult> {
    ensure!(
        input.is_none(),
        "external HDL source compilation is unavailable"
    );
    ensure!(
        matches!(ecc_scheme, "hamming-sec-ded" | "hamming"),
        "the built-in counter supports only hamming-sec-ded"
    );
    ensure!(
        (1..=64).contains(&width),
        "the counter width must be between 1 and 64"
    );

    let hamming = HammingGenerator::new(width);
    let encoder = hamming.generate_encoder();
    let decoder = hamming.generate_decoder();
    let counter = create_counter(&hamming, &encoder.name, &decoder.name);
    let output = Path::new(output_dir);
    let mut emitter = VerilogEmitter::new();
    let sources = [&encoder, &decoder, &counter].map(|module| {
        (
            output.join(format!("{}.sv", module.name)),
            emitter.emit_module(module),
        )
    });
    fs::create_dir_all(output).with_context(|| format!("create {}", output.display()))?;
    write_artifacts(&sources)?;

    Ok(CompileResult {
        verilog_path: sources[2].0.to_string_lossy().into_owned(),
        ecc_overhead_pct: (hamming.total_width - width) as f64 * 100.0 / width as f64,
    })
}

fn write_artifacts(sources: &[(PathBuf, String)]) -> Result<()> {
    let mut missing = Vec::new();
    for (path, source) in sources {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file() && fs::read(path)?.as_slice() == source.as_bytes(),
                    "existing output differs: {}; choose another output directory",
                    path.display(),
                );
            }
            Err(error) if error.kind() == ErrorKind::NotFound => missing.push((path, source)),
            Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
        }
    }

    let mut created = Vec::new();
    let written: Result<()> = (|| {
        for (path, source) in missing {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .with_context(|| format!("create {}", path.display()))?;
            created.push(path);
            file.write_all(source.as_bytes())
                .with_context(|| format!("write {}", path.display()))?;
        }
        Ok(())
    })();
    if let Err(mut error) = written {
        for path in created.into_iter().rev() {
            if let Err(cleanup) = fs::remove_file(path) {
                error = error.context(format!("could not remove {}: {cleanup}", path.display()));
            }
        }
        return Err(error);
    }
    Ok(())
}

fn create_counter(hamming: &HammingGenerator, encoder: &str, decoder: &str) -> Module {
    let width = hamming.data_width;
    let encoded_width = hamming.total_width;
    let signal = |name: &str| Expr::Signal(name.to_owned());
    let connection = |port: &str, name: &str| (port.to_owned(), signal(name));
    let mut module = Module::new("counter_ecc");
    module.add_input("clk", 1);
    module.add_input("rst", 1);
    module.add_output("count", width);
    module.add_output("count_err_correctable", 1);
    module.add_output("count_err_uncorrectable", 1);
    module.add_output("count_syndrome", hamming.parity_bits);
    module.add_register("count_encoded", encoded_width);
    module.signals.push(Signal::wire("next_count", width));
    module
        .signals
        .push(Signal::wire("next_count_encoded", encoded_width));

    module.assignments.push(Assignment {
        target: "next_count".to_owned(),
        expression: Expr::BinOp {
            op: BinOpKind::Add,
            left: Box::new(signal("count")),
            right: Box::new(Expr::Literal { value: 1, width }),
        },
    });
    module.instances.push(Instance {
        module_name: encoder.to_owned(),
        instance_name: "encode_next".to_owned(),
        connections: vec![
            connection("data_in", "next_count"),
            connection("encoded_out", "next_count_encoded"),
        ],
    });
    module.instances.push(Instance {
        module_name: decoder.to_owned(),
        instance_name: "decode_count".to_owned(),
        connections: vec![
            connection("encoded_in", "count_encoded"),
            connection("data_out", "count"),
            connection("err_correctable", "count_err_correctable"),
            connection("err_uncorrectable", "count_err_uncorrectable"),
            connection("syndrome", "count_syndrome"),
        ],
    });
    module.always_blocks.push(AlwaysBlock {
        clock: "clk".to_owned(),
        edge: ClockEdge::Rising,
        reset: None,
        statements: vec![Statement::If {
            condition: signal("rst"),
            then_body: vec![Statement::Assign {
                target: "count_encoded".to_owned(),
                value: Expr::Literal {
                    value: 0,
                    width: encoded_width,
                },
            }],
            else_body: vec![Statement::If {
                condition: Expr::UnOp {
                    op: UnOpKind::Not,
                    operand: Box::new(signal("count_err_uncorrectable")),
                },
                then_body: vec![Statement::Assign {
                    target: "count_encoded".to_owned(),
                    value: signal("next_count_encoded"),
                }],
                else_body: vec![],
            }],
        }],
    });
    module
}
