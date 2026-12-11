use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use clap::Args;
use hcp_package::{HardwareImage, HcpManifest};

#[derive(Args, Debug)]
pub struct PackageCmd {
    /// A local UTF-8 .v/.sv file or directory with immediate .v/.sv files.
    #[arg(short, long)]
    pub input: PathBuf,
    #[arg(short, long)]
    pub output: Option<String>,
}

pub fn run(cmd: PackageCmd, output_dir: &str) -> Result<()> {
    let paths = verilog_inputs(&cmd.input)?;
    let sources = paths
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .with_context(|| format!("unsupported filename: {}", path.display()))?;
            let content = fs::read_to_string(path)
                .with_context(|| format!("reading Verilog source {}", path.display()))?;
            Ok((name, content))
        })
        .collect::<Result<Vec<_>>>()?;

    let output = PathBuf::from(cmd.output.as_deref().unwrap_or(output_dir));
    fs::create_dir_all(&output)?;
    let destination = output.join("hardware-image.hcp");
    // Reserve a new directory so packaging never overwrites a prior image.
    fs::create_dir(&destination)
        .with_context(|| format!("creating new image directory {}", destination.display()))?;
    if let Err(error) = write_image(&destination, &sources) {
        if let Err(cleanup_error) = fs::remove_dir_all(&destination) {
            return Err(error.context(format!(
                "could not clean up {}: {}",
                destination.display(),
                cleanup_error
            )));
        }
        return Err(error);
    }
    println!(
        "Packaged {} verified Verilog layers to {}",
        sources.len(),
        destination.display()
    );
    Ok(())
}

fn is_verilog(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|value| value.to_str()),
        Some("v" | "sv")
    )
}

fn verilog_inputs(input: &Path) -> Result<Vec<PathBuf>> {
    let input_type = fs::symlink_metadata(input)
        .with_context(|| format!("reading {}", input.display()))?
        .file_type();
    if input_type.is_file() && is_verilog(input) {
        return Ok(vec![input.to_path_buf()]);
    }
    ensure!(
        input_type.is_dir(),
        "package requires a regular .v/.sv file or directory"
    );

    let mut files = Vec::new();
    for entry in fs::read_dir(input)? {
        let entry = entry?;
        if is_verilog(&entry.path()) {
            ensure!(
                entry.file_type()?.is_file(),
                "Verilog input must be a regular file: {}",
                entry.path().display()
            );
            files.push(entry.path());
        }
    }
    ensure!(!files.is_empty(), "the input directory has no .v/.sv files");
    files.sort();
    Ok(files)
}

fn write_image(destination: &Path, sources: &[(&str, String)]) -> Result<()> {
    let manifest = HcpManifest::new(
        "hardware-image",
        env!("CARGO_PKG_VERSION"),
        "Local Verilog source package",
        "HCP",
    );
    let mut image = HardwareImage::create(destination, manifest)?;
    for (name, content) in sources {
        image.add_verilog_file(name, content)?;
    }
    image.finalize()?;
    let verified = HardwareImage::open(destination)?.verify()?;
    ensure!(
        verified.is_ok() && verified.layers_ok == sources.len(),
        "hardware image integrity verification failed: {}",
        verified
    );
    Ok(())
}
