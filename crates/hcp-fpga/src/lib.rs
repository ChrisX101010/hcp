use std::{
    io,
    path::Path,
    process::{Command, ExitStatus},
};
use thiserror::Error;

const LEGACY_PLACEHOLDER: &[u8] = &[0xAB, 0xCD, 0xEF];

#[derive(Error, Debug)]
pub enum FpgaError {
    #[error("Board not supported: {0}")]
    UnsupportedBoard(String),
    #[error("Tool not found: {0}")]
    ToolNotFound(String),
    #[error("Synthesis failed: {0}")]
    SynthesisError(String),
    #[error("Bitstream generation requires a verified target profile for {0:?}")]
    MissingTargetProfile(Board),
    #[error("An empty or placeholder bitstream cannot be programmed")]
    InvalidBitstream,
    #[error("Programmer {tool} failed with {status}")]
    ProgrammingError {
        tool: &'static str,
        status: ExitStatus,
    },
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, FpgaError>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Board {
    Ice40,
    Ecp5,
}

pub struct FpgaDeployer {
    pub board: Board,
    pub work_dir: String,
}

impl FpgaDeployer {
    /// A board family alone cannot select the part, pins, and packing format.
    pub async fn synthesize(&self, _verilog_dir: &str) -> Result<Vec<u8>> {
        Err(FpgaError::MissingTargetProfile(self.board))
    }

    /// Invoke the programmer for an externally validated board-specific bitstream.
    pub async fn flash(&self, bitstream: &[u8]) -> Result<()> {
        if bitstream.is_empty() || bitstream == LEGACY_PLACEHOLDER {
            return Err(FpgaError::InvalidBitstream);
        }

        let path = Path::new(&self.work_dir).join("output.bin");
        std::fs::write(&path, bitstream)?;
        let tool = match self.board {
            Board::Ice40 => "iceprog",
            Board::Ecp5 => "openFPGALoader",
        };
        tracing::info!("Flashing with {}...", tool);
        check_programmer_result(tool, Command::new(tool).arg(&path).status())
    }
}

fn check_programmer_result(tool: &'static str, result: io::Result<ExitStatus>) -> Result<()> {
    match result {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(FpgaError::ProgrammingError { tool, status }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(FpgaError::ToolNotFound(tool.to_owned()))
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn board_families_cannot_generate_a_bitstream() {
        for board in [Board::Ice40, Board::Ecp5] {
            let deployer = FpgaDeployer {
                board,
                work_dir: std::env::current_exe().unwrap().display().to_string(),
            };
            assert!(matches!(
                deployer.synthesize("").await,
                Err(FpgaError::MissingTargetProfile(target)) if target == board
            ));
        }
    }

    #[tokio::test]
    async fn invalid_bitstreams_are_rejected_before_staging() {
        let deployer = FpgaDeployer {
            board: Board::Ice40,
            work_dir: std::env::current_exe().unwrap().display().to_string(),
        };
        for bitstream in [&[][..], LEGACY_PLACEHOLDER] {
            assert!(matches!(
                deployer.flash(bitstream).await,
                Err(FpgaError::InvalidBitstream)
            ));
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn checks_programmer_exit_status_without_running_a_programmer() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;

        let failure_code = if cfg!(unix) { 1 << 8 } else { 1 };
        assert!(check_programmer_result("fixture", Ok(ExitStatus::from_raw(0))).is_ok());
        assert!(matches!(
            check_programmer_result("fixture", Ok(ExitStatus::from_raw(failure_code))),
            Err(FpgaError::ProgrammingError { tool: "fixture", status })
                if status.code() == Some(1)
        ));
    }
}
