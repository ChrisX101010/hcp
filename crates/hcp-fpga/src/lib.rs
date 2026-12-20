//! Offline FPGA image checks. No verified programming profiles are available.

use hcp_admit::{Admission, AdmissionPolicy, DenyReason, DesignClaims};
use sha2::{Digest, Sha256};
use std::process::ExitStatus;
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
    #[error("FPGA synthesis and programming require a verified target profile for {0:?}")]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Board {
    Ice40,
    Ecp5,
}

#[derive(Error, Debug, PartialEq, Eq)]
pub enum PreflightError {
    #[error("An empty or placeholder bitstream cannot pass preflight")]
    InvalidBitstream,
    #[error("The declared fabric class does not match {0:?}")]
    WrongBoard(Board),
    #[error("The bitstream length does not match the declared size")]
    SizeMismatch,
    #[error("The bitstream, declared digest and operator pin must match")]
    DigestMismatch,
    #[error("Host policy refused the design: {0:?}")]
    Denied(Vec<DenyReason>),
}

fn invalid_bitstream(bitstream: &[u8]) -> bool {
    bitstream.is_empty() || bitstream == LEGACY_PLACEHOLDER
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

    /// Check the supplied bytes against a trusted operator pin and host policy.
    ///
    /// Obtain `trusted_sha256` independently of the submitted image. The caller
    /// must authenticate the claims upstream, including resource and ECC data.
    /// Success covers only these checks, never physical compatibility or permission
    /// to program hardware. This method performs no file or device I/O.
    pub fn preflight(
        &self,
        bitstream: &[u8],
        trusted_sha256: [u8; 32],
        claims: &DesignClaims,
        policy: &AdmissionPolicy,
    ) -> std::result::Result<(), PreflightError> {
        if invalid_bitstream(bitstream) {
            return Err(PreflightError::InvalidBitstream);
        }
        let family = match self.board {
            Board::Ice40 => "ice40",
            Board::Ecp5 => "ecp5",
        };
        if claims.fabric_class != family {
            return Err(PreflightError::WrongBoard(self.board));
        }
        if u32::try_from(bitstream.len()) != Ok(claims.image_bytes) {
            return Err(PreflightError::SizeMismatch);
        }
        let digest: [u8; 32] = Sha256::digest(bitstream).into();
        if digest != trusted_sha256 || digest != claims.digest {
            return Err(PreflightError::DigestMismatch);
        }
        match policy.evaluate(claims) {
            Admission::Admit => Ok(()),
            Admission::Deny(reasons) => Err(PreflightError::Denied(reasons)),
        }
    }

    /// A family alone cannot identify a safe programming target. Refuse before
    /// staging a file or starting a programmer, even after successful preflight.
    pub async fn flash(&self, bitstream: &[u8]) -> Result<()> {
        if invalid_bitstream(bitstream) {
            return Err(FpgaError::InvalidBitstream);
        }
        Err(FpgaError::MissingTargetProfile(self.board))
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
}
