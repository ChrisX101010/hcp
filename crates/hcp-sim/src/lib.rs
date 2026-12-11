use std::fs::{create_dir_all, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SimError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, SimError>;

#[derive(Debug)]
pub struct SimConfig {
    pub cycles: u64,
    pub inject_errors: bool,
    pub output_dir: String,
}

#[derive(Debug, Default)]
pub struct SimReport {
    pub cycles: u64,
    pub ecc_corrections: u32,
    pub ecc_uncorrectable: u32,
    pub vcd_path: Option<String>,
}

const DATA_POS: [usize; 8] = [3, 5, 6, 7, 9, 10, 11, 12];
const PARITY_POS: [usize; 4] = [1, 2, 4, 8];
const HAMMING_BITS: usize = 12;

pub fn hamming_encode_8(data: u8) -> u16 {
    let mut encoded: u16 = 0;
    for (i, &pos) in DATA_POS.iter().enumerate() {
        if (data >> i) & 1 == 1 {
            encoded |= 1 << (pos - 1);
        }
    }
    for &p in &PARITY_POS {
        let mut parity = 0;
        for bit in 1..=13 {
            if bit & p == p && DATA_POS.iter().any(|&d| d == bit) {
                parity ^= (encoded >> (bit - 1)) & 1;
            }
        }
        encoded |= parity << (p - 1);
    }
    let overall = encoded.count_ones() % 2;
    encoded | ((overall as u16) << HAMMING_BITS)
}

pub fn hamming_decode_13(encoded: u16) -> (u8, bool, bool) {
    let mut syndrome = 0;
    for &p in &PARITY_POS {
        let mut parity = 0;
        for bit in 1..=HAMMING_BITS {
            if bit & p == p {
                parity ^= (encoded >> (bit - 1)) & 1;
            }
        }
        if parity == 1 {
            syndrome |= p;
        }
    }
    let overall = encoded.count_ones() % 2;
    // The overall parity bit is outside the Hamming syndrome. Odd overall
    // parity identifies one error for the supported one- and two-error cases.
    let (fixed, correctable, uncorrectable) = match (syndrome, overall) {
        (0, 0) => (encoded, false, false),
        (0, 1) => (encoded ^ (1 << HAMMING_BITS), true, false),
        (1..=HAMMING_BITS, 1) => (encoded ^ (1 << (syndrome - 1)), true, false),
        _ => (encoded, false, true),
    };

    let mut data = 0u8;
    for (i, &pos) in DATA_POS.iter().enumerate() {
        if (fixed >> (pos - 1)) & 1 == 1 {
            data |= 1 << i;
        }
    }
    (data, correctable, uncorrectable)
}

pub fn run_simulation(config: SimConfig) -> Result<SimReport> {
    let mut report = SimReport {
        cycles: config.cycles,
        ..Default::default()
    };
    let output = Path::new(&config.output_dir);
    create_dir_all(output)?;
    let path = output.join("simulation.vcd");
    let mut vcd = BufWriter::new(File::create(&path)?);
    writeln!(
        vcd,
        "$version HCP Simulator v0.4.0 $end\n$timescale 1 ns $end"
    )?;
    writeln!(vcd, "$scope module top $end")?;
    writeln!(
        vcd,
        "$var wire 1 ! clk $end\n$var wire 8 # count $end\n$var wire 13 $ encoded $end\n$upscope $end\n$enddefinitions $end"
    )?;

    let mut count: u8 = 0;
    let mut trace = Vec::with_capacity(16);

    for cycle in 0..config.cycles {
        let clk = (cycle % 2 == 0) as u8;
        let mut encoded = hamming_encode_8(count);
        if config.inject_errors {
            encoded ^= match cycle % 4 {
                0 => 0b01,
                1 => 0b11,
                _ => 0,
            };
        }
        let (_decoded, corrected, uncorrectable) = hamming_decode_13(encoded);

        if corrected {
            report.ecc_corrections += 1;
        }
        if uncorrectable {
            report.ecc_uncorrectable += 1;
        }

        if trace.len() < 16 {
            trace.push((cycle, count, encoded, clk));
        }
        writeln!(vcd, "#{}", u128::from(cycle) * 5)?;
        writeln!(vcd, "b{:013b} $", encoded)?;
        writeln!(vcd, "b{:08b} #", count)?;
        writeln!(vcd, "{}!", clk)?;
        if clk == 1 {
            count = count.wrapping_add(1);
        }
    }
    vcd.flush()?;
    report.vcd_path = Some(path.to_string_lossy().into_owned());

    println!("\n  [Sim] ASCII signal trace (first 16 cycles):\n");
    print!("                    clk │ ");
    for t in trace.iter().take(16) {
        print!("{} ", if t.3 == 1 { '█' } else { '░' });
    }
    println!();
    print!("                  count │ ");
    for t in trace.iter().take(16) {
        print!("{:>3} ", t.1);
    }
    println!();
    print!("          count_encoded │ ");
    for t in trace.iter().take(16) {
        print!("{:>3} ", t.2);
    }
    println!("\n");

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::{hamming_decode_13, hamming_encode_8, HAMMING_BITS};

    #[test]
    fn clean_codewords_round_trip_without_error_flags() {
        for data in 0..=u8::MAX {
            assert_eq!(
                hamming_decode_13(hamming_encode_8(data)),
                (data, false, false)
            );
        }
    }

    #[test]
    fn all_single_bit_errors_are_corrected() {
        for data in 0..=u8::MAX {
            let codeword = hamming_encode_8(data);
            for bit in 0..=HAMMING_BITS {
                let received = codeword ^ (1 << bit);
                assert_eq!(
                    hamming_decode_13(received),
                    (data, true, false),
                    "bit {bit}"
                );
            }
        }
    }

    #[test]
    fn all_double_bit_errors_are_detected_without_correction() {
        for data in 0..=u8::MAX {
            let codeword = hamming_encode_8(data);
            for first in 0..=HAMMING_BITS {
                for second in first + 1..=HAMMING_BITS {
                    let received = codeword ^ (1 << first) ^ (1 << second);
                    let (_, corrected, uncorrectable) = hamming_decode_13(received);
                    assert!(!corrected && uncorrectable, "bits {first} and {second}");
                }
            }
        }
    }
}
