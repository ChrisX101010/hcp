//! Offline Lab02 simulation profile. Verifies one immutable snapshot, then drops it.
//! Usage: lab04_verify SNAPSHOT PROOF ED25519_PUB MLDSA65_PUB TARGET EPOCH
//! Supply trusted local raw public keys and expected target/epoch independently.
//! This example does not maintain a rollback floor, run HDL or authorize hardware.
//!
//! Snapshot framing for this local example: u32 count, then strictly sorted
//! [u32 name length, ASCII name, u32 data length, bytes] records, all big endian.
//! The same frozen map feeds the Lab02 signature verifier and the schema check.

use hcp_package::dual_proof::{verify_signatures, Pins, ProofError};
use serde::de::{Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::process::ExitCode;

type Files = BTreeMap<String, Vec<u8>>;
type Check<T> = Result<T, &'static str>;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_JSON: usize = 1024 * 1024;

fn regular(path: &OsStr) -> Check<File> {
    if !fs::symlink_metadata(path).map_err(|_| "input")?.is_file() {
        return Err("input");
    }
    let file = File::open(path).map_err(|_| "input")?;
    if !file.metadata().map_err(|_| "input")?.is_file() {
        return Err("input");
    }
    Ok(file)
}

fn end(input: &mut impl Read) -> bool {
    matches!(input.read(&mut [0]), Ok(0))
}

fn fixed<const N: usize>(path: &OsStr) -> Check<[u8; N]> {
    let mut file = regular(path)?;
    let mut buf = [0; N];
    file.read_exact(&mut buf).map_err(|_| "length")?;
    if !end(&mut file) {
        return Err("length");
    }
    Ok(buf)
}

fn length(input: &mut impl Read) -> Check<usize> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes).map_err(|_| "framing")?;
    Ok(u32::from_be_bytes(bytes) as usize)
}

fn snapshot(mut input: impl Read) -> Check<Files> {
    let count = length(&mut input)?;
    if !(1..=4096).contains(&count) {
        return Err("framing");
    }
    let mut files = Files::new();
    let mut remaining = MAX_BYTES;
    for _ in 0..count {
        let len = length(&mut input)?;
        if !(1..160).contains(&len) {
            return Err("framing");
        }
        let mut name = vec![0; len];
        input.read_exact(&mut name).map_err(|_| "framing")?;
        let name = String::from_utf8(name).map_err(|_| "framing")?;
        if !name.is_ascii() || files.keys().next_back().is_some_and(|last| last >= &name) {
            return Err("framing");
        }
        let size = length(&mut input)?;
        remaining = remaining.checked_sub(size).ok_or("framing")?;
        let mut data = vec![0; size];
        input.read_exact(&mut data).map_err(|_| "framing")?;
        files.insert(name, data);
    }
    if !end(&mut input) {
        return Err("framing");
    }
    Ok(files)
}

// Normal Value deserialization silently overwrites repeated object keys.
// Reject duplicates after escape decoding at every depth, including annotations.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Unique;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value with unique object keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom("duplicate JSON key"));
            }
            object.insert(key, map.next_value::<Unique>()?.0);
        }
        Ok(Unique(Value::Object(object)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        let mut array = Vec::new();
        while let Some(value) = seq.next_element::<Unique>()? {
            array.push(value.0);
        }
        Ok(Unique(Value::Array(array)))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Unique, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<Unique, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<Unique, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Unique, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<Unique, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_unit<E: Error>(self) -> Result<Unique, E> {
        Ok(Unique(Value::Null))
    }
}

fn object(data: &[u8]) -> Check<Value> {
    if data.len() > MAX_JSON {
        return Err("schema");
    }
    let Unique(value) = serde_json::from_slice(data).map_err(|_| "schema")?;
    if !value.is_object() {
        return Err("schema");
    }
    Ok(value)
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn verilog_name(path: &str) -> bool {
    let Some(name) = path.strip_prefix("verilog/") else {
        return false;
    };
    let Some(stem) = name.strip_suffix(".sv").or_else(|| name.strip_suffix(".v")) else {
        return false;
    };
    (1..=111).contains(&stem.len())
        && !stem.starts_with(['.', '-'])
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn inspect(files: &Files, target: &str) -> Check<()> {
    let raw = files.get("hcp.json").ok_or("schema")?;
    let manifest = object(raw)?;
    let layout = object(files.get("oci-layout").ok_or("schema")?)?;
    let index = object(files.get("index.json").ok_or("schema")?)?;
    let pkg = &manifest["package"];
    let name = pkg["name"].as_str().ok_or("schema")?;
    let version = pkg["version"].as_str().ok_or("schema")?;
    let targets = json!([{"kind": "simulation", "name": target, "prebuilt": false}]);
    if manifest["schema_version"].as_u64() != Some(1)
        || manifest["targets"] != targets
        || manifest["dependencies"] != json!([])
        || name.is_empty()
        || version.is_empty()
        || layout != json!({"imageLayoutVersion": "1.0.0"})
        || index["schemaVersion"].as_u64() != Some(2)
    {
        return Err("schema");
    }

    let [entry] = index["manifests"].as_array().ok_or("schema")?.as_slice() else {
        return Err("schema");
    };
    let md = digest(raw);
    let blob = format!("blobs/sha256/{}", &md[7..]);
    if entry["digest"] != md
        || entry["size"].as_u64() != Some(raw.len() as u64)
        || entry["mediaType"] != "application/vnd.hcp.manifest.v1+json"
        || entry["annotations"]["org.opencontainers.image.ref.name"] != format!("{name}:{version}")
        || files.get(&blob) != Some(raw)
    {
        return Err("schema");
    }
    let layers = manifest["layers"].as_array().ok_or("schema")?;
    if !(1..=2048).contains(&layers.len()) {
        return Err("schema");
    }
    let mut required = BTreeSet::from([
        "hcp.json".to_string(),
        "oci-layout".to_string(),
        "index.json".to_string(),
        blob,
    ]);
    let mut hdl = BTreeSet::new();
    for layer in layers {
        let d = layer["digest"].as_str().ok_or("schema")?;
        let hex = d.strip_prefix("sha256:").ok_or("schema")?;
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("schema");
        }
        let path = format!("blobs/sha256/{hex}");
        let data = files.get(&path).ok_or("schema")?;
        if !required.insert(path)
            || layer["size"].as_u64() != Some(data.len() as u64)
            || digest(data) != d
        {
            return Err("schema");
        }
        let media = match layer["layer_type"].as_str() {
            Some("GeneratedVerilog") => {
                hdl.insert(d.to_string());
                "application/vnd.hcp.verilog.v1"
            }
            Some("EccProofs") => "application/vnd.hcp.ecc-report.v1",
            _ => return Err("schema"),
        };
        if layer["media_type"] != media {
            return Err("schema");
        }
    }
    if hdl.is_empty() {
        return Err("schema");
    }
    for (path, data) in files {
        if !required.contains(path) && (!verilog_name(path) || !hdl.remove(&digest(data))) {
            return Err("schema");
        }
    }
    if !hdl.is_empty() {
        return Err("schema");
    }
    Ok(())
}

fn run() -> Check<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [package, detached, ed, ml, target, epoch] = args.as_slice() else {
        return Err("usage");
    };
    let target = target.to_str().ok_or("policy")?;
    let text = epoch.to_str().ok_or("policy")?;
    let epoch = text.parse::<u64>().map_err(|_| "policy")?;
    if text != epoch.to_string() {
        return Err("policy");
    }
    let pins = Pins {
        ed25519: fixed(ed)?,
        ml_dsa_65: fixed(ml)?,
    };
    let proof = fixed::<3373>(detached)?;
    let files = snapshot(BufReader::new(regular(package)?))?;
    verify_signatures(&files, target, epoch, &proof, &pins).map_err(|error| match error {
        ProofError::Profile => "profile",
        ProofError::Signature => "signature",
    })?;
    inspect(&files, target)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => {
            println!("LAB04_PROOF=PASS grant=none");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("LAB04_PROOF=FAIL reason={reason} grant=none");
            ExitCode::FAILURE
        }
    }
}
