//! Local tool capability granted by a system operator to a specific Linux user.

use anyhow::Result;
use clap::Args;

#[derive(Args, Debug)]
pub struct ToolArgs {
    /// Name of a tool approved for the invoking Linux UID.
    #[arg(long, value_parser = parse_tool_name)]
    tool: String,
}

fn parse_tool_name(name: &str) -> std::result::Result<String, &'static str> {
    if (1..=48).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
    {
        Ok(name.to_owned())
    } else {
        Err("tool names must start with a lowercase letter and use at most 48 lowercase letters, digits, hyphens, and underscores")
    }
}

#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), test))]
mod policy {
    use super::parse_tool_name;
    use anyhow::{ensure, Context, Result};
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::time::Duration;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawPolicy {
        version: u32,
        tools: Vec<RawApproval>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawApproval {
        name: String,
        sha256: String,
        allowed_uids: Vec<u32>,
        timeout_ms: u64,
    }

    pub(super) struct Approval {
        sha256: [u8; 32],
        allowed_uids: Vec<u32>,
        pub(super) timeout: Duration,
    }

    impl Approval {
        pub(super) fn check_image(&self, image: &[u8]) -> Result<()> {
            let actual: [u8; 32] = Sha256::digest(image).into();
            ensure!(
                actual == self.sha256,
                "tool digest does not match operator approval"
            );
            Ok(())
        }
    }

    pub(super) struct Policy(BTreeMap<String, Approval>);

    impl Policy {
        pub(super) fn parse(json: &[u8]) -> Result<Self> {
            let raw: RawPolicy =
                serde_json::from_slice(json).context("parse operator tool policy")?;
            ensure!(raw.version == 1, "unsupported tool policy version");
            ensure!(raw.tools.len() <= 64, "tool policy has too many approvals");
            let mut tools = BTreeMap::new();
            for entry in raw.tools {
                let name = parse_tool_name(&entry.name).map_err(anyhow::Error::msg)?;
                ensure!(
                    !entry.allowed_uids.is_empty()
                        && entry.allowed_uids.len() <= 64
                        && !entry.allowed_uids.contains(&0),
                    "invalid UID grant for {name}"
                );
                ensure!(
                    (100..=5000).contains(&entry.timeout_ms),
                    "invalid timeout for {name}"
                );
                let approval = Approval {
                    sha256: parse_digest(&entry.sha256)
                        .with_context(|| format!("invalid digest for {name}"))?,
                    allowed_uids: entry.allowed_uids,
                    timeout: Duration::from_millis(entry.timeout_ms),
                };
                ensure!(
                    tools.insert(name.clone(), approval).is_none(),
                    "duplicate approval for {name}"
                );
            }
            Ok(Self(tools))
        }

        pub(super) fn authorize(&self, name: &str, uid: u32) -> Result<&Approval> {
            self.0
                .get(name)
                .filter(|approval| uid != 0 && approval.allowed_uids.contains(&uid))
                .context("tool is not approved for this user")
        }
    }

    fn parse_digest(value: &str) -> Result<[u8; 32]> {
        let bytes = value.as_bytes();
        ensure!(
            bytes.len() == 64
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
            "expected 64 lowercase hexadecimal digits"
        );
        let mut digest = [0; 32];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
        }
        Ok(digest)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn run(args: ToolArgs) -> Result<()> {
    use anyhow::{ensure, Context};
    use std::io::{self, Write};
    use std::path::Path;

    const POLICY_DIRECTORY: &str = "/etc/hcp";

    // SAFETY: These libc functions have no arguments and only read the process identity.
    let (uid, effective_uid) = unsafe { (libc::getuid(), libc::geteuid()) };
    ensure!(
        uid != 0 && uid == effective_uid,
        "tool-run requires an unprivileged Linux user"
    );

    let directory = Path::new(POLICY_DIRECTORY);
    let input = read_bounded(io::stdin().lock(), 1024).context("read tool stdin")?;
    let policy = load_policy(directory)?;
    let approval = policy.authorize(&args.tool, uid)?;
    let image = read_operator_file(&directory.join("tools").join(&args.tool), 8 * 1024 * 1024)
        .with_context(|| format!("read approved tool {}", args.tool))?;
    approval.check_image(&image)?;

    let output = super::tool_sandbox::execute(&image, &input, approval.timeout)?;
    // A manifest replacement can revoke a grant during execution. Discard the
    // reply when the invoking user or the executed bytes lost approval.
    load_policy(directory)?
        .authorize(&args.tool, uid)?
        .check_image(&image)?;
    io::stdout()
        .lock()
        .write_all(&output)
        .context("write tool stdout")
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn load_policy(directory: &std::path::Path) -> Result<policy::Policy> {
    use anyhow::Context;

    let manifest = read_operator_file(&directory.join("agent-tools.json"), 16 * 1024)
        .context("read /etc/hcp/agent-tools.json")?;
    policy::Policy::parse(&manifest)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(super) fn run(_args: ToolArgs) -> Result<()> {
    anyhow::bail!("tool-run requires an x86-64 Linux sandbox")
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_operator_file(path: &std::path::Path, limit: usize) -> Result<Vec<u8>> {
    use anyhow::{ensure, Context};
    use std::fs::{self, Metadata, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    fn operator_owned(metadata: &Metadata) -> bool {
        metadata.uid() == 0 && metadata.mode() & 0o022 == 0
    }

    // Walk from / downward before opening. A non-root caller cannot replace
    // any component after its parent has passed the check.
    let mut ancestors = path.ancestors().skip(1).collect::<Vec<_>>();
    while let Some(directory) = ancestors.pop() {
        let metadata = fs::symlink_metadata(directory)
            .with_context(|| format!("inspect operator directory {}", directory.display()))?;
        ensure!(
            metadata.is_dir() && operator_owned(&metadata),
            "operator directory must be root-owned, non-symlinked, and non-writable by other users"
        );
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && operator_owned(&metadata),
        "operator file must be a regular root-owned file, non-writable by other users"
    );
    read_bounded(file, limit)
}

#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), test))]
fn read_bounded(reader: impl std::io::Read, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;

    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= limit, "tool data exceeds its byte limit");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{parse_tool_name, policy::Policy, read_bounded};
    use sha2::{Digest, Sha256};

    fn valid_policy() -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "tools": [{
                "name": "report",
                "sha256": format!("{:x}", Sha256::digest(b"fixed program")),
                "allowed_uids": [1001],
                "timeout_ms": 200
            }]
        })
    }

    #[test]
    fn tool_approval_is_bound_to_name_uid_and_bytes() {
        let policy = Policy::parse(&serde_json::to_vec(&valid_policy()).unwrap()).unwrap();
        let grant = policy.authorize("report", 1001).unwrap();
        assert_eq!(grant.timeout.as_millis(), 200);
        assert!(grant.check_image(b"fixed program").is_ok());
        assert!(grant.check_image(b"different program").is_err());
        assert!(policy.authorize("unknown", 1001).is_err());
        assert!(policy.authorize("report", 1002).is_err());
        assert!(policy.authorize("report", 0).is_err());
    }

    #[test]
    fn policy_rejects_ambiguous_or_unbounded_approvals() {
        let mut duplicate = valid_policy();
        let entry = duplicate["tools"][0].clone();
        duplicate["tools"].as_array_mut().unwrap().push(entry);
        assert!(Policy::parse(&serde_json::to_vec(&duplicate).unwrap()).is_err());

        for (field, value) in [
            ("sha256", serde_json::json!("ZZ")),
            ("timeout_ms", serde_json::json!(5001)),
            ("allowed_uids", serde_json::json!([0, 1001])),
            ("network", serde_json::json!(true)),
        ] {
            let mut policy = valid_policy();
            policy["tools"][0][field] = value;
            assert!(Policy::parse(&serde_json::to_vec(&policy).unwrap()).is_err());
        }
    }

    #[test]
    fn tool_names_cannot_name_paths_and_input_is_bounded() {
        for name in [
            "",
            "../report",
            "/report",
            "report.exe",
            "report/bin",
            "rêport",
        ] {
            assert!(parse_tool_name(name).is_err());
        }
        assert!(parse_tool_name("report-42").is_ok());
        assert!(read_bounded(&b"1234"[..], 4).is_ok());
        assert!(read_bounded(&b"12345"[..], 4).is_err());
    }
}
