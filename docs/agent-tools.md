# Operator-approved local agent tools

`hcp agent tool-run --tool NAME` accepts up to 1 KiB on stdin and returns up to 16 KiB on stdout on x86-64 Linux. Use this entry point from a dedicated unprivileged agent account. The tool receives no shell command, path, or arguments from the agent. Its executable is one static Linux program approved by the operator, with an 8 MiB size limit.

The program runs with a private read-only filesystem view, cleared environment, and no network. Use a maintained distribution Bubblewrap package at `/usr/bin/bwrap` and a Linux kernel with unprivileged user namespaces, seccomp, and `close_range` with `CLOSE_RANGE_CLOEXEC`. The launch fails if any required control cannot be applied. The process has a time limit of up to five seconds and a 128 MiB virtual address space limit. HCP checks the caller and the executable digest again before releasing the result.

Only the bytes on stdin should cross from the caller into the tool. Keep secrets in the service that owns them. Run the agent orchestration layer with its own minimum privileges. This command isolates the approved tool process. Use a service supervisor with a dedicated control group to enforce aggregate resource limits and clean up child processes if the whole service exits unexpectedly.

## Configure an approval

Run the following example on a fresh staging host after reviewing and installing the distribution's Bubblewrap package. Use the UID of the intended agent service user. The example assumes `./summarize` is a trusted static x86-64 Linux executable that reads from stdin and writes a result to stdout.

```bash
sudo install -d -o root -g root -m 0755 /etc/hcp /etc/hcp/tools
sudo install -o root -g root -m 0555 ./summarize /etc/hcp/tools/summarize
sha256sum /etc/hcp/tools/summarize
id -u
```

An operator creates `/etc/hcp/agent-tools.json` as a regular root-owned file with no group or world write permission. Use the 64 lowercase hexadecimal digits from the checksum and the unprivileged UID from `id -u`. Keep existing approvals when editing a deployed policy.

The operating system protects who can publish this local policy. SHA-256 identifies the approved executable bytes. A service distributing approvals across hosts needs a separate way to authenticate the issuer and enforce expiration and revocation.

```json
{
  "version": 1,
  "tools": [
    {
      "name": "summarize",
      "sha256": "replace_with_the_reviewed_executable_sha256",
      "allowed_uids": [1001],
      "timeout_ms": 2000
    }
  ]
}
```

Run the installed HCP binary as the approved user.

```bash
printf '%s\n' 'Synthetic staging input' | hcp agent tool-run --tool summarize
```

To withdraw approval, atomically replace the manifest with an updated root-owned file. Later invocations read the new policy. In-flight processes may continue up to their original time limit, with the reply checked against the current policy before release.

## Verify

On an isolated Linux staging host, run the normal locked workspace suite. Run the Linux sandbox test explicitly with a C compiler that supports static linking, the installed Bubblewrap package and a non-root account.

```bash
cargo test --locked --workspace
cargo test --locked -p hcp-cli --bin hcp tool_sandbox -- --ignored --nocapture
```

For a release, record the HCP build digest and rerun the verification on the actual operating system, kernel and Bubblewrap package. Record the positive stdin-to-stdout run and the denials for host files, inherited credentials, network access, and child process creation. Grant remote agents their local capabilities only through a separately authorized service integration.
