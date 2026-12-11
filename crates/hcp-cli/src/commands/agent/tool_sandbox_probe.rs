use anyhow::{ensure, Context, Result};
use std::{env, ffi::OsStr, fs, process::Command, time::Duration};

const TEST_ENV: &str = "HCP_SANDBOX_PROBE_SENTINEL";
const TEST_VALUE: &str = "synthetic-host-environment-value";
const OUTPUT_LIMIT: usize = 16 * 1024;
const LIVE_DEADLINE: Duration = Duration::from_secs(4);

// Build an actual static ELF rather than relying on a guest shell or host libraries.
const PROBE_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int write_all(const char *bytes, size_t length) {
    while (length != 0) {
        ssize_t count = write(STDOUT_FILENO, bytes, length);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return 1;
        }
        bytes += count;
        length -= (size_t)count;
    }
    return 0;
}

static int file_denied(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    return errno == ENOENT || errno == EACCES;
}

static int socket_denied(int family, int type) {
    int fd = socket(family, type, 0);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    return errno == EPERM;
}

static int fork_denied(void) {
    pid_t child = fork();
    if (child == 0) {
        _exit(0);
    }
    if (child > 0) {
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
        }
        return 0;
    }
    return errno == EPERM;
}

int main(void) {
    char input[1026];
    size_t used = 0;
    for (;;) {
        if (used == sizeof(input) - 1) {
            return 2;
        }
        ssize_t count = read(STDIN_FILENO, input + used, sizeof(input) - 1 - used);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return 3;
        }
        if (count == 0) {
            break;
        }
        used += (size_t)count;
    }
    if (used == 0) {
        return 4;
    }
    input[used] = '\0';
    switch (input[0]) {
    case 'E':
        return write_all(input + 1, used - 1);
    case 'I':
        if (getpid() != 1) {
            return 9;
        }
        if (getenv("HCP_SANDBOX_PROBE_SENTINEL") != NULL) {
            return 10;
        }
        if (!file_denied(input + 1) || !file_denied("/proc/self/environ")) {
            return 11;
        }
        if (!socket_denied(AF_INET, SOCK_DGRAM) || !socket_denied(AF_UNIX, SOCK_STREAM)) {
            return 12;
        }
        if (!fork_denied()) {
            return 13;
        }
        return write_all("isolated", 8);
    case 'L': {
        static const char output[16 * 1024];
        return write_all(output, sizeof(output));
    }
    case 'O': {
        static const char output[16 * 1024 + 1];
        return write_all(output, sizeof(output));
    }
    case 'T': {
        const struct timespec delay = { .tv_sec = 1, .tv_nsec = 0 };
        for (;;) {
            nanosleep(&delay, NULL);
        }
    }
    default:
        return 5;
    }
}
"#;

#[test]
#[ignore = "needs Linux x86_64, bubblewrap with namespaces and seccomp, and a static C toolchain"]
fn linux_sandbox_properties() -> Result<()> {
    if env::var_os(TEST_ENV).as_deref() != Some(OsStr::new(TEST_VALUE)) {
        // Supply a synthetic parent environment without mutating the test process.
        let module = module_path!().trim_start_matches(concat!(env!("CARGO_CRATE_NAME"), "::"));
        let name = format!("{module}::linux_sandbox_properties");
        let result = Command::new(env::current_exe()?)
            .args(["--ignored", "--nocapture", "--exact", &name])
            .env(TEST_ENV, TEST_VALUE)
            .output()
            .context("run the live sandbox test with a synthetic parent environment")?;
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        ensure!(
            result.status.success() && stdout.contains("HCP_TOOL_SANDBOX_PROPERTIES=PASS"),
            "live sandbox checks failed ({}):\n{stdout}\n{stderr}",
            result.status
        );
        for line in stderr.lines() {
            if line.starts_with("HCP_TOOL_SANDBOX_CASE=") {
                println!("{line}");
            }
        }
        println!("HCP_TOOL_SANDBOX_PROPERTIES=PASS");
        return Ok(());
    }

    let work = tempfile::tempdir()?;
    let source = work.path().join("probe.c");
    let elf = work.path().join("probe");
    let canary = work.path().join("host-canary");
    fs::write(&source, PROBE_SOURCE)?;
    fs::write(&canary, b"synthetic-host-file")?;
    eprintln!("HCP_TOOL_SANDBOX_CASE=compile_static_fixture");
    let build = Command::new("cc")
        .args([
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-o",
        ])
        .arg(&elf)
        .arg(&source)
        .output()
        .context("start the static C probe compiler")?;
    ensure!(
        build.status.success(),
        "static probe build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let image = fs::read(elf)?;

    eprintln!("HCP_TOOL_SANDBOX_CASE=approved_stdio");
    let output = super::execute(&image, b"Eallowed\0input", LIVE_DEADLINE)
        .context("run approved stdin-to-stdout tool")?;
    assert_eq!(output, b"allowed\0input");

    eprintln!("HCP_TOOL_SANDBOX_CASE=input_limit");
    let mut input_at_limit = vec![b'x'; 1024];
    input_at_limit[0] = b'E';
    let output = super::execute(&image, &input_at_limit, LIVE_DEADLINE)
        .context("deliver input exactly at its limit")?;
    assert_eq!(output, input_at_limit[1..]);

    eprintln!("HCP_TOOL_SANDBOX_CASE=isolation");
    let mut input = vec![b'I'];
    input.extend_from_slice(canary.canonicalize()?.as_os_str().as_encoded_bytes());
    let output = super::execute(&image, &input, LIVE_DEADLINE).context(
        "check private PID namespace, empty environment, hidden host file and denied syscalls",
    )?;
    assert_eq!(output, b"isolated");
    assert_eq!(fs::read(canary)?, b"synthetic-host-file");

    eprintln!("HCP_TOOL_SANDBOX_CASE=output_limit");
    let output = super::execute(&image, b"L", LIVE_DEADLINE)
        .context("deliver output exactly at its limit")?;
    assert_eq!(output, vec![0; OUTPUT_LIMIT]);
    match super::execute(&image, b"O", LIVE_DEADLINE) {
        Err(error) if error.to_string() == "tool output is too large" => {}
        Err(error) => return Err(error).context("expected output-limit rejection"),
        Ok(_) => anyhow::bail!("the sandbox accepted output over its byte limit"),
    }

    eprintln!("HCP_TOOL_SANDBOX_CASE=deadline");
    let deadline = Duration::from_millis(600);
    let started = std::time::Instant::now();
    match super::execute(&image, b"T", deadline) {
        Err(error) if error.to_string().starts_with("tool sandbox timed out") => {}
        Err(error) => return Err(error).context("expected watchdog timeout"),
        Ok(_) => anyhow::bail!("the sandbox accepted a tool that did not finish"),
    }
    ensure!(
        (deadline..LIVE_DEADLINE).contains(&started.elapsed()),
        "the sandbox failed before reaching the deadline or did not clean up promptly"
    );
    println!("HCP_TOOL_SANDBOX_PROPERTIES=PASS");
    Ok(())
}
