use std::time::Duration;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn execute(image: &[u8], input: &[u8], deadline: Duration) -> anyhow::Result<Vec<u8>> {
    linux::execute(image, input, deadline)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(super) fn execute(_: &[u8], _: &[u8], _: Duration) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("approved tools require the Linux x86-64 sandbox")
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use anyhow::{ensure, Context, Result};
    use std::ffi::CStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Seek, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    const BWRAP: &str = "/usr/bin/bwrap";
    const MAX_IMAGE: usize = 8 * 1024 * 1024;
    const MAX_INPUT: usize = 1024;
    const MAX_OUTPUT: usize = 16 * 1024;
    const ADDRESS_SPACE: libc::rlim_t = 128 * 1024 * 1024;

    pub(super) fn execute(image: &[u8], input: &[u8], deadline: Duration) -> Result<Vec<u8>> {
        ensure!(input.len() <= MAX_INPUT, "tool input is too large");
        ensure!(
            (Duration::from_millis(100)..=Duration::from_secs(5)).contains(&deadline),
            "tool deadline is outside the sandbox limit"
        );
        let expires = Instant::now() + deadline;
        validate_image(image)?;
        check_sandbox_launcher()?;
        let payload = sealed_file(c"hcp-tool-image", image)?;
        let filter = sealed_file(c"hcp-tool-seccomp", &seccomp_program())?;
        let payload_fd = payload.as_raw_fd();
        let filter_fd = filter.as_raw_fd();
        let parent = std::process::id() as libc::pid_t;
        let cpu_seconds = deadline.as_secs() + u64::from(deadline.subsec_nanos() != 0);
        // The live test uses a fixed synthetic executable. Leave its setup
        // diagnostics visible so a platform failure is not mistaken for a test
        // assertion failure. Production never forwards executable stderr.
        #[cfg(test)]
        let stderr = Stdio::inherit();
        #[cfg(not(test))]
        let stderr = Stdio::null();
        let mut command = Command::new(BWRAP);
        command
            .current_dir("/")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .args([
                "--clearenv",
                "--unshare-user",
                "--disable-userns",
                "--unshare-ipc",
                "--unshare-pid",
                // Bubblewrap 0.9 applies the payload filter to its optional
                // reaper, where it needs wait(2). The tool cannot create
                // children, so it can run as PID 1 in the private namespace.
                "--as-pid-1",
                "--unshare-net",
                "--unshare-uts",
                "--unshare-cgroup",
                "--hostname",
                "hcp-tool",
                "--uid",
                "65534",
                "--gid",
                "65534",
                "--cap-drop",
                "ALL",
                "--die-with-parent",
                "--chdir",
                "/",
                "--perms",
                "0555",
                "--ro-bind-data",
            ])
            .arg(payload_fd.to_string())
            .args(["/tool", "--remount-ro", "/", "--seccomp"])
            .arg(filter_fd.to_string())
            .args(["--", "/tool"]);
        // SAFETY: The callback uses only syscalls and stack values. Both descriptors stay
        // open in the parent until spawn returns; only the child clears their CLOEXEC bits.
        unsafe {
            command.pre_exec(move || prepare_child(payload_fd, filter_fd, cpu_seconds, parent));
        }
        ensure!(
            Instant::now() < expires,
            "tool deadline elapsed during setup"
        );
        let mut child = ChildGuard {
            process: command.spawn().context("cannot start tool sandbox")?,
            reaped: false,
        };
        drop((payload, filter));
        let mut stdin = child
            .process
            .stdin
            .take()
            .context("missing sandbox stdin")?;
        // The sole write is smaller than Linux PIPE_BUF and goes to an empty pipe.
        stdin.write_all(input).context("cannot write tool input")?;
        drop(stdin);
        read_output(&mut child, expires)
    }

    fn check_sandbox_launcher() -> Result<()> {
        // SAFETY: getuid/geteuid accept no arguments and do not mutate the process.
        let (uid, effective_uid) = unsafe { (libc::getuid(), libc::geteuid()) };
        ensure!(
            uid != 0 && uid == effective_uid,
            "tool sandbox requires an unprivileged account"
        );
        let launcher = Path::new(BWRAP);
        let directories: Vec<_> = launcher.ancestors().skip(1).collect();
        for directory in directories.into_iter().rev() {
            let metadata =
                fs::symlink_metadata(directory).context("missing sandbox launcher path")?;
            ensure!(
                metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "sandbox launcher path must be owned by root and protected from writes"
            );
        }
        let metadata = fs::symlink_metadata(launcher).context("missing system bubblewrap")?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.mode() & 0o6022 == 0
                && metadata.mode() & 0o111 != 0,
            "sandbox launcher must be a root-owned executable with protected permissions and no set-ID bits"
        );
        Ok(())
    }

    fn validate_image(image: &[u8]) -> Result<()> {
        ensure!(
            (64..=MAX_IMAGE).contains(&image.len())
                && image[..7] == *b"\x7fELF\x02\x01\x01"
                && matches!(&image[16..18], [2, 0] | [3, 0])
                && image[18..20] == [62, 0]
                && image[54..56] == [56, 0],
            "tool image must be an x86-64 executable ELF"
        );
        let start = u64::from_le_bytes(image[32..40].try_into()?) as usize;
        let count = usize::from(u16::from_le_bytes(image[56..58].try_into()?));
        let headers = start
            .checked_add(count * 56)
            .and_then(|end| image.get(start..end))
            .context("invalid ELF program header table")?;
        let mut loadable = false;
        for header in headers.as_chunks::<56>().0 {
            let kind = u32::from_le_bytes(header[..4].try_into()?);
            ensure!(kind != 3, "tool image must run without an ELF interpreter");
            loadable |= kind == 1;
        }
        ensure!(loadable, "tool image has no loadable ELF segment");
        Ok(())
    }

    fn sealed_file(name: &CStr, bytes: &[u8]) -> Result<File> {
        // SAFETY: name is a NUL-terminated C string. A successful syscall returns a new,
        // exclusively owned descriptor; File closes it on every error path.
        let fd = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        syscall(fd).context("cannot create sealed sandbox input")?;
        // SAFETY: The valid descriptor returned above is transferred to File exactly once.
        let mut file = unsafe { File::from_raw_fd(fd) };
        ensure!(fd >= 3, "tool sandbox requires open standard descriptors");
        file.write_all(bytes)?;
        file.rewind()?;
        let seals =
            libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;
        // SAFETY: The live file descriptor supports Linux memfd seals and seals is an int.
        syscall(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) })?;
        Ok(file)
    }

    fn prepare_child(
        payload: libc::c_int,
        filter: libc::c_int,
        cpu: libc::rlim_t,
        parent: libc::pid_t,
    ) -> io::Result<()> {
        // SAFETY: setsid changes only the freshly forked child's session and group. The
        // launcher and descendants share this group until exit, and have no controlling TTY.
        syscall(unsafe { libc::setsid() })?;
        // SAFETY: Pass scalar arguments using the Linux prctl ABI.
        syscall(unsafe {
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        })?;
        // SAFETY: getppid has no arguments. Check after setting the death signal so a
        // parent exiting during the launch cannot be mistaken for the expected parent.
        if unsafe { libc::getppid() } != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        // SAFETY: close_range only marks this child's inherited non-stdio descriptors
        // CLOEXEC. The kernel handles the inclusive range; no userspace pointers are passed.
        let closed = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if closed == -1 {
            return Err(io::Error::last_os_error());
        }
        for fd in [payload, filter] {
            // SAFETY: These are the still-open sealed memfds created by the parent.
            syscall(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) })?;
        }
        // SAFETY: PR_SET_NO_NEW_PRIVS accepts scalar arguments; it only narrows this child's rights.
        syscall(unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        })?;
        for (resource, value) in [
            (libc::RLIMIT_AS, ADDRESS_SPACE),
            (libc::RLIMIT_CPU, cpu),
            (libc::RLIMIT_CORE, 0),
            (libc::RLIMIT_FSIZE, MAX_IMAGE as libc::rlim_t),
            (libc::RLIMIT_NOFILE, 128),
            (libc::RLIMIT_MEMLOCK, 0),
        ] {
            let limit = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            // SAFETY: limit is live for the call and has the layout expected by setrlimit.
            syscall(unsafe { libc::setrlimit(resource, &limit) })?;
        }
        Ok(())
    }

    fn read_output(child: &mut ChildGuard, expires: Instant) -> Result<Vec<u8>> {
        let mut stdout = child
            .process
            .stdout
            .take()
            .context("missing sandbox stdout")?;
        let fd = stdout.as_raw_fd();
        // SAFETY: fd is the live parent end of the stdout pipe.
        let flags = syscall(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
        // SAFETY: fd is still live and F_SETFL accepts an integer flag mask.
        syscall(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
        let mut output = Vec::new();
        let mut buffer = [0u8; 4096];
        let mut eof = false;
        loop {
            let remaining = expires.saturating_duration_since(Instant::now());
            ensure!(
                !remaining.is_zero(),
                "tool sandbox timed out (stdout EOF: {eof}, received {} bytes)",
                output.len()
            );
            if !eof {
                match stdout.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(size) => {
                        ensure!(
                            output.len() + size <= MAX_OUTPUT,
                            "tool output is too large"
                        );
                        output.extend_from_slice(&buffer[..size]);
                        continue;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                    Err(error) => return Err(error).context("cannot read sandbox stdout"),
                }
            }
            // Keep the group leader unreaped while a process still holds stdout open.
            // Its PID can then safely identify the group if cleanup is needed.
            if eof {
                if let Some(status) = child.process.try_wait()? {
                    child.reaped = true;
                    ensure!(
                        status.success(),
                        "tool sandbox setup or execution failed: {status}"
                    );
                    return Ok(output);
                }
            }
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }

    struct ChildGuard {
        process: Child,
        reaped: bool,
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if !self.reaped {
                // SAFETY: setsid created a private process group whose ID is the unreaped
                // child's PID. Killing it before wait prevents PID or group reuse.
                let _ = unsafe { libc::kill(-(self.process.id() as libc::pid_t), libc::SIGKILL) };
                let _ = self.process.wait();
            }
        }
    }

    fn syscall(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    fn seccomp_program() -> Vec<u8> {
        const BPF_LOAD_WORD: u16 = 0x20;
        const BPF_JUMP_EQ: u16 = 0x15;
        const BPF_RETURN: u16 = 0x06;
        const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
        // The v1 runner supports single-process tools using ordinary stdio and memory.
        // The allowlist excludes all alternate syscall ABIs, namespace and process creation,
        // network and IPC endpoints, ptrace, io_uring and executable anonymous files.
        const ALLOWED: &[libc::c_long] = &[
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_close,
            libc::SYS_fstat,
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_access,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_open,
            libc::SYS_openat,
            libc::SYS_lseek,
            libc::SYS_pread64,
            libc::SYS_readlink,
            libc::SYS_readlinkat,
            libc::SYS_getcwd,
            libc::SYS_fcntl,
            libc::SYS_poll,
            libc::SYS_ppoll,
            libc::SYS_mmap,
            libc::SYS_mprotect,
            libc::SYS_munmap,
            libc::SYS_mremap,
            libc::SYS_madvise,
            libc::SYS_brk,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_sigaltstack,
            libc::SYS_getpid,
            libc::SYS_getppid,
            libc::SYS_gettid,
            libc::SYS_getuid,
            libc::SYS_geteuid,
            libc::SYS_getgid,
            libc::SYS_getegid,
            libc::SYS_clock_gettime,
            libc::SYS_clock_nanosleep,
            libc::SYS_gettimeofday,
            libc::SYS_nanosleep,
            libc::SYS_sched_getaffinity,
            libc::SYS_sched_yield,
            libc::SYS_getrandom,
            libc::SYS_getrusage,
            libc::SYS_getrlimit,
            libc::SYS_prlimit64,
            libc::SYS_arch_prctl,
            libc::SYS_set_tid_address,
            libc::SYS_set_robust_list,
            libc::SYS_rseq,
            libc::SYS_futex,
            libc::SYS_execve,
            libc::SYS_exit,
            libc::SYS_exit_group,
        ];
        // cBPF instructions in the Linux sock_filter layout, native byte order.
        let mut program = Vec::with_capacity((5 + ALLOWED.len() * 2) * 8);
        let mut emit = |code: u16, on_true: u8, on_false: u8, value: u32| {
            program.extend_from_slice(&code.to_ne_bytes());
            program.extend_from_slice(&[on_true, on_false]);
            program.extend_from_slice(&value.to_ne_bytes());
        };
        emit(BPF_LOAD_WORD, 0, 0, 4); // struct seccomp_data.arch
        emit(BPF_JUMP_EQ, 1, 0, AUDIT_ARCH_X86_64);
        emit(BPF_RETURN, 0, 0, libc::SECCOMP_RET_KILL_PROCESS);
        emit(BPF_LOAD_WORD, 0, 0, 0); // struct seccomp_data.nr
        for &number in ALLOWED {
            emit(BPF_JUMP_EQ, 0, 1, number as u32);
            emit(BPF_RETURN, 0, 0, libc::SECCOMP_RET_ALLOW);
        }
        emit(
            BPF_RETURN,
            0,
            0,
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        );
        program
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn accepts_only_the_bounded_elf_format_without_an_interpreter() {
            assert!(validate_image(b"#!/bin/sh").is_err());
            let mut image = [0; 120];
            image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            image[16] = 2;
            image[18] = 62;
            image[32] = 64;
            image[54] = 56;
            image[56] = 1;
            image[64] = 1;
            assert!(validate_image(&image).is_ok());
            image[64] = 3;
            assert!(validate_image(&image).is_err());
            image[56] = 2;
            assert!(validate_image(&image).is_err());
        }

        #[test]
        fn filter_default_denies_process_creation_and_networking() {
            let program = seccomp_program();
            let value =
                |instruction: &[u8]| u32::from_ne_bytes(instruction[4..].try_into().unwrap());
            let (rules, tail) = program.as_chunks::<8>();
            assert!(tail.is_empty());
            assert_eq!(value(&rules[1]), 0xc000_003e);
            assert_eq!(value(&rules[2]), libc::SECCOMP_RET_KILL_PROCESS);
            assert_eq!(
                value(rules.last().unwrap()),
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32
            );
            let (pairs, tail) = rules[4..rules.len() - 1].as_chunks::<2>();
            assert!(tail.is_empty());
            let allowed: Vec<_> = pairs
                .iter()
                .map(|pair| {
                    assert_eq!(pair[0][2..4], [0, 1]);
                    assert_eq!(value(&pair[1]), libc::SECCOMP_RET_ALLOW);
                    value(&pair[0]) as libc::c_long
                })
                .collect();
            assert!(allowed.contains(&libc::SYS_write));
            for syscall in [
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_clone,
                libc::SYS_clone3,
                libc::SYS_fork,
                libc::SYS_vfork,
                libc::SYS_wait4,
                libc::SYS_waitid,
                libc::SYS_io_uring_setup,
            ] {
                assert!(!allowed.contains(&syscall));
            }
        }
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "tool_sandbox_probe.rs"]
mod probe;
