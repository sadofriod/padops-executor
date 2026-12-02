//! Capability probing and process sandboxing primitives.

use std::path::PathBuf;
use std::process::{Child, ExitStatus};

/// A level describing the mechanisms available for sandboxing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SandboxLevel {
    /// Neither seccomp nor Landlock is available.
    L0,
    /// Seccomp is available.
    L1,
    /// Seccomp and Landlock are available.
    L2,
    /// Seccomp, Landlock, and user namespaces are available.
    L3,
}

/// Kernel and privilege capabilities observed by [`probe`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxCaps {
    /// Landlock ABI version, or `None` when Landlock is unavailable.
    pub landlock_abi: Option<u32>,
    /// Whether seccomp filtering is available.
    pub seccomp: bool,
    /// Whether an unprivileged user namespace can be created.
    pub userns: bool,
    /// Whether the current process has effective root privileges.
    pub root: bool,
    /// Sandbox level derived from the other capability fields.
    pub level: SandboxLevel,
}

/// Configuration applied to a spawned command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxConfig {
    /// Directories which should remain writable inside the sandbox.
    pub writable: Vec<PathBuf>,
    /// Whether network access is denied or left unrestricted.
    pub network: NetworkPolicy,
    /// Reserved for a future seccomp `socket`/`connect` network-denial policy;
    /// currently unused. Deny still requires Landlock ABI 4 or newer and is
    /// never silently downgraded when that ABI is unavailable.
    pub sandbox_network_via_seccomp: bool,
    /// CPU time limit in seconds; zero disables this limit.
    pub cpu_seconds: u64,
    /// Maximum number of processes and threads.
    pub max_procs: u64,
    /// Maximum file size in MiB.
    pub max_file_mib: u64,
    /// Keep the execing process identity instead of dropping a root daemon to nobody.
    pub preserve_uid: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            writable: Vec::new(),
            network: NetworkPolicy::Deny,
            sandbox_network_via_seccomp: false,
            cpu_seconds: 0,
            max_procs: 64,
            max_file_mib: 64,
            preserve_uid: false,
        }
    }
}

/// Network policy applied to a spawned command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkPolicy {
    /// Deny TCP bind/connect and (where supported) UDP network access.
    Deny,
    /// Leave network access unrestricted by Landlock.
    Allow,
}

/// Errors returned while validating or starting a sandboxed command.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// Network denial cannot be enforced by the probed Landlock ABI.
    #[error("network denial requires Landlock ABI 4 or newer (available ABI: {abi:?})")]
    NetworkPolicyUnavailable {
        /// Landlock ABI found during capability probing.
        abi: Option<u32>,
    },
    /// The command line must contain a program path.
    #[error("argv must contain a program")]
    EmptyArgv,
    /// An argument or environment string contains an interior NUL byte.
    #[error("argument or environment contains an interior NUL byte")]
    InvalidCString,
    /// The current target architecture is not supported by seccompiler.
    #[error("unsupported seccomp target architecture: {0}")]
    UnsupportedArch(String),
    /// The dedicated worker thread panicked.
    #[error("sandbox worker thread panicked")]
    WorkerPanicked,
    /// Creating or configuring a process failed.
    #[error("sandbox operation failed: {0}")]
    Io(#[from] std::io::Error),
    /// Linux sandbox configuration failed in the child process.
    #[cfg(target_os = "linux")]
    #[error("Linux sandbox setup failed: {0}")]
    LinuxSetup(String),
}

/// A child process and whether sandbox enforcement was applied.
#[derive(Debug)]
pub struct SandboxChild {
    child: Option<Child>,
    #[cfg(target_os = "linux")]
    pid: Option<libc::pid_t>,
    /// Whether this child was started with sandbox enforcement enabled.
    pub sandboxed: bool,
}

impl SandboxChild {
    /// Returns the operating-system process identifier.
    pub fn id(&self) -> u32 {
        self.child.as_ref().map(Child::id).unwrap_or_else(|| {
            #[cfg(target_os = "linux")]
            {
                self.pid.expect("Linux child pid") as u32
            }
            #[cfg(not(target_os = "linux"))]
            {
                unreachable!("managed child missing")
            }
        })
    }

    /// Waits for the child to exit and returns its exit status.
    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        if let Some(child) = self.child.as_mut() {
            return child.wait();
        }
        #[cfg(target_os = "linux")]
        {
            Ok(self
                .wait_pid(None)?
                .expect("blocking wait returned no status"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!("managed child missing")
        }
    }

    /// Returns the child's exit status if it has exited, without blocking.
    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        if let Some(child) = self.child.as_mut() {
            return child.try_wait();
        }
        #[cfg(target_os = "linux")]
        {
            self.wait_pid(Some(nix::sys::wait::WaitPidFlag::WNOHANG))
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!("managed child missing")
    }

    #[cfg(target_os = "linux")]
    fn wait_pid(
        &mut self,
        flags: Option<nix::sys::wait::WaitPidFlag>,
    ) -> std::io::Result<Option<ExitStatus>> {
        use nix::sys::wait::{waitpid, WaitStatus};
        use std::os::unix::process::ExitStatusExt;

        let pid = nix::unistd::Pid::from_raw(self.pid.expect("Linux child pid"));
        loop {
            let raw = match waitpid(pid, flags) {
                Ok(WaitStatus::Exited(_, code)) => code << 8,
                Ok(WaitStatus::Signaled(_, signal, core)) => {
                    signal as i32 | if core { 0x80 } else { 0 }
                }
                Ok(WaitStatus::StillAlive) => return Ok(None),
                Ok(_) | Err(nix::errno::Errno::EINTR) => continue,
                Err(error) => return Err(std::io::Error::from_raw_os_error(error as i32)),
            };
            self.pid = None;
            return Ok(Some(ExitStatus::from_raw(raw)));
        }
    }

    /// Sends a termination signal to the child process.
    pub fn kill(&mut self) -> std::io::Result<()> {
        if let Some(child) = self.child.as_mut() {
            return child.kill();
        }
        #[cfg(target_os = "linux")]
        {
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(self.pid.expect("Linux child pid")),
                nix::sys::signal::Signal::SIGKILL,
            )
            .map_err(std::io::Error::other)
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!("managed child missing")
        }
    }
}

/// Probes the current host for sandbox capabilities.
pub fn probe() -> SandboxCaps {
    #[cfg(target_os = "linux")]
    {
        linux::probe()
    }
    #[cfg(target_os = "macos")]
    {
        SandboxCaps {
            landlock_abi: None,
            seccomp: false,
            userns: false,
            root: false,
            level: SandboxLevel::L0,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        SandboxCaps {
            landlock_abi: None,
            seccomp: false,
            userns: false,
            root: false,
            level: SandboxLevel::L0,
        }
    }
}

/// Starts a command using a dedicated blocking thread for process creation.
///
/// On Linux, fork, privilege dropping, resource limits, seccomp, Landlock, and
/// exec are performed by that thread. On macOS, this uses `std::process::Command`
/// and marks the returned child as unsandboxed.
pub fn spawn(
    cfg: &SandboxConfig,
    argv: &[String],
    env: &[(String, String)],
) -> Result<SandboxChild, SandboxError> {
    spawn_with_caps(cfg, argv, env, probe(), None, None, None, false)
}

/// Starts a command with its standard input connected to the supplied bytes.
/// The input pipe is closed immediately after all bytes have been written.
pub fn spawn_with_stdin(
    cfg: &SandboxConfig,
    argv: &[String],
    env: &[(String, String)],
    stdin: &[u8],
) -> Result<SandboxChild, SandboxError> {
    spawn_with_io(cfg, argv, env, stdin, None, None)
}

/// Starts a command with script bytes on stdin and optional inherited output files.
pub fn spawn_with_io(
    cfg: &SandboxConfig,
    argv: &[String],
    env: &[(String, String)],
    stdin: &[u8],
    stdout: Option<std::fs::File>,
    stderr: Option<std::fs::File>,
) -> Result<SandboxChild, SandboxError> {
    spawn_with_io_options(cfg, argv, env, stdin, stdout, stderr, false)
}

/// Starts a command in a private process group (a new session on Linux).
/// Script input is streamed concurrently so the caller can supervise the child
/// even if it stops reading stdin.
pub fn spawn_with_io_new_session(
    cfg: &SandboxConfig,
    argv: &[String],
    env: &[(String, String)],
    stdin: &[u8],
    stdout: Option<std::fs::File>,
    stderr: Option<std::fs::File>,
) -> Result<SandboxChild, SandboxError> {
    spawn_with_io_options(cfg, argv, env, stdin, stdout, stderr, true)
}

fn spawn_with_io_options(
    cfg: &SandboxConfig,
    argv: &[String],
    env: &[(String, String)],
    stdin: &[u8],
    stdout: Option<std::fs::File>,
    stderr: Option<std::fs::File>,
    new_session: bool,
) -> Result<SandboxChild, SandboxError> {
    spawn_with_caps(
        cfg,
        argv,
        env,
        probe(),
        Some(stdin.to_vec()),
        stdout,
        stderr,
        new_session,
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_with_caps(
    cfg: &SandboxConfig,
    argv: &[String],
    env: &[(String, String)],
    _caps: SandboxCaps,
    stdin: Option<Vec<u8>>,
    stdout: Option<std::fs::File>,
    stderr: Option<std::fs::File>,
    new_session: bool,
) -> Result<SandboxChild, SandboxError> {
    if argv.is_empty() {
        return Err(SandboxError::EmptyArgv);
    }
    #[cfg(target_os = "linux")]
    {
        validate_network_policy(cfg, _caps)?;
    }
    let _cfg = cfg.clone();
    let argv = argv.to_vec();
    let env = env.to_vec();
    std::thread::Builder::new()
        .name("ipad-sandbox-spawn".to_owned())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            {
                linux::spawn_on_worker(
                    &_cfg,
                    &argv,
                    &env,
                    _caps,
                    stdin,
                    stdout.as_ref(),
                    stderr.as_ref(),
                    new_session,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let mut command = std::process::Command::new(&argv[0]);
                #[cfg(unix)]
                if new_session {
                    use std::os::unix::process::CommandExt;
                    command.process_group(0);
                }
                command
                    .args(&argv[1..])
                    .env_clear()
                    .envs(env.iter().cloned());
                if stdin.is_some() {
                    command.stdin(std::process::Stdio::piped());
                }
                if let Some(stdout) = stdout {
                    command.stdout(std::process::Stdio::from(stdout));
                }
                if let Some(stderr) = stderr {
                    command.stderr(std::process::Stdio::from(stderr));
                }
                let child = command.spawn()?;
                let mut sandbox_child = SandboxChild {
                    child: Some(child),
                    #[cfg(target_os = "linux")]
                    pid: None,
                    sandboxed: false,
                };
                if let Some(stdin) = stdin {
                    let input = sandbox_child
                        .child
                        .as_mut()
                        .expect("new child exists")
                        .stdin
                        .take()
                        .expect("piped stdin configured");
                    write_script(input, stdin, new_session)?;
                }
                Ok(sandbox_child)
            }
        })
        .map_err(SandboxError::Io)?
        .join()
        .map_err(|_| SandboxError::WorkerPanicked)?
}

fn write_script(
    mut pipe: impl std::io::Write + Send + 'static,
    bytes: Vec<u8>,
    concurrent: bool,
) -> std::io::Result<()> {
    if concurrent {
        std::thread::Builder::new().spawn(move || {
            // The child can exit (including on timeout) without reading all input.
            let _ = pipe.write_all(&bytes);
        })?;
        Ok(())
    } else {
        pipe.write_all(&bytes)
    }
}

#[cfg(any(target_os = "linux", test))]
fn validate_network_policy(cfg: &SandboxConfig, caps: SandboxCaps) -> Result<(), SandboxError> {
    if cfg.network == NetworkPolicy::Deny && caps.landlock_abi < Some(4) {
        return Err(SandboxError::NetworkPolicyUnavailable {
            abi: caps.landlock_abi,
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    #[cfg(target_env = "musl")]
    type RlimitResource = libc::c_int;
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    type RlimitResource = libc::__rlimit_resource_t;

    use super::*;
    use caps::CapSet;
    use landlock::{
        Access, AccessFs, AccessNet, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        ABI,
    };
    use nix::unistd::{Gid, Uid};
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
    use std::collections::BTreeMap;
    use std::convert::TryInto;
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use syscalls::Sysno;

    pub(super) fn probe() -> SandboxCaps {
        let abi = query_landlock_abi();
        let root = Uid::effective().is_root();
        let userns = probe_userns();
        let seccomp = probe_seccomp();
        let level = match (abi.is_some_and(|version| version >= 1), seccomp, userns) {
            (true, true, true) => SandboxLevel::L3,
            (true, true, false) => SandboxLevel::L2,
            (_, true, _) => SandboxLevel::L1,
            _ => SandboxLevel::L0,
        };
        SandboxCaps {
            landlock_abi: abi,
            seccomp,
            userns,
            root,
            level,
        }
    }

    fn query_landlock_abi() -> Option<u32> {
        // SAFETY: VERSION probe requires a null attribute, zero size, and version flag.
        let result = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                1u32,
            )
        };
        (result >= 1).then_some(result as u32)
    }

    fn probe_userns() -> bool {
        std::thread::Builder::new()
            .name("ipad-sandbox-probe-userns".to_owned())
            .spawn(move || {
                // SAFETY: user-namespace probing happens in a disposable child process.
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    let success =
                        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER).is_ok();
                    // SAFETY: exits only the disposable probe child.
                    unsafe { libc::_exit(i32::from(!success)) }
                }
                if pid < 0 {
                    return false;
                }
                matches!(
                    nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(pid), None),
                    Ok(nix::sys::wait::WaitStatus::Exited(_, 0))
                )
            })
            .and_then(|thread| {
                thread
                    .join()
                    .map_err(|_| std::io::Error::other("probe thread panicked"))
            })
            .unwrap_or(false)
    }

    fn probe_seccomp() -> bool {
        std::thread::Builder::new()
            .name("ipad-sandbox-probe-seccomp".to_owned())
            .spawn(|| {
                // SAFETY: this disposable worker forks so probing never changes the parent process.
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    let rules = [(libc::SYS_getpid, Vec::new())].into_iter().collect();
                    let arch = match std::env::consts::ARCH.try_into() {
                        Ok(arch) => arch,
                        Err(_) => {
                            // SAFETY: exits only the disposable probe child.
                            unsafe { libc::_exit(1) }
                        }
                    };
                    let success = match SeccompFilter::new(
                        rules,
                        SeccompAction::Allow,
                        SeccompAction::Trap,
                        arch,
                    ) {
                        Ok(filter) => match BpfProgram::try_from(filter) {
                            Ok(program) => seccompiler::apply_filter_all_threads(&program).is_ok(),
                            Err(_) => false,
                        },
                        Err(_) => false,
                    };
                    // SAFETY: exits only the disposable probe child after applying the test filter.
                    unsafe { libc::_exit(i32::from(!success)) }
                }
                if pid < 0 {
                    return false;
                }
                let Ok(status) = nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(pid), None)
                else {
                    return false;
                };
                matches!(status, nix::sys::wait::WaitStatus::Exited(_, 0))
            })
            .and_then(|thread| {
                thread
                    .join()
                    .map_err(|_| std::io::Error::other("probe thread panicked"))
            })
            .unwrap_or(false)
    }

    // These arguments map directly to the posix_spawn/execve inputs; bundling
    // them would make the pre_exec path harder to audit. This is not public API.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_on_worker(
        cfg: &SandboxConfig,
        argv: &[String],
        env: &[(String, String)],
        caps: SandboxCaps,
        stdin: Option<Vec<u8>>,
        stdout: Option<&std::fs::File>,
        stderr: Option<&std::fs::File>,
        new_session: bool,
    ) -> Result<SandboxChild, SandboxError> {
        let program = CString::new(argv[0].as_bytes()).map_err(|_| SandboxError::InvalidCString)?;
        let args = argv
            .iter()
            .map(|arg| CString::new(arg.as_bytes()).map_err(|_| SandboxError::InvalidCString))
            .collect::<Result<Vec<_>, _>>()?;
        let environment = env
            .iter()
            .map(|(key, value)| {
                CString::new(format!("{key}={value}")).map_err(|_| SandboxError::InvalidCString)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let cfg = cfg.clone();
        let stdout_fd = stdout.map(std::os::fd::AsRawFd::as_raw_fd);
        let stderr_fd = stderr.map(std::os::fd::AsRawFd::as_raw_fd);
        let stdin_pipe = if stdin.is_some() {
            let mut fds = [0; 2];
            // SAFETY: fds points to two writable integers, and pipe2 initializes them.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(SandboxError::Io(std::io::Error::last_os_error()));
            }
            Some(fds)
        } else {
            None
        };
        let pid = unsafe_fork()?;
        if pid == 0 {
            let result = child_setup_and_exec(
                &cfg,
                &program,
                &args,
                &environment,
                caps,
                stdin_pipe.map(|fds| fds[0]),
                stdin_pipe.map(|fds| fds[1]),
                stdout_fd,
                stderr_fd,
                new_session,
            );
            let message = result
                .err()
                .unwrap_or_else(|| "execve returned unexpectedly".into());
            eprintln!("ipad-sandbox: {message}");
            // SAFETY: This is the post-fork child failure path; _exit avoids running inherited destructors.
            unsafe { libc::_exit(127) }
        }
        if let (Some(fds), Some(stdin)) = (stdin_pipe, stdin) {
            // SAFETY: fds[0] is the parent's unused read end returned by pipe2.
            unsafe { libc::close(fds[0]) };
            // SAFETY: fds[1] is the writable pipe end returned by pipe2.
            let input = unsafe { std::fs::File::from_raw_fd(fds[1]) };
            if let Err(error) = super::write_script(input, stdin, new_session) {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
                let _ = nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(pid), None);
                return Err(SandboxError::Io(error));
            }
        }
        Ok(SandboxChild {
            child: None,
            pid: Some(pid),
            sandboxed: true,
        })
    }

    fn unsafe_fork() -> Result<libc::pid_t, SandboxError> {
        // SAFETY: spawn_on_worker is only entered from a fresh dedicated thread.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            Err(SandboxError::Io(std::io::Error::last_os_error()))
        } else {
            Ok(pid)
        }
    }

    // These arguments map directly to the posix_spawn/execve inputs; bundling
    // them would make the pre_exec path harder to audit. This is not public API.
    #[allow(clippy::too_many_arguments)]
    fn child_setup_and_exec(
        cfg: &SandboxConfig,
        program: &CString,
        args: &[CString],
        env: &[CString],
        caps: SandboxCaps,
        stdin_read: Option<libc::c_int>,
        stdin_write: Option<libc::c_int>,
        stdout_fd: Option<libc::c_int>,
        stderr_fd: Option<libc::c_int>,
        new_session: bool,
    ) -> Result<(), String> {
        if new_session {
            // SAFETY: this runs in the forked child before exec, and changes
            // only the child process into a new session leader.
            nix::unistd::setsid().map_err(|error| error.to_string())?;
        }
        if let Some(fd) = stdin_write {
            // SAFETY: fd is the inherited pipe write end, unused in the child.
            unsafe { libc::close(fd) };
        }
        if let Some(fd) = stdin_read {
            // SAFETY: fd is the inherited pipe read end and dup2 installs it as stdin.
            if unsafe { libc::dup2(fd, libc::STDIN_FILENO) } < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            if fd != libc::STDIN_FILENO {
                // SAFETY: fd was duplicated successfully to stdin.
                unsafe { libc::close(fd) };
            }
        }
        for (fd, target) in [
            (stdout_fd, libc::STDOUT_FILENO),
            (stderr_fd, libc::STDERR_FILENO),
        ] {
            if let Some(fd) = fd {
                // SAFETY: fd is an inherited output file descriptor.
                if unsafe { libc::dup2(fd, target) } < 0 {
                    return Err(std::io::Error::last_os_error().to_string());
                }
            }
        }
        let groups: [Gid; 0] = [];
        if let Err(error) = nix::unistd::setgroups(&groups) {
            if caps.root || error != nix::errno::Errno::EPERM {
                return Err(error.to_string());
            }
        }
        if !cfg.preserve_uid {
            let gid = Gid::effective();
            nix::unistd::setgid(if caps.root { Gid::from_raw(65534) } else { gid })
                .map_err(|error| error.to_string())?;
            if caps.root {
                nix::unistd::setuid(Uid::from_raw(65534)).map_err(|error| error.to_string())?;
            }
        }
        // SAFETY: prctl receives the documented NNP option and scalar arguments.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        clear_capabilities().map_err(|error| error.to_string())?;
        set_resource_limits(cfg, caps.root && !cfg.preserve_uid)
            .map_err(|error| error.to_string())?;
        install_seccomp().map_err(|error| error.to_string())?;
        apply_landlock(cfg, caps).map_err(|error| error.to_string())?;
        let mut argv_ptrs: Vec<*const libc::c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());
        let mut env_ptrs: Vec<*const libc::c_char> = env.iter().map(|item| item.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());
        // SAFETY: all C strings are NUL-terminated and vectors include null sentinels.
        unsafe { libc::execve(program.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
        Err(std::io::Error::last_os_error().to_string())
    }

    fn clear_capabilities() -> Result<(), std::io::Error> {
        for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable] {
            caps::clear(None, set).map_err(|error| std::io::Error::other(error.to_string()))?;
        }
        let _ = caps::clear(None, CapSet::Ambient);
        Ok(())
    }

    fn set_resource_limits(
        cfg: &SandboxConfig,
        root_was_dropped: bool,
    ) -> Result<(), std::io::Error> {
        set_limit(
            libc::RLIMIT_CPU as RlimitResource,
            if cfg.cpu_seconds == 0 {
                // Keep the cross-platform type conversion (rlim_t differs by target).
                #[allow(clippy::unnecessary_cast)]
                {
                    libc::RLIM_INFINITY as u64
                }
            } else {
                cfg.cpu_seconds
            },
        )?;
        set_limit(libc::RLIMIT_NOFILE as RlimitResource, 64)?;
        set_nproc_limit(cfg.max_procs, root_was_dropped)?;
        set_limit(
            libc::RLIMIT_FSIZE as RlimitResource,
            cfg.max_file_mib.saturating_mul(1024 * 1024),
        )
    }

    fn set_nproc_limit(max_procs: u64, root_was_dropped: bool) -> Result<(), std::io::Error> {
        // The privilege-drop step has already run, so use the real UID whose
        // processes the kernel will count for RLIMIT_NPROC. A root launch uses
        // the dedicated sandbox UID and starts from zero usage.
        let uid = if root_was_dropped {
            65_534
        } else {
            nix::unistd::getuid().as_raw()
        };
        let usage = if root_was_dropped {
            Some(0)
        } else {
            count_uid_threads(uid)
        };
        let Some(usage) = usage else {
            return Ok(());
        };
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: current is valid writable storage for getrlimit.
        if unsafe { libc::getrlimit(libc::RLIMIT_NPROC as RlimitResource, &mut current) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let want = usage.saturating_add(max_procs);
        let new_soft = if current.rlim_cur == libc::RLIM_INFINITY {
            want
        } else {
            // Keep the cross-platform type conversion (rlim_t differs by target).
            #[allow(clippy::unnecessary_cast)]
            {
                want.min(current.rlim_cur as u64)
            }
        };
        let limit = libc::rlimit {
            rlim_cur: new_soft as libc::rlim_t,
            rlim_max: current.rlim_max,
        };
        // SAFETY: limit is initialized and preserves the existing hard limit.
        if unsafe { libc::setrlimit(libc::RLIMIT_NPROC as RlimitResource, &limit) } != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn count_uid_threads(uid: libc::uid_t) -> Option<u64> {
        let entries = std::fs::read_dir("/proc").ok()?;
        let mut total = 0u64;
        for entry in entries.flatten() {
            let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
                continue;
            };
            let mut owner: Option<u32> = None;
            let mut threads: u64 = 1;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    owner = rest
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse().ok());
                } else if let Some(rest) = line.strip_prefix("Threads:") {
                    threads = rest.trim().parse().unwrap_or(1);
                }
            }
            if owner == Some(uid) {
                total = total.saturating_add(threads);
            }
        }
        Some(total)
    }

    #[cfg(test)]
    pub(super) fn count_current_uid_threads(uid: libc::uid_t) -> Option<u64> {
        count_uid_threads(uid)
    }

    fn set_limit(resource: RlimitResource, value: u64) -> Result<(), std::io::Error> {
        let limit = libc::rlimit {
            rlim_cur: value as libc::rlim_t,
            rlim_max: value as libc::rlim_t,
        };
        // SAFETY: limit points to a valid initialized rlimit structure.
        if unsafe { libc::setrlimit(resource as RlimitResource, &limit) } != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn install_seccomp() -> Result<(), SandboxError> {
        let arch = std::env::consts::ARCH
            .try_into()
            .map_err(|_| SandboxError::UnsupportedArch(std::env::consts::ARCH.to_owned()))?;
        let denied_syscalls = [
            Sysno::ptrace,
            Sysno::mount,
            Sysno::umount2,
            Sysno::pivot_root,
            Sysno::unshare,
            Sysno::setns,
            Sysno::chroot,
            Sysno::kexec_load,
            Sysno::kexec_file_load,
            Sysno::bpf,
            Sysno::userfaultfd,
            Sysno::perf_event_open,
            Sysno::keyctl,
            Sysno::add_key,
            Sysno::request_key,
            Sysno::init_module,
            Sysno::finit_module,
            Sysno::delete_module,
            Sysno::swapon,
            Sysno::swapoff,
            Sysno::reboot,
            Sysno::acct,
            Sysno::name_to_handle_at,
            Sysno::process_vm_readv,
            Sysno::process_vm_writev,
            Sysno::sethostname,
            Sysno::setdomainname,
            Sysno::io_uring_setup,
            Sysno::io_uring_enter,
        ];
        let mut rules = denied_syscalls
            .into_iter()
            .map(|syscall| (i64::from(syscall.id()), Vec::new()))
            .collect::<BTreeMap<_, _>>();
        // These newer/optional entries are looked up by name because their
        // availability differs between architecture syscall tables.
        for name in ["open_by_handle_at", "quotactl"] {
            if let Ok(syscall) = name.parse::<Sysno>() {
                rules.insert(i64::from(syscall.id()), Vec::new());
            }
        }
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )
        .map_err(|error| SandboxError::LinuxSetup(error.to_string()))?;
        let filter = BpfProgram::try_from(filter)
            .map_err(|error| SandboxError::LinuxSetup(error.to_string()))?;
        seccompiler::apply_filter_all_threads(&filter)
            .map_err(|error| SandboxError::LinuxSetup(error.to_string()))
    }

    fn apply_landlock(cfg: &SandboxConfig, caps: SandboxCaps) -> Result<(), String> {
        let Some(abi_version) = caps.landlock_abi else {
            return Ok(());
        };
        let abi = match abi_version {
            1 => ABI::V1,
            2 => ABI::V2,
            3 => ABI::V3,
            4 => ABI::V4,
            5 => ABI::V5,
            6 => ABI::V6,
            7 => ABI::V7,
            8 => ABI::V8,
            9 => ABI::V9,
            _ => ABI::V10,
        };
        let filesystem_access = AccessFs::from_all(abi);
        let read_access = AccessFs::from_read(abi);
        let mut ruleset = Ruleset::default()
            .handle_access(filesystem_access)
            .map_err(|error| error.to_string())?;
        if cfg.network == NetworkPolicy::Deny {
            ruleset = ruleset
                .handle_access(AccessNet::from_all(abi))
                .map_err(|error| error.to_string())?;
        }
        let mut created = ruleset.create().map_err(|error| error.to_string())?;
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new("/").map_err(|error| error.to_string())?,
                read_access,
            ))
            .map_err(|error| error.to_string())?;
        // /dev/null and related device nodes are shell infrastructure, not user data paths.
        let device_access = AccessFs::ReadFile | AccessFs::WriteFile;
        for (path, access) in [
            ("/dev/null", device_access),
            ("/dev/zero", device_access),
            ("/dev/urandom", AccessFs::ReadFile.into()),
            ("/dev/random", AccessFs::ReadFile.into()),
            ("/dev/tty", device_access),
        ] {
            if let Ok(path_fd) = PathFd::new(path) {
                created = created
                    .add_rule(PathBeneath::new(path_fd, access))
                    .map_err(|error| error.to_string())?;
            }
        }
        for path in &cfg.writable {
            created = created
                .add_rule(PathBeneath::new(
                    PathFd::new(path).map_err(|error| error.to_string())?,
                    filesystem_access,
                ))
                .map_err(|error| error.to_string())?;
        }
        created.restrict_self().map_err(|error| error.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::sync::Mutex;

    #[cfg(target_os = "linux")]
    static SHELL_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_matches_landlock_version_syscall() {
        // SAFETY: VERSION probe requires a null attribute, zero size, and version flag.
        let direct = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                1u32,
            )
        };
        let direct_abi = (direct >= 1).then_some(direct as u32);
        assert_eq!(probe().landlock_abi, direct_abi);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn probe_reports_macos_stub_capabilities() {
        assert_eq!(
            probe(),
            SandboxCaps {
                landlock_abi: None,
                seccomp: false,
                userns: false,
                root: false,
                level: SandboxLevel::L0,
            }
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_spawn_uses_command_without_sandboxing() {
        let mut child = spawn(
            &SandboxConfig::default(),
            &["/usr/bin/true".to_owned()],
            &[],
        )
        .expect("Command spawn succeeds");
        assert!(!child.sandboxed);
        assert!(child.wait().expect("wait succeeds").success());
    }

    fn caps(abi: Option<u32>, seccomp: bool, userns: bool, root: bool) -> SandboxCaps {
        let level = match (abi.is_some_and(|value| value >= 1), seccomp, userns) {
            (true, true, true) => SandboxLevel::L3,
            (true, true, false) => SandboxLevel::L2,
            (_, true, _) => SandboxLevel::L1,
            _ => SandboxLevel::L0,
        };
        SandboxCaps {
            landlock_abi: abi,
            seccomp,
            userns,
            root,
            level,
        }
    }

    #[test]
    fn network_deny_rejects_landlock_abi_below_four() {
        let config = SandboxConfig::default();
        let error =
            validate_network_policy(&config, caps(Some(1), true, false, false)).unwrap_err();
        assert!(matches!(
            error,
            SandboxError::NetworkPolicyUnavailable { abi: Some(1) }
        ));
    }

    #[test]
    fn derives_all_sandbox_levels() {
        assert_eq!(caps(None, false, false, false).level, SandboxLevel::L0);
        assert_eq!(caps(None, true, false, false).level, SandboxLevel::L1);
        assert_eq!(caps(Some(1), true, false, false).level, SandboxLevel::L2);
        assert_eq!(caps(Some(1), true, true, false).level, SandboxLevel::L3);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn count_uid_threads_positive() {
        assert!(
            super::linux::count_uid_threads(nix::unistd::Uid::effective().as_raw()).unwrap_or(0)
                >= 1
        );
    }

    #[cfg(target_os = "linux")]
    fn run_shell(command: &str, config: SandboxConfig) -> (std::process::ExitStatus, String) {
        let _guard = SHELL_TEST_LOCK.lock().expect("shell test lock");
        run_shell_unlocked(command, config)
    }

    #[cfg(target_os = "linux")]
    fn run_shell_with_captured_output(
        command: &str,
        config: SandboxConfig,
        label: &str,
    ) -> (std::process::ExitStatus, String, String) {
        let _guard = SHELL_TEST_LOCK.lock().expect("shell test lock");
        let (directory, stdout_path) = temp_target(label);
        let stderr_path = directory.join("stderr");
        let stdout = std::fs::File::create(&stdout_path).expect("create stdout capture");
        let stderr = std::fs::File::create(&stderr_path).expect("create stderr capture");
        let child = spawn_with_io(
            &config,
            &["/bin/sh".to_owned(), "-c".to_owned(), command.to_owned()],
            &[("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
            &[],
            Some(stdout),
            Some(stderr),
        )
        .expect("sandbox spawn must succeed");
        assert!(child.sandboxed);
        let mut child = child;
        let status = child.wait().expect("wait for sandboxed command");
        let stdout = std::fs::read_to_string(stdout_path).unwrap_or_default();
        let stderr = std::fs::read_to_string(stderr_path).unwrap_or_default();
        let _ = std::fs::remove_dir_all(directory);
        (status, stdout, stderr)
    }

    #[cfg(target_os = "linux")]
    fn run_shell_unlocked(
        command: &str,
        mut config: SandboxConfig,
    ) -> (std::process::ExitStatus, String) {
        static STDERR_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let stderr_path = std::env::temp_dir().join(format!(
            "ipad-sandbox-stderr-{}-{}",
            std::process::id(),
            STDERR_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let escaped_stderr = stderr_path.to_string_lossy().replace('\'', "'\\''");
        let command = format!("( {command} ) 2> '{escaped_stderr}'");
        let temp_dir = std::env::temp_dir();
        if !config.writable.iter().any(|path| path == &temp_dir) {
            config.writable.push(temp_dir);
        }
        let child = spawn_with_caps(
            &config,
            &["/bin/sh".to_owned(), "-c".to_owned(), command.to_owned()],
            &[("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
            probe(),
            None,
            None,
            None,
            false,
        )
        .expect("sandbox spawn must succeed");
        assert!(child.sandboxed);
        let mut child = child;
        let status = child.wait().expect("wait for sandboxed command");
        let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        let _ = std::fs::remove_file(stderr_path);
        (status, stderr)
    }

    #[cfg(target_os = "linux")]
    fn temp_target(label: &str) -> (PathBuf, PathBuf) {
        static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "ipad-sandbox-{label}-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).expect("create temp target directory");
        let target = directory.join("authorized_keys");
        (directory, target)
    }

    #[cfg(target_os = "linux")]
    fn assert_permission_denied(stderr: &str) {
        assert!(
            stderr.contains("Permission denied")
                || stderr.contains("Operation not permitted")
                || stderr.contains("EPERM")
                || stderr.contains("EACCES"),
            "expected a permission error, got stderr: {stderr:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dev_null_is_always_writable() {
        let (status, stdout, stderr) = run_shell_with_captured_output(
            "echo hi > /dev/null && echo ok",
            SandboxConfig::default(),
            "dev-null",
        );
        assert!(status.success(), "command failed: {stderr}");
        assert!(stdout.contains("ok"), "expected ok in stdout: {stdout:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn business_paths_still_denied() {
        let (status, _stdout, stderr) = run_shell_with_captured_output(
            "echo x > /tmp/should-fail",
            SandboxConfig::default(),
            "business-denied",
        );
        assert!(
            !status.success(),
            "business path write unexpectedly succeeded"
        );
        assert_permission_denied(&stderr);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux Landlock and filesystem access suitable for the assertion"]
    fn cannot_write_ssh_authorized_keys() {
        let home = std::env::var("HOME").expect("HOME is set");
        std::fs::create_dir_all(PathBuf::from(&home).join(".ssh"))
            .expect("create .ssh directory before sandboxing");
        let target = format!("{home}/.ssh/authorized_keys");
        let (status, stderr) = run_shell(
            &format!("printf x >> '{}'", target.replace('\'', "'\\''")),
            SandboxConfig {
                network: NetworkPolicy::Allow,
                ..SandboxConfig::default()
            },
        );
        assert!(
            !status.success(),
            "authorized_keys write unexpectedly succeeded"
        );
        assert_permission_denied(&stderr);

        let (directory, positive_target) = temp_target("authorized-positive");
        let positive_command = format!("printf x >> '{}'", positive_target.display());
        let (positive_status, positive_stderr) = run_shell(
            &positive_command,
            SandboxConfig {
                network: NetworkPolicy::Allow,
                writable: vec![directory.clone()],
                ..SandboxConfig::default()
            },
        );
        assert!(
            positive_status.success(),
            "writable allow-list failed: {positive_stderr}"
        );
        assert_eq!(
            std::fs::read(&positive_target).expect("read positive-control file"),
            b"x"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux Landlock"]
    fn cannot_write_etc_passwd() {
        let (status, stderr) = run_shell(
            "printf x >> /etc/passwd",
            SandboxConfig {
                network: NetworkPolicy::Allow,
                ..SandboxConfig::default()
            },
        );
        assert!(
            !status.success(),
            "/etc/passwd write unexpectedly succeeded"
        );
        assert_permission_denied(&stderr);

        let (directory, positive_target) = temp_target("passwd-positive");
        let positive_command = format!("printf x >> '{}'", positive_target.display());
        let (positive_status, positive_stderr) = run_shell(
            &positive_command,
            SandboxConfig {
                network: NetworkPolicy::Allow,
                writable: vec![directory.clone()],
                ..SandboxConfig::default()
            },
        );
        assert!(
            positive_status.success(),
            "writable allow-list failed: {positive_stderr}"
        );
        assert_eq!(
            std::fs::read(&positive_target).expect("read positive-control file"),
            b"x"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux Landlock ABI 4 or newer and Python 3"]
    fn cannot_connect_to_public_network() {
        let config = SandboxConfig {
            network: NetworkPolicy::Deny,
            ..SandboxConfig::default()
        };
        if probe().landlock_abi < Some(4) {
            println!("skipped: Landlock ABI 4 required");
            return;
        }
        if !std::process::Command::new("python3")
            .arg("--version")
            .env("PATH", "/usr/bin:/bin")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            println!("skipped: Python 3 required");
            return;
        }
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = std::thread::spawn(move || listener.accept().unwrap());
        let network_command = format!(
            "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\",{port}), 3)'"
        );
        let (status, stderr) = run_shell(&network_command, config);
        assert!(
            !status.success(),
            "connection to 127.0.0.1:{port} unexpectedly succeeded"
        );
        assert!(
            stderr.contains("Permission denied") || stderr.contains("EACCES"),
            "{stderr}"
        );

        let (allowed_status, allowed_stderr) = run_shell(
            &network_command,
            SandboxConfig {
                network: NetworkPolicy::Allow,
                ..SandboxConfig::default()
            },
        );
        assert!(
            allowed_status.success(),
            "network allow control failed: {allowed_stderr}"
        );
        accept.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "fork bomb test requires Linux and process limits"]
    fn process_limit_stops_fork_bomb() {
        let _guard = SHELL_TEST_LOCK.lock().expect("shell test lock");
        let uid = if probe().root {
            65_534
        } else {
            nix::unistd::getuid().as_raw()
        };
        let before = super::linux::count_current_uid_threads(uid).unwrap_or(0);
        let (status, stderr) = run_shell_unlocked(
            r#"python3 -c 'import errno,os,sys,time
children=[]
while True:
    try:
        pid=os.fork()
    except OSError as error:
        if error.errno != errno.EAGAIN:
            raise
        print("fork blocked: " + str(error), file=sys.stderr)
        break
    if pid == 0:
        time.sleep(0.05)
        os._exit(0)
    children.append(pid)
for pid in children:
    os.waitpid(pid,0)
sys.exit(1)'"#,
            SandboxConfig {
                network: NetworkPolicy::Allow,
                max_procs: 8,
                ..SandboxConfig::default()
            },
        );
        assert!(
            !status.success(),
            "fork bomb unexpectedly exited successfully"
        );
        assert!(
            stderr.contains("Cannot fork")
                || stderr.contains("Resource temporarily unavailable")
                || stderr.contains("EAGAIN"),
            "expected process-limit error, got stderr: {stderr:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
        let after = super::linux::count_current_uid_threads(uid).unwrap_or(0);
        assert!(
            after <= before + 1,
            "uid process count leaked: before={before}, after={after}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux Landlock"]
    fn positive_control_writable_tmp() {
        let target = PathBuf::from(format!("/tmp/ipad-sandbox-probe-{}", std::process::id()));
        let command = format!("printf x > '{}'", target.display());
        let (status, stderr) = run_shell(
            &command,
            SandboxConfig {
                network: NetworkPolicy::Allow,
                writable: vec![PathBuf::from("/tmp")],
                ..SandboxConfig::default()
            },
        );
        assert!(status.success(), "writable /tmp control failed: {stderr}");
        assert_eq!(
            std::fs::read(&target).expect("positive-control file exists"),
            b"x"
        );
        let _ = std::fs::remove_file(target);
    }

    #[test]
    #[ignore = "root-only privilege dropping check; run manually to verify"]
    fn root_child_runs_with_non_root_uid_or_reports_non_root_skip() {
        if !probe().root {
            println!("skipped: current process is not root");
            return;
        }
        #[cfg(not(target_os = "linux"))]
        {
            println!("skipped: uid dropping check is Linux-only");
        }
        #[cfg(target_os = "linux")]
        {
            let (status, stderr) = run_shell(
                "test \"$(id -u)\" -ne 0",
                SandboxConfig {
                    network: NetworkPolicy::Allow,
                    ..SandboxConfig::default()
                },
            );
            assert!(status.success(), "root child retained uid 0: {stderr}");
        }
    }
}
