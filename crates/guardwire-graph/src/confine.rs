//! Execution boundaries (Sun Eater Priority 6, assurance E01/E02/E10):
//! OS-level confinement for the production dispatcher's work phase.
//!
//! Before P6 the dispatcher executed every governed work unit
//! in-process with **no** OS confinement at all — no seccomp, no
//! Landlock, no rlimits (lane-3 mediation map, grep-verified). The
//! estate's one strong boundary, `litebox-organelle-host`, confines
//! *guest binaries* under the LiteBox userland personality; guardwire
//! work is in-process Rust operating on the graphapp engine, so it
//! cannot be handed to that host without a new serialization seam.
//! The canonical seam chosen here is therefore the supervisor shape
//! the litebox host itself uses (confine the process that does the
//! work, receipt its death from outside):
//!
//! * the dispatcher, when the host config declares an
//!   `execution_boundary`, re-executes itself as a child (the parent
//!   is the supervisor — see `dispatcher.rs`);
//! * the child applies, before reading the run request or touching
//!   any seam: **RLIMIT_CPU** (soft == hard, so a CPU-bound work unit
//!   dies by SIGXCPU), **Landlock** (filesystem access restricted to
//!   the run's declared paths: config + request readable, ledger /
//!   effect-log / out-dir writable — everything else EACCES), and a
//!   **deny-by-default seccomp-BPF filter** (KillProcess) whose
//!   allowlist is the dispatcher's own syscall surface, modelled on
//!   the litebox host's outer filter. Network syscalls, exec, mount,
//!   ptrace and the Landlock syscalls themselves are NOT on it: work
//!   that attempts one dies by SIGSYS;
//! * the supervisor enforces the **wall-clock watchdog** and, when
//!   the child dies by a boundary signal, appends the receipted
//!   `BoundaryViolation` pipeline outcome to the Proof Ledger — a
//!   process killed by its own confinement cannot receipt itself.
//! * before any layer is installed, the child runs a **hardlink
//!   pre-flight** (R02): Landlock mediates paths, not inodes, so a
//!   hardlink to a protected inode planted inside an allowed tree
//!   would be read as an ordinary allowed path. Any file inside the
//!   allowed paths with a link count above 1 refuses the run.
//!
//! Application is fail-closed: if any layer cannot be installed
//! (Landlock unavailable, ruleset not fully enforced, seccomp
//! rejected), the child refuses to run the work at all.

use landlock::{
    Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, ABI,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The confinement a host config declares for governed work.
#[derive(Debug, Clone)]
pub struct BoundarySpec {
    /// RLIMIT_CPU in seconds (soft == hard).
    pub cpu_seconds: u64,
    /// Wall-clock limit in seconds, enforced by the supervisor.
    pub wall_seconds: u64,
    /// Directory subtrees the confined child may read (Landlock).
    pub read_paths: Vec<PathBuf>,
    /// Directory subtrees the confined child may read and write.
    pub write_paths: Vec<PathBuf>,
}

/// What was actually installed — measured, never asserted.
#[derive(Debug, Clone)]
pub struct BoundaryReport {
    pub landlock_abi: i64,
    pub landlock_status: String,
    pub seccomp_allowed_syscalls: usize,
    pub rlimit_cpu_seconds: u64,
    pub rlimit_nofile: u64,
}

/// Landlock ABI the rules are expressed against. V3 is widely
/// available (kernel ≥ 6.2 for full V3 semantics; the ruleset is
/// created against the kernel's own ABI negotiation and reports its
/// enforcement status, which must be FullyEnforced or we refuse).
const LANDLOCK_ABI: ABI = ABI::V3;

fn landlock_abi_version() -> i64 {
    // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    }
}

fn set_rlimit_cpu(seconds: u64) -> Result<(), String> {
    let lim = libc::rlimit {
        rlim_cur: seconds,
        rlim_max: seconds,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CPU, &lim) } != 0 {
        return Err(format!(
            "setrlimit(RLIMIT_CPU, {seconds}): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn set_rlimit_nofile(limit: u64) -> u64 {
    let lim = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } == 0 {
        limit
    } else {
        0
    }
}

fn apply_landlock(spec: &BoundarySpec) -> Result<(i64, String), String> {
    let abi_v = landlock_abi_version();
    if abi_v < 1 {
        return Err(format!(
            "Landlock unavailable on this kernel (create_ruleset version query -> {abi_v})"
        ));
    }
    let all = AccessFs::from_all(LANDLOCK_ABI);
    let read_only = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;
    let mut ruleset = Ruleset::default()
        .handle_access(all)
        .map_err(|e| format!("landlock handle_access: {e}"))?
        .create()
        .map_err(|e| format!("landlock create: {e}"))?;
    let mut seen: Vec<PathBuf> = Vec::new();
    for (paths, access) in [(&spec.write_paths, all), (&spec.read_paths, read_only)] {
        for p in paths {
            let canon = p
                .canonicalize()
                .map_err(|e| format!("landlock path {}: {e}", p.display()))?;
            if seen.contains(&canon) {
                continue;
            }
            seen.push(canon.clone());
            let fd = PathFd::new(&canon)
                .map_err(|e| format!("landlock open {}: {e}", canon.display()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| format!("landlock add_rule {}: {e}", canon.display()))?;
        }
    }
    let status = ruleset
        .restrict_self()
        .map_err(|e| format!("landlock restrict_self: {e}"))?;
    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok((abi_v, "FullyEnforced".to_string())),
        other => Err(format!(
            "Landlock ruleset not fully enforced ({other:?}); refusing to run work"
        )),
    }
}

/// The dispatcher's own syscall surface. Deny-by-default: anything
/// not listed kills the process (SECCOMP_RET_KILL_PROCESS via
/// seccompiler's KillProcess action). Modelled on the litebox
/// host's outer allowlist, widened for an in-process Rust binary
/// (threads, file mutation for the ledger/effect log/journal,
/// fsync/flock for the PL append discipline) and narrowed where the
/// dispatcher has no business at all: no socket/connect/accept, no
/// execve, no mount, no ptrace, no Landlock syscalls (the ruleset
/// is installed before the filter), no seccomp syscall.
fn allowed_syscalls() -> Vec<i64> {
    use libc::*;
    vec![
        SYS_read, SYS_write, SYS_readv, SYS_writev, SYS_pread64, SYS_pwrite64, SYS_lseek,
        SYS_open, SYS_openat, SYS_openat2, SYS_close, SYS_close_range, SYS_dup, SYS_dup2,
        SYS_dup3, SYS_fcntl, SYS_ioctl, SYS_poll, SYS_ppoll, SYS_pselect6, SYS_select,
        SYS_epoll_create, SYS_epoll_create1, SYS_epoll_ctl, SYS_epoll_wait, SYS_epoll_pwait,
        SYS_eventfd, SYS_eventfd2, SYS_pipe, SYS_pipe2,
        SYS_stat, SYS_lstat, SYS_fstat, SYS_newfstatat, SYS_statx, SYS_access, SYS_faccessat,
        SYS_faccessat2, SYS_readlink, SYS_readlinkat, SYS_getcwd, SYS_getdents64,
        SYS_mkdir, SYS_mkdirat, SYS_rmdir, SYS_unlink, SYS_unlinkat, SYS_rename, SYS_renameat,
        SYS_renameat2, SYS_link, SYS_linkat, SYS_symlink, SYS_symlinkat, SYS_truncate,
        SYS_ftruncate, SYS_fallocate, SYS_utimensat, SYS_fchmod, SYS_fchmodat,
        SYS_fchown, SYS_fchownat, SYS_fsync, SYS_fdatasync, SYS_syncfs, SYS_flock,
        SYS_mmap, SYS_mprotect, SYS_munmap, SYS_brk, SYS_madvise, SYS_mremap, SYS_memfd_create,
        SYS_futex, SYS_set_robust_list, SYS_get_robust_list, SYS_rseq, SYS_set_tid_address,
        SYS_clone, SYS_clone3, SYS_prctl, SYS_getpid, SYS_gettid, SYS_getppid, SYS_getuid,
        SYS_geteuid, SYS_getgid, SYS_getegid, SYS_sched_getaffinity, SYS_sched_yield,
        SYS_getcpu, SYS_clock_gettime, SYS_clock_getres, SYS_gettimeofday, SYS_times,
        SYS_nanosleep, SYS_clock_nanosleep, SYS_getrandom, SYS_uname, SYS_sysinfo,
        SYS_prlimit64, SYS_umask, SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn,
        SYS_rt_sigpending, SYS_sigaltstack, SYS_tgkill, SYS_tkill, SYS_kill, SYS_exit,
        SYS_exit_group, SYS_restart_syscall, SYS_wait4,
    ]
}

fn apply_seccomp() -> Result<usize, String> {
    let list = allowed_syscalls();
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in &list {
        rules.insert(*nr, vec![]);
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        TargetArch::x86_64,
    )
    .map_err(|e| format!("seccomp filter build: {e}"))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|e| format!("seccomp filter compile: {e}"))?;
    seccompiler::apply_filter(&program).map_err(|e| format!("seccomp apply: {e}"))?;
    Ok(list.len())
}

/// Entry cap for the hardlink pre-flight walk. Run paths are
/// run-scoped and small; a tree too large to account for is refused
/// rather than partially scanned (fail closed, never fail silent).
const HARDLINK_SCAN_CAP: usize = 1_000_000;

/// Pre-flight hardlink scan (R02). Landlock mediates PATHS, not
/// inodes: a hardlink planted inside an allowed tree under an
/// innocent name IS an allowed path, even when the same inode is a
/// protected file outside the tree — audit wave 3 read a canary
/// through exactly such an alias while the direct path was denied.
/// The scan cannot enumerate an inode's names outside the tree, so
/// it refuses on the checkable proxy: any regular file inside the
/// allowed read/write paths with a link count above 1 may be an
/// alias of an outside inode, and the run does not start until the
/// host removes the link (copying the file in is always safe). This
/// deliberately fails closed and can refuse benign hardlinks; the
/// alternative — trusting path mediation to see inodes — is the
/// audited hole. Symlinks are not followed: Landlock resolves them
/// at access time against the allowed paths, so only hardlinks
/// defeat it. A path that does not exist yet holds nothing that
/// could alias an outside inode and is skipped (apply_landlock
/// reports genuinely bad paths itself).
fn preflight_hardlink_scan(spec: &BoundarySpec) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let mut roots: Vec<PathBuf> = Vec::new();
    for p in spec.read_paths.iter().chain(spec.write_paths.iter()) {
        if let Ok(canon) = p.canonicalize() {
            if !roots.contains(&canon) {
                roots.push(canon);
            }
        }
    }
    let mut findings: Vec<String> = Vec::new();
    let mut visited: usize = 0;
    let mut stack: Vec<PathBuf> = roots;
    while let Some(path) = stack.pop() {
        visited += 1;
        if visited > HARDLINK_SCAN_CAP {
            return Err(format!(
                "boundary pre-flight: hardlink scan exceeded {HARDLINK_SCAN_CAP} \
                 entries — refusing to run work over a tree too large to \
                 account for (R02)"
            ));
        }
        let md = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = md.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            match std::fs::read_dir(&path) {
                Ok(rd) => {
                    for entry in rd.flatten() {
                        stack.push(entry.path());
                    }
                }
                Err(e) => {
                    return Err(format!(
                        "boundary pre-flight: cannot scan {}: {e} (R02)",
                        path.display()
                    ));
                }
            }
        } else if ft.is_file() && md.nlink() > 1 {
            findings.push(format!(
                "{} (inode {}, {} links)",
                path.display(),
                md.ino(),
                md.nlink()
            ));
        }
    }
    if findings.is_empty() {
        Ok(())
    } else {
        let shown = findings
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        Err(format!(
            "boundary pre-flight: {} hardlinked file(s) inside the allowed paths \
             have link count > 1 — an inode reachable inside the boundary may \
             also be named outside it, where Landlock path mediation cannot \
             see the alias (R02): {shown}",
            findings.len()
        ))
    }
}

/// Install every boundary layer, in the only safe order: pre-flight
/// hardlink scan, rlimits, then Landlock (its syscalls are not on
/// the seccomp allowlist), then seccomp last. Any failure is an
/// error and the caller must refuse the work — partial confinement
/// is not confinement.
pub fn apply_execution_boundary(spec: &BoundarySpec) -> Result<BoundaryReport, String> {
    preflight_hardlink_scan(spec)?;
    set_rlimit_cpu(spec.cpu_seconds)?;
    let nofile = set_rlimit_nofile(1024);
    let (abi_v, ll_status) = apply_landlock(spec)?;
    let n_syscalls = apply_seccomp()?;
    Ok(BoundaryReport {
        landlock_abi: abi_v,
        landlock_status: ll_status,
        seccomp_allowed_syscalls: n_syscalls,
        rlimit_cpu_seconds: spec.cpu_seconds,
        rlimit_nofile: nofile,
    })
}
