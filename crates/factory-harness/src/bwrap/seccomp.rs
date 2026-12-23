//! The sandbox seccomp filter: allow by default, deny kernel interfaces that
//! builds and agents do not need.
//!
//! * `EPERM`: creating or joining namespaces, mounting, the kernel keyring,
//!   `bpf`, `perf_event_open`, `userfaultfd`, reading other processes' memory
//!   or descriptors, kexec, module loading and other host administration, and
//!   `AF_ALG`/`AF_VSOCK` sockets (not confined by the network namespace).
//! * `ENOSYS`, so callers fall back: `clone3` (its flags are behind a pointer
//!   the filter cannot inspect) and `io_uring`.
//!
//! `ptrace` stays allowed: the PID namespace confines it to the task's own
//! processes, and `strace` and `LeakSanitizer` need it.

use nix::libc;
use seccompiler::{
    BackendError, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch, sock_filter,
};
use std::collections::BTreeMap;

const DENIED: &[libc::c_long] = &[
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    SYS_OPEN_TREE_ATTR,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_quotactl_fd,
    libc::SYS_syslog,
    libc::SYS_open_by_handle_at,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_iopl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_ioperm,
];

/// Linux 6.15; not yet exported by `libc`. Same number on every architecture.
const SYS_OPEN_TREE_ATTR: libc::c_long = 467;

const UNAVAILABLE: [libc::c_long; 4] = [
    libc::SYS_clone3,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
];

/// `clone` flags that create a namespace (`CLONE_NEWTIME` is not one: `clone`
/// reads that bit as part of the exit signal).
const CLONE_NAMESPACE_FLAGS: [libc::c_int; 7] = [
    libc::CLONE_NEWNS,
    libc::CLONE_NEWCGROUP,
    libc::CLONE_NEWUTS,
    libc::CLONE_NEWIPC,
    libc::CLONE_NEWUSER,
    libc::CLONE_NEWPID,
    libc::CLONE_NEWNET,
];
const CLONE_NEWTIME: libc::c_int = 0x80;

// Classic BPF opcodes (`linux/bpf_common.h`).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

/// Compiles the filter for this host, in the `struct sock_filter[]` layout
/// that `bwrap --seccomp` reads.
pub(super) fn compile() -> Result<Vec<u8>, BackendError> {
    let filter = SeccompFilter::new(
        eperm_rules()?,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM.unsigned_abs()),
        TargetArch::try_from(std::env::consts::ARCH)?,
    )?;
    // `seccompiler` supports one errno per filter, so the `ENOSYS` checks are
    // prepended. They only ever deny, and all jumps are relative, so the
    // architecture check in the compiled filter still guards what follows.
    let mut program = enosys_prefix()?;
    program.append(&mut BpfProgram::try_from(filter)?);
    Ok(program
        .iter()
        .flat_map(|i| {
            let [c0, c1] = i.code.to_ne_bytes();
            let [k0, k1, k2, k3] = i.k.to_ne_bytes();
            [c0, c1, i.jt, i.jf, k0, k1, k2, k3]
        })
        .collect())
}

fn enosys_prefix() -> Result<BpfProgram, BackendError> {
    let stmt = |code, k| sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let deny = stmt(
        BPF_RET_K,
        u32::from(SeccompAction::Errno(libc::ENOSYS.unsigned_abs())),
    );
    // Run `deny` if the comparison holds, otherwise skip it.
    let unless = |code, k| sock_filter {
        code,
        jt: 0,
        jf: 1,
        k,
    };
    // `seccomp_data.nr` is at offset 0.
    let mut program = vec![stmt(BPF_LD_W_ABS, 0)];
    // The x32 ABI shares the x86_64 audit architecture but numbers its
    // syscalls from this bit up, which would slip past every rule below.
    #[cfg(target_arch = "x86_64")]
    {
        const BPF_JGE_K: u16 = 0x35;
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        program.extend([unless(BPF_JGE_K, X32_SYSCALL_BIT), deny.clone()]);
    }
    for nr in UNAVAILABLE {
        let nr = u32::try_from(nr).map_err(|_| BackendError::InvalidTargetArch(nr.to_string()))?;
        program.extend([unless(BPF_JEQ_K, nr), deny.clone()]);
    }
    Ok(program)
}

fn eperm_rules() -> Result<BTreeMap<i64, Vec<SeccompRule>>, BackendError> {
    let arg0 = |op, value: libc::c_int| {
        SeccompRule::new(vec![SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            op,
            u64::from(value.unsigned_abs()),
        )?])
    };
    // Rules of one syscall are alternatives: any set flag denies the call.
    let has_flag =
        |flag: libc::c_int| arg0(SeccompCmpOp::MaskedEq(u64::from(flag.unsigned_abs())), flag);

    // An empty rule list matches unconditionally.
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        DENIED.iter().map(|&nr| (nr, Vec::new())).collect();
    rules.insert(
        libc::SYS_clone,
        CLONE_NAMESPACE_FLAGS
            .into_iter()
            .map(has_flag)
            .collect::<Result<_, _>>()?,
    );
    rules.insert(
        libc::SYS_unshare,
        CLONE_NAMESPACE_FLAGS
            .into_iter()
            .chain([CLONE_NEWTIME])
            .map(has_flag)
            .collect::<Result<_, _>>()?,
    );
    rules.insert(
        libc::SYS_socket,
        vec![
            arg0(SeccompCmpOp::Eq, libc::AF_ALG)?,
            arg0(SeccompCmpOp::Eq, libc::AF_VSOCK)?,
        ],
    );
    Ok(rules)
}
