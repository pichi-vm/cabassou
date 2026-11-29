// SPDX-License-Identifier: Apache-2.0

use super::{Network, Policy};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, Ruleset, RulesetAttr,
    RulesetCreatedAttr,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use std::{collections::BTreeMap, io};

pub(super) fn restrict(policy: Policy) -> io::Result<()> {
    // V3 includes cross-directory rename and truncation. Refuse an unsupported
    // kernel instead of silently applying only part of the filesystem policy.
    let abi = ABI::V3;
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(io::Error::other)?
        .create()
        .map_err(io::Error::other)?;
    for directory in &policy.directories {
        let access = if directory.writable {
            AccessFs::from_all(abi)
        } else {
            AccessFs::from_read(abi)
        };
        rules = rules
            .add_rule(PathBeneath::new(&directory.file, access))
            .map_err(io::Error::other)?;
    }
    rules.restrict_self().map_err(io::Error::other)?;

    let mut denied = BTreeMap::new();
    for syscall in [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_io_uring_setup,
        libc::SYS_pidfd_getfd,
    ] {
        denied.insert(syscall, Vec::new());
    }
    let condition = |arg, op, value| {
        SeccompRule::new(vec![
            SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value)
                .map_err(io::Error::other)?,
        ])
        .map_err(io::Error::other)
    };
    denied.insert(
        libc::SYS_clone,
        vec![condition(
            0,
            SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
            0,
        )?],
    );
    #[cfg(target_arch = "x86_64")]
    for syscall in [libc::SYS_fork, libc::SYS_vfork] {
        denied.insert(syscall, Vec::new());
    }
    match policy.network {
        Network::None => {
            denied.insert(libc::SYS_socket, Vec::new());
            denied.insert(libc::SYS_connect, Vec::new());
        }
        Network::Unix => {
            denied.insert(
                libc::SYS_socket,
                vec![condition(0, SeccompCmpOp::Ne, libc::AF_UNIX as u64)?],
            );
        }
        Network::Ip => {}
    }
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(io::Error::other)?;
    let make = |rules, action| -> io::Result<BpfProgram> {
        SeccompFilter::new(rules, SeccompAction::Allow, action, arch)
            .map_err(io::Error::other)?
            .try_into()
            .map_err(io::Error::other)
    };
    // The pointer-based clone3 ABI cannot be filtered by flags; libc retries
    // clone after ENOSYS, where the thread-only rule above is enforceable.
    let fallback = make(
        [(libc::SYS_clone3, Vec::new())].into(),
        SeccompAction::Errno(libc::ENOSYS as u32),
    )?;
    let filter = make(denied, SeccompAction::Errno(libc::EPERM as u32))?;
    seccompiler::apply_filter_all_threads(&fallback).map_err(io::Error::other)?;
    seccompiler::apply_filter_all_threads(&filter).map_err(io::Error::other)
}
