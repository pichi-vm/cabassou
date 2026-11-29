// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use interprocess::local_socket::{
    GenericFilePath, Listener, ListenerNonblockingMode, ListenerOptions, prelude::*,
};
use std::{fs::File, io, path::Path};

#[cfg(unix)]
pub(super) fn acquire(path: &Path) -> io::Result<File> {
    let listener = ListenerOptions::new()
        .name(path.to_fs_name::<GenericFilePath>()?)
        .nonblocking(ListenerNonblockingMode::Both)
        .create_sync()?;
    use std::os::{fd::OwnedFd, unix::fs::PermissionsExt};
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let Listener::UdSocket(listener) = listener;
    Ok(File::from(OwnedFd::from(listener)))
}

#[cfg(windows)]
pub(super) fn acquire(path: &Path) -> io::Result<File> {
    use interprocess::os::windows::security_descriptor::{
        AsSecurityDescriptor, SecurityDescriptor,
    };
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use widestring::U16CString;
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
        System::Pipes::{CreateNamedPipeW, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS},
    };
    let name = U16CString::from_os_str(path).map_err(io::Error::other)?;
    let user = win_custody::security::current_user_sid_string()?;
    let sddl = U16CString::from_str(format!("D:P(A;;GA;;;{user})")).map_err(io::Error::other)?;
    let descriptor = SecurityDescriptor::deserialize(&sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_sd().cast_mut(),
        bInheritHandle: 0,
    };
    // interprocess listeners use overlapped handles even with create_sync().
    // This endpoint instead performs bounded synchronous PIPE_NOWAIT operations.
    // SAFETY: name and descriptor remain live; no overlapped operation is issued.
    #[allow(unsafe_code)]
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4,
            4,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful creation returns a uniquely owned native handle.
    #[allow(unsafe_code)]
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}
