// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

use interprocess::local_socket::{
    GenericFilePath, Listener, ListenerNonblockingMode, ListenerOptions, prelude::*,
};
use std::{fs::File, io, path::Path};

pub(super) fn acquire(path: &Path) -> io::Result<File> {
    let listener = ListenerOptions::new()
        .name(path.to_fs_name::<GenericFilePath>()?)
        .nonblocking(ListenerNonblockingMode::Both)
        .create_sync()?;
    #[cfg(unix)]
    {
        use std::os::{fd::OwnedFd, unix::fs::PermissionsExt};
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let Listener::UdSocket(listener) = listener;
        Ok(File::from(OwnedFd::from(listener)))
    }
    #[cfg(windows)]
    {
        let Listener::NamedPipe(listener) = listener;
        Ok(File::from(std::os::windows::io::OwnedHandle::from(
            listener,
        )))
    }
}
