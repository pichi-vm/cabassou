// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::{Network, Policy};
use std::{
    ffi::{CStr, CString},
    io,
};

pub(super) fn restrict(policy: Policy) -> io::Result<()> {
    let mut profile = String::from(
        "(version 1)(deny default)(allow signal (target self))(allow process-info* (target self))",
    );
    for directory in &policy.directories {
        let path = directory.path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let path = path.replace('\\', "\\\\").replace('"', "\\\"");
        let access = if directory.writable {
            "file-read* file-write*"
        } else {
            "file-read*"
        };
        profile.push_str(&format!("(allow {access} (subpath \"{path}\"))"));
    }
    match policy.network {
        Network::None => {}
        Network::Unix => profile.push_str("(allow network* (local unix-socket))"),
        Network::Ip => profile.push_str("(allow network*)"),
    }
    let profile = CString::new(profile).map_err(io::Error::other)?;
    let mut error = std::ptr::null_mut();
    // SAFETY: the profile and out-pointer live for the call; release the
    // library's error allocation through its matching function.
    #[allow(unsafe_code)]
    unsafe {
        if sandbox_init(profile.as_ptr(), 0, &mut error) != 0 {
            let message = if error.is_null() {
                "Seatbelt initialization failed".into()
            } else {
                CStr::from_ptr(error).to_string_lossy().into_owned()
            };
            if !error.is_null() {
                sandbox_free_error(error);
            }
            return Err(io::Error::other(message));
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
#[link(name = "sandbox")]
unsafe extern "C" {
    fn sandbox_init(
        profile: *const libc::c_char,
        flags: u64,
        error: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(error: *mut libc::c_char);
}
