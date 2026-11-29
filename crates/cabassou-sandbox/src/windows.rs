// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! AppContainer creation and owned child-process retirement.
//!
//! A private executable copy receives the container ACL. Binaries can also
//! grant access to exports explicitly; the child owner retains those grants.
#![allow(unsafe_code)]

use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    process::ExitStatusExt,
};
use std::{
    ffi::{OsStr, OsString, c_void},
    io,
    mem::{size_of, size_of_val},
    path::Path,
    process::ExitStatus,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, Isolation::*, *},
    Storage::FileSystem::*,
    System::{
        JobObjects::*, SystemServices::SE_GROUP_ENABLED, Threading::*, WindowsProgramming::*,
    },
};

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}
fn duplicate(handle: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut duplicate = std::ptr::null_mut();
    // SAFETY: source is borrowed; the new inheritable handle is independently owned.
    unsafe {
        check(DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw_handle(),
            GetCurrentProcess(),
            &mut duplicate,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ))?;
        Ok(OwnedHandle::from_raw_handle(duplicate))
    }
}

fn named_capability(name: &str) -> io::Result<Vec<Box<[u32]>>> {
    struct Sids {
        data: *mut PSID,
        count: u32,
    }
    impl Drop for Sids {
        fn drop(&mut self) {
            if !self.data.is_null() {
                // SAFETY: DeriveCapabilitySidsFromName owns each returned SID
                // and its pointer array separately, all released by LocalFree.
                unsafe {
                    for index in 0..self.count as usize {
                        LocalFree(*self.data.add(index));
                    }
                    LocalFree(self.data.cast());
                }
            }
        }
    }
    let mut groups = Sids {
        data: std::ptr::null_mut(),
        count: 0,
    };
    let mut capabilities = Sids {
        data: std::ptr::null_mut(),
        count: 0,
    };
    let name = wide(OsStr::new(name));
    // SAFETY: terminated input, valid outputs, then copy each SID into aligned
    // owned storage before freeing the native allocations.
    unsafe {
        check(DeriveCapabilitySidsFromName(
            name.as_ptr(),
            &mut groups.data,
            &mut groups.count,
            &mut capabilities.data,
            &mut capabilities.count,
        ))?;
        (0..capabilities.count as usize)
            .map(|index| {
                let sid = *capabilities.data.add(index);
                let bytes = GetLengthSid(sid);
                let mut copy = vec![0u32; (bytes as usize).div_ceil(4)].into_boxed_slice();
                check(CopySid(bytes, copy.as_mut_ptr().cast(), sid))?;
                Ok(copy)
            })
            .collect()
    }
}

/// One private container identity and its executable. The child retains both.
#[derive(Debug)]
pub struct AppContainer {
    name: Vec<u16>,
    sid: Box<[u32]>,
    executable: tempfile::TempDir,
    grants: Vec<std::fs::File>,
}

impl AppContainer {
    /// Apply the device executable's directory policy before child creation.
    /// Returns the selected network authority for [`Self::spawn`].
    pub fn apply(&mut self, policy: super::Policy) -> io::Result<super::Network> {
        for directory in policy.directories {
            self.allow_directory(&directory.path, directory.writable)?;
        }
        Ok(policy.network)
    }

    pub fn new(executable: &Path) -> io::Result<Self> {
        let name = wide(std::ffi::OsStr::new(&format!(
            "cabassou.{}",
            uuid::Uuid::new_v4()
        )));
        let directory = tempfile::tempdir()?;
        let mut sid = std::ptr::null_mut();
        // SAFETY: terminated UTF-16 strings and a valid output pointer. A new,
        // unguessable identity is never shared with another worker.
        #[allow(unsafe_code)]
        let result = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if result < 0 {
            return Err(io::Error::other(format!(
                "create worker AppContainer: {result:#x}"
            )));
        }
        // Copy the SID into an aligned, owning Rust buffer. SID data is immutable
        // and has no thread affinity; the process owner remains naturally Send.
        #[allow(unsafe_code)]
        let mut owner = unsafe {
            let len = GetLengthSid(sid);
            let mut owner = Self {
                name,
                sid: vec![0u32; (len as usize).div_ceil(size_of::<u32>())].into_boxed_slice(),
                executable: directory,
                grants: Vec::new(),
            };
            let copied = check(CopySid(len, owner.sid.as_mut_ptr().cast(), sid));
            FreeSid(sid);
            copied?;
            owner
        };
        let private_directory = owner.executable.path().to_owned();
        owner.grant(&private_directory, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)?;
        let worker_exe = owner.executable.path().join("device.exe");
        std::fs::copy(executable, &worker_exe)?;
        owner.grant(&worker_exe, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)?;
        Ok(owner)
    }

    /// Grant this container access to an export with ordinary inheritable ACLs.
    /// The grant follows Windows inheritance rules; protected descendants retain
    /// their own permissions. The caller must serialize concurrent ACL edits.
    /// Only this unique SID is removed when the child owner is dropped.
    /// Forced termination of the launcher can leave an orphaned ACL entry.
    pub fn allow_directory(&mut self, target: &Path, writable: bool) -> io::Result<()> {
        let permissions = FILE_GENERIC_READ
            | FILE_GENERIC_EXECUTE
            | if writable {
                FILE_GENERIC_WRITE | DELETE
            } else {
                0
            };
        self.grant(target, permissions)
    }

    fn grant(&mut self, target: &Path, permissions: u32) -> io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        // Retain the object, so cleanup cannot target a replacement at this path.
        // Explicit access (not MAXIMUM_ALLOWED) preserves child propagation.
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(target)?;
        self.grants.push(file);
        update_acl(
            self.grants.last().unwrap(),
            &self.sid,
            GRANT_ACCESS,
            permissions,
        )
    }
}

impl Drop for AppContainer {
    fn drop(&mut self) {
        for file in self.grants.drain(..).rev() {
            if let Err(error) = update_acl(&file, &self.sid, REVOKE_ACCESS, 0) {
                log::error!("remove AppContainer export grant: {error}");
            }
        }
        #[allow(unsafe_code)]
        unsafe {
            DeleteAppContainerProfile(self.name.as_ptr());
        }
    }
}

fn update_acl(
    file: &std::fs::File,
    sid: &[u32],
    mode: ACCESS_MODE,
    permissions: u32,
) -> io::Result<()> {
    // SAFETY: the handle and aligned SID are retained throughout the call. Both
    // buffers allocated by Windows are freed with its matching function.
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        let mut old_acl = std::ptr::null_mut();
        let status = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old_acl,
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // Turning a null (unrestricted) ACL into a grant-only ACL would change
        // unrelated access, and revoking it would then leave an empty ACL.
        if old_acl.is_null() {
            LocalFree(descriptor.cast());
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "export has no discretionary ACL",
            ));
        }
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: permissions,
            grfAccessMode: mode,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid.as_ptr().cast_mut().cast(),
            },
        };
        let mut acl = std::ptr::null_mut();
        let mut status = SetEntriesInAclW(1, &entry, old_acl, &mut acl);
        if status == ERROR_SUCCESS {
            status = SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null(),
            );
        }
        if !acl.is_null() {
            LocalFree(acl.cast());
        }
        LocalFree(descriptor.cast());
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}

/// One contained process. Dropping the owner kills and waits for its child.
#[derive(Debug)]
pub struct Child {
    process: OwnedHandle,
    _job: OwnedHandle,
    _container: AppContainer,
}
impl Child {
    pub fn wait(&self, timeout: std::time::Duration) -> io::Result<ExitStatus> {
        let timeout = u32::try_from(timeout.as_millis()).unwrap_or(INFINITE - 1);
        // SAFETY: this owner retains the process throughout the wait and query.
        unsafe {
            match WaitForSingleObject(self.process.as_raw_handle(), timeout) {
                WAIT_OBJECT_0 => {
                    let mut code = 0;
                    check(GetExitCodeProcess(self.process.as_raw_handle(), &mut code))?;
                    Ok(ExitStatus::from_raw(code))
                }
                WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
                _ => Err(io::Error::last_os_error()),
            }
        }
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: the handles name this owned child, not a reusable PID.
        unsafe {
            if WaitForSingleObject(self.process.as_raw_handle(), 0) != WAIT_OBJECT_0 {
                TerminateProcess(self.process.as_raw_handle(), 1);
                WaitForSingleObject(self.process.as_raw_handle(), INFINITE);
            }
        }
    }
}

struct Attributes<'a> {
    storage: Vec<usize>,
    _values: std::marker::PhantomData<&'a ()>,
}
impl<'a> Attributes<'a> {
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: first call queries storage size; the second initializes the
        // aligned, owned allocation. Delete is only called after initialization.
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut bytes);
            if bytes == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
            check(InitializeProcThreadAttributeList(
                storage.as_mut_ptr().cast(),
                count,
                0,
                &mut bytes,
            ))?;
            Ok(Self {
                storage,
                _values: std::marker::PhantomData,
            })
        }
    }
    fn insert<T: ?Sized>(&mut self, key: u32, value: &'a T) -> io::Result<()> {
        // SAFETY: values remain borrowed until this list is dropped. The keys
        // and corresponding native layouts are selected only inside this module.
        unsafe {
            check(UpdateProcThreadAttribute(
                self.storage.as_mut_ptr().cast(),
                0,
                key as usize,
                std::ptr::from_ref(value).cast::<c_void>(),
                size_of_val(value),
                std::ptr::null_mut(),
                std::ptr::null(),
            ))
        }
    }
}
impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: initialized attribute storage is still owned here.
        unsafe {
            DeleteProcThreadAttributeList(self.storage.as_mut_ptr().cast());
        }
    }
}

fn command_line(arguments: &[OsString]) -> io::Result<Vec<u16>> {
    // Quote every argument using the Windows CRT backslash/quote rules.
    let mut command: Vec<u16> = "device.exe".encode_utf16().collect();
    for argument in arguments {
        command.extend([b' ' as u16, b'"' as u16]);
        let mut slashes = 0;
        for ch in argument.encode_wide() {
            if ch == 0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if ch == b'\\' as u16 {
                slashes += 1;
                continue;
            }
            command.extend(std::iter::repeat_n(
                b'\\' as u16,
                if ch == b'"' as u16 {
                    2 * slashes + 1
                } else {
                    slashes
                },
            ));
            slashes = 0;
            command.push(ch);
        }
        command.extend(std::iter::repeat_n(b'\\' as u16, 2 * slashes));
        command.push(b'"' as u16);
    }
    command.push(0);
    Ok(command)
}

impl AppContainer {
    /// Start the private executable with only the listed inherited handles.
    /// `stdio` is stdin/stdout/stderr; other resources are adopted once through
    /// [`inherited_resources`] by the executable's early entry point.
    pub fn spawn(
        self,
        arguments: &[OsString],
        stdio: [BorrowedHandle<'_>; 3],
        resources: &[BorrowedHandle<'_>],
        network: super::Network,
    ) -> io::Result<Child> {
        let inherited = stdio
            .into_iter()
            .chain(resources.iter().copied())
            .map(duplicate)
            .collect::<io::Result<Vec<_>>>()?;
        let handles: Vec<_> = inherited.iter().map(AsRawHandle::as_raw_handle).collect();
        let mut capability_sids = [[0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)]; 2];
        // Internet/private-network capabilities do not authorize host loopback.
        // Grant it on this token, without changing machine-wide exemptions.
        let loopback = if matches!(network, super::Network::Ip) {
            named_capability("networkLoopback")?
        } else {
            Vec::new()
        };
        let mut granted = Vec::new();
        if matches!(network, super::Network::Ip) {
            for (kind, sid) in [
                WinCapabilityInternetClientServerSid,
                WinCapabilityPrivateNetworkClientServerSid,
            ]
            .into_iter()
            .zip(&mut capability_sids)
            {
                let mut bytes = size_of_val(sid) as u32;
                // SAFETY: aligned buffers remain live through process creation.
                unsafe {
                    check(CreateWellKnownSid(
                        kind,
                        std::ptr::null_mut(),
                        sid.as_mut_ptr().cast(),
                        &mut bytes,
                    ))?;
                }
                granted.push(SID_AND_ATTRIBUTES {
                    Sid: sid.as_mut_ptr().cast(),
                    Attributes: SE_GROUP_ENABLED as u32,
                });
            }
            for sid in &loopback {
                granted.push(SID_AND_ATTRIBUTES {
                    Sid: sid.as_ptr().cast_mut().cast(),
                    Attributes: SE_GROUP_ENABLED as u32,
                });
            }
        }
        let capabilities = SECURITY_CAPABILITIES {
            AppContainerSid: self.sid.as_ptr().cast_mut().cast(),
            Capabilities: granted.as_mut_ptr(),
            CapabilityCount: granted.len() as u32,
            Reserved: 0,
        };
        // SAFETY: newly created job handle is uniquely owned; limits apply at
        // process creation so no child code can run before assignment.
        let job = unsafe {
            let raw = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(raw);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            limits.BasicLimitInformation.ActiveProcessLimit = 1;
            check(SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            ))?;
            job
        };
        let jobs = [job.as_raw_handle()];
        let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let mitigations: u64 = u64::from(
            PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE
                | PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE,
        ) | (1 << 12)
            | (1 << 32);
        let mut attributes = Attributes::new(5)?;
        attributes.insert(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
        attributes.insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles[..])?;
        attributes.insert(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.insert(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)?;
        attributes.insert(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigations)?;
        let executable = wide(self.executable.path().join("device.exe").as_os_str());
        let directory = wide(self.executable.path().as_os_str());
        let mut command = command_line(arguments)?;
        let mut environment = Vec::new();
        for key in [
            "LOCALAPPDATA",
            "SystemDrive",
            "SystemRoot",
            "TEMP",
            "TMP",
            "RUST_LOG",
        ] {
            if let Some(value) = std::env::var_os(key) {
                let mut entry = OsString::from(format!("{key}="));
                entry.push(value);
                environment.extend(wide(&entry));
            }
        }
        let values = handles[3..]
            .iter()
            .map(|handle| (*handle as usize).to_string())
            .collect::<Vec<_>>()
            .join(",");
        environment.extend(wide(OsStr::new(&format!(
            "CABASSOU_INHERITED_HANDLES={values}"
        ))));
        environment.push(0);
        // SAFETY: all native structures, strings, handles, and attribute values
        // remain owned throughout CreateProcess. Successful outputs are adopted.
        let process = unsafe {
            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = handles[0];
            startup.StartupInfo.hStdOutput = handles[1];
            startup.StartupInfo.hStdError = handles[2];
            startup.lpAttributeList = attributes.storage.as_mut_ptr().cast();
            let mut information = PROCESS_INFORMATION::default();
            check(CreateProcessW(
                executable.as_ptr(),
                command.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS,
                environment.as_ptr().cast(),
                directory.as_ptr(),
                &startup.StartupInfo,
                &mut information,
            ))?;
            drop(OwnedHandle::from_raw_handle(information.hThread));
            OwnedHandle::from_raw_handle(information.hProcess)
        };
        Ok(Child {
            process,
            _job: job,
            _container: self,
        })
    }
}

/// Adopt resources installed by [`AppContainer::spawn`], once per process.
/// Returns `None` in the ordinary, unsandboxed entry point.
///
/// # Safety
/// Call only at a dedicated executable's early entry, before any other code
/// adopts or closes these handles. The launcher must control the environment
/// and supplied handle list; merely checking a numeric handle is insufficient.
pub unsafe fn inherited_resources() -> io::Result<Option<Vec<OwnedHandle>>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static ADOPTED: AtomicBool = AtomicBool::new(false);
    let Some(value) = std::env::var_os("CABASSOU_INHERITED_HANDLES") else {
        return Ok(None);
    };
    if ADOPTED.swap(true, Ordering::AcqRel) {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let value = value.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let values = if value.is_empty() {
        Vec::new()
    } else {
        value
            .split(',')
            .map(|item| item.parse::<usize>().map_err(io::Error::other))
            .collect::<io::Result<Vec<_>>>()?
    };
    let mut unique = std::collections::HashSet::new();
    // SAFETY: only borrowing self's pseudo handle and adopting a newly opened token.
    unsafe {
        let mut token = std::ptr::null_mut();
        check(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        let token = OwnedHandle::from_raw_handle(token);
        let (mut contained, mut bytes) = (0u32, 0u32);
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenIsAppContainer,
            (&raw mut contained).cast(),
            size_of_val(&contained) as u32,
            &mut bytes,
        ))?;
        if contained == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        for value in &values {
            if *value == 0 || *value == usize::MAX || !unique.insert(*value) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mut flags = 0;
            check(GetHandleInformation(*value as *mut c_void, &mut flags))?;
            if flags & HANDLE_FLAG_INHERIT == 0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        // SAFETY: the caller supplies the ownership guarantee documented above.
        Ok(Some(
            values
                .into_iter()
                .map(|value| OwnedHandle::from_raw_handle(value as *mut c_void))
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::File, io::Read, os::windows::io::AsHandle, time::Duration};
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

    #[test]
    fn directory_child() {
        // SAFETY: this exact test is the dedicated child entry point. No other
        // fixture accesses or owns the inherited resources.
        let Some(mut resources) = (unsafe { inherited_resources() }).unwrap() else {
            return;
        };
        assert_eq!(resources.len(), 2);
        let mut opened = File::from(resources.pop().unwrap());
        let root = cap_std::fs::Dir::from_std_file(File::from(resources.pop().unwrap()));
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        let config: serde_json::Value = serde_json::from_str(&input).unwrap();
        let granted = config["granted"].as_bool().unwrap();
        let outside = config["outside"].as_str().unwrap();
        let mut contents = String::new();
        opened.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "retained file");
        assert_eq!(
            root.read_to_string("payload").is_ok(),
            granted,
            "relative file open"
        );
        assert_eq!(
            root.write("created", b"new file").is_ok(),
            granted,
            "relative file creation"
        );
        if granted {
            use std::os::windows::ffi::OsStringExt;
            for (label, flags) in [("DOS", VOLUME_NAME_DOS), ("NT", VOLUME_NAME_NT)] {
                let mut buffer = vec![0u16; 32768];
                let len = unsafe {
                    GetFinalPathNameByHandleW(
                        root.as_raw_handle(),
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                        flags,
                    )
                };
                if len == 0 {
                    eprintln!("{label} path query: {:?}", io::Error::last_os_error());
                    continue;
                }
                assert!((len as usize) < buffer.len());
                let path = OsString::from_wide(&buffer[..len as usize]);
                eprintln!("{label} path query: {path:?}");
                if flags == VOLUME_NAME_NT {
                    for prefix in [r"\\?\GLOBALROOT", r"\\.\GLOBALROOT"] {
                        let mut path = OsString::from(prefix);
                        path.push(OsString::from_wide(&buffer[..len as usize]));
                        let path = std::path::PathBuf::from(path);
                        eprintln!(
                            "enumeration {path:?}: {:?}",
                            std::fs::read_dir(&path).map(|entries| entries
                                .map(|e| e.map(|e| e.file_name()))
                                .collect::<io::Result<Vec<_>>>())
                        );
                        eprintln!(
                            "creation {path:?}: {:?}",
                            std::fs::create_dir(path.join("probe"))
                        );
                        eprintln!(
                            "remove {path:?}: {:?}",
                            std::fs::remove_dir(path.join("probe"))
                        );
                    }
                }
            }
            let entries = root.entries().expect("enumerate granted directory");
            assert_eq!(entries.collect::<io::Result<Vec<_>>>().unwrap().len(), 2);
            root.create_dir("child").expect("create granted directory");
            root.rename("created", &root, "renamed")
                .expect("rename within granted directory");
            root.remove_file("renamed").expect("remove granted file");
            root.remove_dir("child").expect("remove granted directory");
        }
        assert_eq!(
            File::open(outside).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        eprintln!(
            "AppContainer directory probe: grant={granted}, inherited file usable, outside refused"
        );
    }

    #[test]
    fn inherited_directory_requires_explicit_descendant_access() {
        let temp = tempfile::tempdir().unwrap();
        let root_path = temp.path().join("share");
        std::fs::create_dir(&root_path).unwrap();
        std::fs::write(root_path.join("payload"), b"retained file").unwrap();
        let outside = temp.path().join("outside");
        std::fs::write(&outside, b"outside").unwrap();
        for granted in [false, true] {
            let mut container = AppContainer::new(&std::env::current_exe().unwrap()).unwrap();
            if granted {
                container.allow_directory(&root_path, true).unwrap();
            }
            let root = cap_std::fs::Dir::open_ambient_dir(&root_path, cap_std::ambient_authority())
                .unwrap();
            let opened = File::open(root_path.join("payload")).unwrap();
            let mut config = tempfile::tempfile().unwrap();
            serde_json::to_writer(
                &mut config,
                &serde_json::json!({"granted":granted,"outside":outside}),
            )
            .unwrap();
            std::io::Seek::rewind(&mut config).unwrap();
            let stderr = std::io::stderr();
            let child = container
                .spawn(
                    &[
                        "windows::tests::directory_child".into(),
                        "--exact".into(),
                        "--nocapture".into(),
                    ],
                    [config.as_handle(), stderr.as_handle(), stderr.as_handle()],
                    &[root.as_handle(), opened.as_handle()],
                    super::super::Network::None,
                )
                .unwrap();
            assert!(
                child.wait(Duration::from_secs(15)).unwrap().success(),
                "grant={granted}"
            );
        }
    }
    fn has_sid(file: &File, sid: &[u32]) -> bool {
        // SAFETY: Windows owns the returned descriptor; ACEs are borrowed only
        // while that allocation is live, and the comparison SID is aligned.
        unsafe {
            let mut descriptor = std::ptr::null_mut();
            let mut acl = std::ptr::null_mut();
            assert_eq!(
                GetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut acl,
                    std::ptr::null_mut(),
                    &mut descriptor
                ),
                ERROR_SUCCESS
            );
            let found = !acl.is_null()
                && (0..(*acl).AceCount).any(|index| {
                    let mut ace = std::ptr::null_mut();
                    assert_ne!(GetAce(acl, index as u32, &mut ace), 0);
                    let header = &*ace.cast::<ACE_HEADER>();
                    header.AceType == ACCESS_ALLOWED_ACE_TYPE as u8
                        && EqualSid(
                            std::ptr::addr_of!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
                                .cast_mut()
                                .cast(),
                            sid.as_ptr().cast_mut().cast(),
                        ) != 0
                });
            LocalFree(descriptor.cast());
            found
        }
    }

    #[test]
    fn grant_cleanup_follows_open_directory() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("export");
        let moved = temp.path().join("moved");
        std::fs::create_dir(&original).unwrap();
        std::fs::write(original.join("payload"), b"data").unwrap();
        let mut container = AppContainer::new(&std::env::current_exe().unwrap()).unwrap();
        let sid = container.sid.clone();
        container.allow_directory(&original, true).unwrap();
        let root = container.grants.last().unwrap().try_clone().unwrap();
        assert!(has_sid(&root, &sid));
        assert!(has_sid(
            &File::open(original.join("payload")).unwrap(),
            &sid
        ));
        std::fs::rename(&original, &moved).unwrap();
        std::fs::create_dir(&original).unwrap();
        drop(container);
        assert!(!has_sid(&root, &sid));
        assert!(!has_sid(&File::open(moved.join("payload")).unwrap(), &sid));
        assert_eq!(std::fs::read(moved.join("payload")).unwrap(), b"data");
    }
    #[test]
    fn external_child() {
        let Some(resources) = (unsafe { inherited_resources() }).unwrap() else {
            return;
        };
        assert!(resources.is_empty());
        let addresses: Vec<std::net::SocketAddr> =
            serde_json::from_reader(std::io::stdin()).unwrap();
        for address in addresses {
            let result = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(5));
            eprintln!("confined blocking connect {address}: {result:?}");
            let result = mio::net::TcpStream::connect(address);
            eprintln!("confined mio connect {address}: {result:?}");
            if let Ok(stream) = result {
                let stream: std::net::TcpStream = stream.into();
                let mut stream = mio::net::TcpStream::from_std(stream);
                let mut poll = mio::Poll::new().unwrap();
                poll.registry()
                    .register(&mut stream, mio::Token(0), mio::Interest::WRITABLE)
                    .unwrap();
                let mut events = mio::Events::with_capacity(8);
                poll.poll(&mut events, Some(Duration::from_secs(6)))
                    .unwrap();
                eprintln!(
                    "confined mio events {address}: {events:?}, error={:?}, peer={:?}",
                    stream.take_error(),
                    stream.peer_addr()
                );
            }
        }
    }

    #[test]
    fn external_network_diagnostic() {
        let addresses: Vec<std::net::SocketAddr> = ["1.1.1.1:443", "1.0.0.1:443"]
            .into_iter()
            .map(|s| s.parse().unwrap())
            .collect();
        for address in &addresses {
            eprintln!(
                "host connect {address}: {:?}",
                std::net::TcpStream::connect_timeout(address, Duration::from_secs(5))
            );
        }
        let mut config = tempfile::tempfile().unwrap();
        serde_json::to_writer(&mut config, &addresses).unwrap();
        std::io::Seek::rewind(&mut config).unwrap();
        let stderr = std::io::stderr();
        let child = AppContainer::new(&std::env::current_exe().unwrap())
            .unwrap()
            .spawn(
                &[
                    "windows::tests::external_child".into(),
                    "--exact".into(),
                    "--nocapture".into(),
                ],
                [config.as_handle(), stderr.as_handle(), stderr.as_handle()],
                &[],
                super::super::Network::Ip,
            )
            .unwrap();
        assert!(child.wait(Duration::from_secs(30)).unwrap().success());
    }

    #[test]
    fn network_child() {
        let Some(resources) = (unsafe { inherited_resources() }).unwrap() else {
            return;
        };
        assert!(resources.is_empty());
        let (address, allowed): (std::net::SocketAddr, bool) =
            serde_json::from_reader(std::io::stdin()).unwrap();
        let connection = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2));
        if !allowed {
            assert!(connection.is_err(), "network policy allowed host loopback");
            return;
        }
        let mut stream = connection.unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        std::io::Write::write_all(&mut stream, b"network").unwrap();
        let mut response = [0; 7];
        stream.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"network");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        eprintln!("AppContainer listener bound port {port}");
        std::io::Write::write_all(&mut stream, &port.to_le_bytes()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            match listener.accept() {
                Ok((_, address)) => {
                    eprintln!("AppContainer accepted {address}");
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline, "inbound deadline");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("AppContainer accept: {error}"),
            }
        }
    }

    #[test]
    fn unix_socket_child_diagnostic() {
        let Some(resources) = (unsafe { inherited_resources() }).unwrap() else {
            return;
        };
        assert!(resources.is_empty());
        let paths: Vec<std::path::PathBuf> = serde_json::from_reader(std::io::stdin()).unwrap();
        for path in paths {
            let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
            let address = socket2::SockAddr::unix(&path).unwrap();
            let result = socket.connect_timeout(&address, Duration::from_millis(500));
            eprintln!("AF_UNIX {path:?}: {result:?}");
        }
    }

    #[test]
    fn unix_socket_access_diagnostic() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("probe.sock");
        let listener = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        listener.bind(&socket2::SockAddr::unix(&path).unwrap()).unwrap();
        listener.listen(32).unwrap();
        let canonical = root.path().canonicalize().unwrap().join("probe.sock");
        for direct in [&path, &canonical] {
            let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
            eprintln!("AF_UNIX ordinary {direct:?}: {:?}", socket.connect_timeout(&socket2::SockAddr::unix(direct).unwrap(), Duration::from_millis(500)));
        }
        for writable in [false, true] {
            for network in [super::super::Network::None, super::super::Network::Unix, super::super::Network::Ip] {
                let mut config = tempfile::tempfile().unwrap();
                serde_json::to_writer(&mut config, &[&path, &canonical]).unwrap();
                std::io::Seek::rewind(&mut config).unwrap();
                let mut container = AppContainer::new(&std::env::current_exe().unwrap()).unwrap();
                container.allow_directory(root.path(), writable).unwrap();
                let stderr = std::io::stderr();
                eprintln!("AF_UNIX policy writable={writable}, network={network:?}");
                let child = container.spawn(
                    &["windows::tests::unix_socket_child_diagnostic".into(), "--exact".into(), "--nocapture".into()],
                    [config.as_handle(), stderr.as_handle(), stderr.as_handle()], &[], network,
                ).unwrap();
                assert!(child.wait(Duration::from_secs(5)).unwrap().success());
            }
        }
    }

    #[test]
    #[ignore = "diagnostic: ordinary inbound listener is denied"]
    fn network_policy_controls_host_loopback() {
        use super::super::Network;
        for network in [Network::None, Network::Unix, Network::Ip] {
            loopback_policy(network);
        }
    }

    fn loopback_policy(network: super::super::Network) {
        let allowed = matches!(network, super::super::Network::Ip);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut config = tempfile::tempfile().unwrap();
        serde_json::to_writer(&mut config, &(listener.local_addr().unwrap(), allowed)).unwrap();
        std::io::Seek::rewind(&mut config).unwrap();
        let container = AppContainer::new(&std::env::current_exe().unwrap()).unwrap();
        let stderr = std::io::stderr();
        let child = container
            .spawn(
                &[
                    "windows::tests::network_child".into(),
                    "--exact".into(),
                    "--nocapture".into(),
                ],
                [config.as_handle(), stderr.as_handle(), stderr.as_handle()],
                &[],
                network,
            )
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut accepted = false;
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut bytes = [0; 7];
                    stream.read_exact(&mut bytes).unwrap();
                    std::io::Write::write_all(&mut stream, &bytes).unwrap();
                    let mut port = [0; 2];
                    stream.read_exact(&mut port).unwrap();
                    let address =
                        std::net::SocketAddr::from(([127, 0, 0, 1], u16::from_le_bytes(port)));
                    let inbound =
                        std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2));
                    eprintln!("AppContainer inbound connection: {inbound:?}");
                    accepted = true;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("host accept: {error}"),
            }
            if child.wait(Duration::from_millis(10)).is_ok() {
                break;
            }
        }
        let status = child.wait(Duration::from_secs(3)).unwrap();
        assert!(
            accepted == allowed && status.success(),
            "host loopback: policy={network:?}, accepted={accepted}, child={status}"
        );
    }
    #[test]
    fn imported_listener_child() {
        use std::os::windows::io::FromRawSocket;
        use windows_sys::Win32::Networking::WinSock::*;
        let Some(resources) = (unsafe { inherited_resources() }).unwrap() else {
            return;
        };
        assert!(resources.is_empty());
        let mut info = vec![0usize; size_of::<WSAPROTOCOL_INFOW>().div_ceil(size_of::<usize>())];
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(
                info.as_mut_ptr().cast::<u8>(),
                size_of::<WSAPROTOCOL_INFOW>(),
            )
        };
        std::io::stdin().read_exact(bytes).unwrap();
        unsafe {
            let mut data = WSADATA::default();
            assert_eq!(WSAStartup(0x0202, &mut data), 0);
            let socket = WSASocketW(
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                info.as_ptr().cast(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            );
            assert_ne!(
                socket,
                INVALID_SOCKET,
                "import socket: {}",
                WSAGetLastError()
            );
            let listener = std::net::TcpListener::from_raw_socket(socket as _);
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        std::io::Write::write_all(&mut stream, b"accepted").unwrap();
                        eprintln!("AppContainer imported listener accepted host connection");
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "imported inbound deadline"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("imported listener accept: {error}"),
                }
            }
            drop(listener);
            WSACleanup();
        }
    }

    #[test]
    fn listener_acquired_before_confinement() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::*;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (read, mut write) = std::io::pipe().unwrap();
        let container = AppContainer::new(&std::env::current_exe().unwrap()).unwrap();
        let stderr = std::io::stderr();
        let child = container
            .spawn(
                &[
                    "windows::tests::imported_listener_child".into(),
                    "--exact".into(),
                    "--nocapture".into(),
                ],
                [read.as_handle(), stderr.as_handle(), stderr.as_handle()],
                &[],
                super::super::Network::Ip,
            )
            .unwrap();
        drop(read);
        let mut info = vec![0usize; size_of::<WSAPROTOCOL_INFOW>().div_ceil(size_of::<usize>())];
        unsafe {
            assert_eq!(
                WSADuplicateSocketW(
                    listener.as_raw_socket() as _,
                    GetProcessId(child.process.as_raw_handle()),
                    info.as_mut_ptr().cast()
                ),
                0,
                "duplicate socket: {}",
                WSAGetLastError()
            );
            let bytes = std::slice::from_raw_parts(
                info.as_ptr().cast::<u8>(),
                size_of::<WSAPROTOCOL_INFOW>(),
            );
            std::io::Write::write_all(&mut write, bytes).unwrap();
        }
        drop((listener, write));
        let mut stream =
            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = [0; 8];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"accepted");
        assert!(child.wait(Duration::from_secs(2)).unwrap().success());
    }
}
