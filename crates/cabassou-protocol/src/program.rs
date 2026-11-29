// SPDX-License-Identifier: Apache-2.0

//! Startup shared by standalone device executables, outside the vhost-user
//! wire protocol. The executable supplies its configuration, resources and
//! sandbox policy; the reusable backend never acquires ambient resources.

use cabassou_sandbox::Policy;
use cabassou_virtio::lifecycle::Backend;
#[cfg(windows)]
use serde::{Serialize, de::DeserializeOwned};
#[cfg(windows)]
use std::fs::File;
use std::{io, path::Path};

/// Resources acquired by the executable before entering its sandbox.
#[derive(Debug)]
pub struct Prepared<R> {
    pub resources: R,
    pub policy: Policy,
}

/// Run one standalone backend. On Unix, `endpoint` is a socket pathname. On
/// Windows it is a new rendezvous file containing the contained ALPC address.
/// The Windows supervisor retains the AppContainer grants until the child exits.
///
/// `prepare` runs with the caller's authority. `construct` runs only after
/// confinement, receiving the prepared files and configuration by ownership.
///
/// # Safety
/// Call at the dedicated binary's single-threaded entry point, before adopting
/// inherited handles. The launcher must control the environment and resource
/// handle list. The frontend must satisfy [`crate::Server::serve`]'s shared
/// memory contract.
/// On Linux, `prepare` must remain single-threaded through restriction. On
/// macOS it may start trusted native resource callbacks; Seatbelt subsequently
/// restricts the entire process before `construct` starts device workers.
#[cfg(unix)]
#[allow(unsafe_code)]
pub unsafe fn run<R, B>(
    endpoint: &Path,
    prepare: impl FnOnce() -> io::Result<Prepared<R>>,
    construct: impl FnOnce(R) -> io::Result<B>,
) -> io::Result<()>
where
    B: Backend,
{
    let Prepared { resources, policy } = prepare()?;
    let channel = crate::unix::listen_once(endpoint)?;
    // SAFETY: forwarded dedicated-entry contract.
    let _restricted = unsafe { policy.restrict()? };
    let backend = construct(resources)?;
    // SAFETY: forwarded shared-memory contract.
    unsafe { crate::Server::new(backend).serve(channel) }
}

/// Run one backend in an AppContainer. Prepared resources consist of serializable
/// configuration and owned files transferred to the contained process.
///
/// # Safety
/// Call once at the dedicated executable entry point. The launcher controls the
/// environment and inherited handles, and the frontend satisfies
/// [`crate::Server::serve`]'s shared-memory contract.
#[cfg(windows)]
#[allow(unsafe_code)]
pub unsafe fn run<C, B>(
    endpoint: &Path,
    prepare: impl FnOnce() -> io::Result<Prepared<(C, Vec<File>)>>,
    construct: impl FnOnce((C, Vec<File>)) -> io::Result<B>,
) -> io::Result<()>
where
    C: Serialize + DeserializeOwned,
    B: Backend,
{
    // SAFETY: forwarded dedicated-entry and shared-memory contracts.
    unsafe { run_with_transfer(endpoint, prepare, |config, _child| Ok(config), construct) }
}

/// Prepare target-specific native resources while the confined child is still
/// suspended. Only the serialized configuration and inherited files are visible
/// to `construct`; acquisition objects remain in the supervisor.
///
/// # Safety
/// The dedicated-entry and shared-memory requirements of [`run`] apply.
#[cfg(windows)]
#[allow(unsafe_code)]
pub unsafe fn run_with_transfer<R, C, B>(
    endpoint: &Path,
    prepare: impl FnOnce() -> io::Result<Prepared<(R, Vec<File>)>>,
    transfer: impl FnOnce(
        R,
        &cabassou_sandbox::windows::Child<cabassou_sandbox::windows::Suspended>,
    ) -> io::Result<C>,
    construct: impl FnOnce((C, Vec<File>)) -> io::Result<B>,
) -> io::Result<()>
where
    C: Serialize + DeserializeOwned,
    B: Backend,
{
    // SAFETY: forwarded dedicated-entry and shared-memory contracts.
    unsafe { windows::run(endpoint, prepare, transfer, construct) }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use cabassou_sandbox::windows::{AppContainer, Child, Suspended, inherited_resources};
    use std::{
        io::{Seek, Write},
        os::windows::io::{AsHandle, BorrowedHandle},
        time::Duration,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[derive(serde::Serialize, serde::Deserialize)]
    struct Bootstrap<C> {
        config: C,
        frontend: Vec<u8>,
    }

    #[allow(unsafe_code)]
    pub(super) unsafe fn run<R, C, B>(
        endpoint: &Path,
        prepare: impl FnOnce() -> io::Result<Prepared<(R, Vec<File>)>>,
        transfer: impl FnOnce(R, &Child<Suspended>) -> io::Result<C>,
        construct: impl FnOnce((C, Vec<File>)) -> io::Result<B>,
    ) -> io::Result<()>
    where
        C: Serialize + DeserializeOwned,
        B: Backend,
    {
        // SAFETY: called once at the binary's dedicated entry point.
        if let Some(handles) = unsafe { inherited_resources()? } {
            let mut files = handles.into_iter().map(File::from);
            let mut ready = files.next().ok_or(io::ErrorKind::InvalidInput)?;
            let bootstrap: Bootstrap<C> = serde_json::from_reader(std::io::stdin())?;
            let listener = crate::alpc::Listener::bind(bootstrap.frontend)?;
            serde_json::to_writer(&mut ready, &listener.address().endpoint)?;
            ready.flush()?;
            drop(ready);
            let backend = construct((bootstrap.config, files.collect()))?;
            let channel = listener.accept()?;
            // SAFETY: the executable forwards the frontend's RAM contract.
            return unsafe { crate::Server::new(backend).serve(channel) };
        }

        let Prepared {
            resources: (config, files),
            policy,
        } = prepare()?;
        let mut container = AppContainer::new(&std::env::current_exe()?)?;
        let network = container.apply(policy)?;
        // SAFETY: borrow the current-process pseudo handle only for token query.
        let frontend =
            unsafe { crate::alpc::identity(BorrowedHandle::borrow_raw(GetCurrentProcess()))? };
        let mut bootstrap = tempfile::tempfile()?;
        let ready = File::create_new(endpoint)?;
        struct Rendezvous<'a>(&'a Path);
        impl Drop for Rendezvous<'_> {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(self.0);
            }
        }
        let _rendezvous = Rendezvous(endpoint);
        let handles = std::iter::once(ready.as_handle())
            .chain(files.iter().map(AsHandle::as_handle))
            .collect::<Vec<_>>();
        let child = container.spawn_suspended(
            &std::env::args_os().skip(1).collect::<Vec<_>>(),
            [
                bootstrap.as_handle(),
                std::io::stdout().as_handle(),
                std::io::stderr().as_handle(),
            ],
            &handles,
            network,
        )?;
        let config = transfer(config, &child)?;
        serde_json::to_writer(&mut bootstrap, &Bootstrap { config, frontend })?;
        bootstrap.rewind()?;
        let child = child.resume()?;
        drop((ready, files, bootstrap));
        loop {
            match child.wait(Duration::from_secs(60)) {
                Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                result => {
                    return if result?.success() {
                        Ok(())
                    } else {
                        Err(io::Error::other("contained device failed"))
                    };
                }
            }
        }
    }
}

#[cfg(all(test, windows))]
#[allow(unsafe_code)]
mod tests {
    use crate as cabassou_protocol;
    use cabassou_sandbox::windows::{AppContainer, inherited_resources};
    use std::{
        fs::File,
        io::Read,
        os::windows::io::{AsHandle, BorrowedHandle},
        time::Duration,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    #[test]
    fn alpc_child() {
        use std::io::Write;
        // SAFETY: this exact test is the dedicated contained child entry.
        let Some(mut resources) = (unsafe { inherited_resources() }).unwrap() else {
            return;
        };
        let user: Vec<u8> = serde_json::from_reader(std::io::stdin()).unwrap();
        let listener = cabassou_protocol::alpc::Listener::bind(user).unwrap();
        let mut ready = File::from(resources.pop().unwrap());
        writeln!(ready, "{}", listener.address().endpoint).unwrap();
        drop(ready);
        let channel = listener.accept_timeout(Duration::from_secs(10)).unwrap();
        let mut message = channel.receive().unwrap();
        let mut payload = String::new();
        File::from(message.resources.pop().unwrap())
            .read_to_string(&mut payload)
            .unwrap();
        assert_eq!(payload, "transferred file");
        channel.send(b"contained", &[]).unwrap();
        // Keep the session alive until the frontend has consumed the reply.
        assert_eq!(channel.receive().unwrap().bytes, b"retire");
    }

    #[test]
    fn contained_alpc_listener_accepts_frontend() {
        use std::io::BufRead;
        // SAFETY: borrow the current-process pseudo handle only for token query.
        let user = unsafe {
            cabassou_protocol::alpc::identity(BorrowedHandle::borrow_raw(GetCurrentProcess()))
        }
        .unwrap();
        let mut config = tempfile::tempfile().unwrap();
        serde_json::to_writer(&mut config, &user).unwrap();
        std::io::Seek::rewind(&mut config).unwrap();
        let (read, write) = std::io::pipe().unwrap();
        let container = AppContainer::new(&std::env::current_exe().unwrap()).unwrap();
        let stderr = std::io::stderr();
        let child = container
            .spawn(
                &[
                    "program::tests::alpc_child".into(),
                    "--exact".into(),
                    "--nocapture".into(),
                ],
                [config.as_handle(), stderr.as_handle(), stderr.as_handle()],
                &[write.as_handle()],
                cabassou_sandbox::Network::None,
            )
            .unwrap();
        drop(write);
        std::thread::scope(|scope| {
            // Retire the child even if endpoint publication or ALPC stalls.
            let reaper = scope.spawn(move || {
                let result = child.wait(Duration::from_secs(15));
                drop(child);
                result
            });
            let mut endpoint = String::new();
            std::io::BufReader::new(read)
                .read_line(&mut endpoint)
                .unwrap();
            assert!(!endpoint.is_empty(), "contained listener did not start");
            let channel = cabassou_protocol::alpc::Connection::connect_at(
                &cabassou_protocol::alpc::Address {
                    endpoint: endpoint.trim().into(),
                },
            )
            .unwrap();
            let mut payload = tempfile::tempfile().unwrap();
            std::io::Write::write_all(&mut payload, b"transferred file").unwrap();
            std::io::Seek::rewind(&mut payload).unwrap();
            channel.send(b"file", &[payload.as_handle()]).unwrap();
            assert_eq!(channel.receive().unwrap().bytes, b"contained");
            channel.send(b"retire", &[]).unwrap();
            assert!(reaper.join().unwrap().unwrap().success());
        });
    }
}
