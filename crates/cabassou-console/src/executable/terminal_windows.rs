// SPDX-License-Identifier: Apache-2.0
//! Adapt the supervisor's terminal to an owned pipe for the confined backend.
#![allow(unsafe_code)]
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    os::windows::io::{AsRawHandle, OwnedHandle},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};
use windows_sys::Win32::System::{Console::*, IO::CancelSynchronousIo};

struct Mode {
    file: File,
    original: u32,
}
impl Drop for Mode {
    fn drop(&mut self) {
        // SAFETY: the console handle is retained until its mode is restored.
        unsafe {
            SetConsoleMode(self.file.as_raw_handle(), self.original);
        }
    }
}

pub struct Terminal {
    pump: Pump,
    _mode: Mode,
}
impl Terminal {
    pub fn acquire(file: File) -> io::Result<(File, Option<Self>)> {
        if !file.is_terminal() {
            return Ok((file, None));
        }
        let mut original = 0;
        // SAFETY: a retained console input handle and valid output pointer.
        if unsafe { GetConsoleMode(file.as_raw_handle(), &mut original) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mode = Mode {
            file: file.try_clone()?,
            original,
        };
        let raw = (original | ENABLE_EXTENDED_FLAGS | ENABLE_VIRTUAL_TERMINAL_INPUT)
            & !(ENABLE_ECHO_INPUT
                | ENABLE_LINE_INPUT
                | ENABLE_PROCESSED_INPUT
                | ENABLE_QUICK_EDIT_MODE);
        // SAFETY: the guard restores this console's original mode on failure too.
        if unsafe { SetConsoleMode(file.as_raw_handle(), raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let (read, write) = io::pipe()?;
        let pump = Pump::start(file, write)?;
        Ok((
            File::from(OwnedHandle::from(read)),
            Some(Self { pump, _mode: mode }),
        ))
    }
}

struct Pump {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl Pump {
    fn start(mut input: File, mut output: io::PipeWriter) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new()
            .name("terminal-input".into())
            .spawn(move || {
                let mut bytes = [0; 1024];
                while !stopped.load(Ordering::Acquire) {
                    let count = match input.read(&mut bytes) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if stopped.load(Ordering::Acquire) || output.write_all(&bytes[..count]).is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            while !thread.is_finished() {
                // SAFETY: the retained JoinHandle owns this thread. Retry closes
                // the race where cancellation precedes its final blocking I/O.
                unsafe {
                    CancelSynchronousIo(thread.as_raw_handle());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let _ = thread.join();
        }
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        // Pump is the first field: its join completes before Mode restores input.
        self.pump.stop.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_pump_retires_with_input_open_and_no_data() {
        let (input, _producer) = io::pipe().unwrap();
        let (_consumer, output) = io::pipe().unwrap();
        let pump = Pump::start(File::from(OwnedHandle::from(input)), output).unwrap();
        let start = std::time::Instant::now();
        drop(pump);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
