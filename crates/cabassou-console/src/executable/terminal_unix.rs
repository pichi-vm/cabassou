// SPDX-License-Identifier: Apache-2.0
//! The executable owns terminal mode for the duration of its backend session.
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::termios::{SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr},
};
use std::{
    fs::File,
    io::{self, IsTerminal},
};

pub struct Terminal {
    file: File,
    original: Termios,
    flags: OFlag,
}
impl Terminal {
    pub fn acquire(file: &File) -> io::Result<Option<Self>> {
        if !file.is_terminal() {
            return Ok(None);
        }
        let file = file.try_clone()?;
        let original = tcgetattr(&file)?;
        let flags = OFlag::from_bits_truncate(fcntl(&file, FcntlArg::F_GETFL)?);
        let mut raw = original.clone();
        cfmakeraw(&mut raw);
        tcsetattr(&file, SetArg::TCSANOW, &raw)?;
        Ok(Some(Self {
            file,
            original,
            flags,
        }))
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.file, SetArg::TCSANOW, &self.original);
        // Input polling changes the shared open description's O_NONBLOCK bit.
        let _ = fcntl(&self.file, FcntlArg::F_SETFL(self.flags));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_session_restores_modes_and_polling_flags() {
        let pair = nix::pty::openpty(None, None).unwrap();
        let file = File::from(pair.slave);
        let original = tcgetattr(&file).unwrap();
        let flags = fcntl(&file, FcntlArg::F_GETFL).unwrap();
        let guard = Terminal::acquire(&file).unwrap().unwrap();
        let _input = crate::host_io::Input::new(file.try_clone().unwrap()).unwrap();
        assert!(
            !tcgetattr(&file)
                .unwrap()
                .local_flags
                .contains(nix::sys::termios::LocalFlags::ICANON)
        );
        assert_ne!(
            fcntl(&file, FcntlArg::F_GETFL).unwrap() & OFlag::O_NONBLOCK.bits(),
            0
        );
        drop(guard);
        let restored = tcgetattr(&file).unwrap();
        assert_eq!(restored.input_flags, original.input_flags);
        assert_eq!(restored.output_flags, original.output_flags);
        assert_eq!(restored.control_flags, original.control_flags);
        assert_eq!(restored.control_chars, original.control_chars);
        // Darwin marks input for reprocessing when canonical mode is restored.
        let pending = nix::sys::termios::LocalFlags::PENDIN;
        assert_eq!(
            restored.local_flags & !pending,
            original.local_flags & !pending
        );
        assert_eq!(fcntl(&file, FcntlArg::F_GETFL).unwrap(), flags);
    }
}
