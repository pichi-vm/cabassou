// SPDX-License-Identifier: Apache-2.0
//! Input retained by the device owner, without a detached reader thread.
use std::{
    fmt,
    io::{self, Read},
    sync::Mutex,
};

pub(super) struct Input(Mutex<Box<dyn Read + Send>>);
impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Input").finish_non_exhaustive()
    }
}
impl Input {
    pub(super) fn new(reader: impl Read + Send + 'static) -> Self {
        Self(Mutex::new(Box::new(reader)))
    }
    pub(super) fn closed() -> Self {
        Self::new(io::empty())
    }
    pub(super) fn next(&self) -> io::Result<Option<Vec<u8>>> {
        let mut bytes = vec![0; 8192];
        match self
            .0
            .lock()
            .map_err(|_| io::Error::other("console input lock poisoned"))?
            .read(&mut bytes)
        {
            Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                bytes.truncate(count);
                Ok(Some(bytes))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}
