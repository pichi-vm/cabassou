// SPDX-License-Identifier: Apache-2.0
use cabassou_console::{
    NamedPort,
    pipe::{Direction, PipeEnd},
};
use std::{
    collections::HashSet,
    fs::File,
    io,
    path::{Path, PathBuf},
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    name: String,
    rx: Option<PathBuf>,
    tx: Option<PathBuf>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Port {
    name: String,
    rx: bool,
    tx: bool,
}

pub(super) fn acquire(path: Option<&Path>, files: &mut Vec<File>) -> io::Result<Vec<Port>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let specs: Vec<Spec> = serde_json::from_reader(File::open(path)?)?;
    let mut names = HashSet::new();
    if specs.len() > (u16::MAX as usize - 4) / 2 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for spec in &specs {
        if spec.name.is_empty() || spec.name.contains('\0') || !names.insert(&spec.name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "console port names must be nonempty and unique",
            ));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    specs
        .into_iter()
        .map(|spec| {
            if let Some(path) = &spec.rx {
                files.push(File::open(parent.join(path))?);
            }
            if let Some(path) = &spec.tx {
                files.push(File::options().write(true).open(parent.join(path))?);
            }
            Ok(Port {
                name: spec.name,
                rx: spec.rx.is_some(),
                tx: spec.tx.is_some(),
            })
        })
        .collect()
}

pub(super) fn construct(
    ports: Vec<Port>,
    files: &mut impl Iterator<Item = File>,
) -> io::Result<Vec<NamedPort>> {
    ports
        .into_iter()
        .map(|port| {
            let mut take = |present: bool, direction| {
                present
                    .then(|| {
                        PipeEnd::nonblocking(
                            &port.name,
                            direction,
                            files.next().ok_or(io::ErrorKind::InvalidInput)?,
                        )
                    })
                    .transpose()
            };
            Ok(NamedPort::new(
                port.name.clone(),
                take(port.rx, Direction::Rx)?,
                take(port.tx, Direction::Tx)?,
            ))
        })
        .collect()
}
