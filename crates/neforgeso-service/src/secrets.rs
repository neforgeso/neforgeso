// SPDX-License-Identifier: AGPL-3.0-or-later
//! Where the keys of the own catalogues are kept: each under the id of the key, so that a new one never replaces the one
//! before.

use std::{fs, io::Write, path::PathBuf};

use kernoid_core::Sha256Hash;
use kernoid_crypt::{keystore, pq::HybridKeys};
use kernoid_runtime::{
    bail,
    error::{Context, Result},
};
use neforgeso_core::DOMAIN;

const SERVICE: &str = "neforgeso";

/// A place for keys.
#[derive(Debug, Clone)]
pub enum Secrets {
    /// The key store of the system.
    System,
    /// Files in a folder only the owner can read: for a server without a key store, and for trying things out.
    Folder(PathBuf),
}

impl Secrets {
    pub(crate) fn get(&self, key: &Sha256Hash) -> Result<Option<HybridKeys>> {
        let seed = match self {
            Secrets::System => keystore::get(SERVICE, &key.to_string())
                .context("the key cannot be read (without a key store, --keys names a folder for it)")?,
            Secrets::Folder(folder) => match fs::read(folder.join(key.hex())) {
                Ok(seed) => Some(seed),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e).context(format!("the key in {} cannot be read", folder.display())),
            },
        };
        let Some(seed) = seed else { return Ok(None) };
        let Ok(seed) = <[u8; 32]>::try_from(seed) else { bail!("what is kept as the key {key} is no key") };
        let keys = HybridKeys::from_seed(DOMAIN, seed);
        if keys.verifying().id() != *key {
            bail!("what is kept as the key {key} is another key");
        }
        Ok(Some(keys))
    }

    pub(crate) fn set(&self, keys: &HybridKeys) -> Result<()> {
        let id = keys.verifying().id();
        match self {
            Secrets::System => keystore::set(SERVICE, &id.to_string(), &keys.seed())
                .context("the key cannot be kept (without a key store, --keys names a folder for it)"),
            Secrets::Folder(folder) => {
                let write = || {
                    let mut builder = fs::DirBuilder::new();
                    builder.recursive(true);
                    #[cfg(unix)]
                    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
                    builder.create(folder)?;
                    let mut options = fs::OpenOptions::new();
                    options.write(true).create_new(true);
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                    let mut file = options.open(folder.join(id.hex()))?;
                    file.write_all(&keys.seed())?;
                    file.sync_all()
                };
                write().context(format!("the key cannot be written to {}", folder.display()))
            }
        }
    }
}
