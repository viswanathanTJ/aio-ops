// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The unlock key (UK) as a systemd credential, the same way `install_m3` in
//! `deploy/install.sh` makes it:
//! - `/etc/credstore.encrypted/aio-ops-vault`, written by
//!   `systemd-creds encrypt` (TPM2 and host key when a TPM2 is present, else
//!   the host key);
//! - else 32 random bytes in `/etc/credstore/aio-ops-vault`.
//!
//! Both are root:root 0400 in a 0700 directory. The server unit loads it
//! through the drop-in `30-m3-vault.conf` (`LoadCredentialEncrypted=` with no
//! path searches the encrypted store); the plain store also needs
//! `31-m3-vault-plain.conf`, because `LoadCredentialEncrypted=` alone refuses
//! an unencrypted file. That drop-in only adds a `LoadCredential=` line: it
//! never resets `LoadCredentialEncrypted=`, which would drop credentials
//! other drop-ins add (probed on systemd 252 and 255).
//!
//! A path counts as an existing credential when anything is there, a
//! dangling symlink included (`install_m3` uses the same rule: `-e || -L`):
//! nothing is ever written over it.
//!
//! Key bytes only pass through [`Key32`] and zeroized buffers, and through
//! pipes to and from `systemd-creds`; no error or message carries them.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use aio_ops_core::Config;
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::unlock::{CREDENTIAL_NAME, load_unlock_key};
use anyhow::{Context, bail};
use zeroize::Zeroizing;

/// The drop-in every install ships; byte-identical to the `install_m3` heredoc
/// and to `deploy/systemd/aio-ops-server.service.d/30-m3-vault.conf`.
pub const DROPIN: &str =
    include_str!("../../../../deploy/systemd/aio-ops-server.service.d/30-m3-vault.conf");
/// File name of [`DROPIN`].
pub const DROPIN_NAME: &str = "30-m3-vault.conf";
/// The extra drop-in for a plain (unencrypted) credential; byte-identical to
/// the one `install_m3` writes.
pub const PLAIN_DROPIN: &str = "[Service]\n\
# The vault unlock key is stored unencrypted in /etc/credstore.\n\
LoadCredential=aio-ops-vault:/etc/credstore/aio-ops-vault\n";
/// File name of [`PLAIN_DROPIN`].
pub const PLAIN_DROPIN_NAME: &str = "31-m3-vault-plain.conf";
/// The server unit.
pub const SERVER_UNIT: &str = "aio-ops-server.service";

/// How the credential is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Encrypted by `systemd-creds`.
    Encrypted,
    /// 32 raw bytes.
    Plain,
}

/// Where the credential stores and the server's drop-in directory are.
#[derive(Clone, Debug)]
pub struct Paths {
    pub encrypted_dir: PathBuf,
    pub plain_dir: PathBuf,
    pub dropin_dir: PathBuf,
}

impl Paths {
    /// The real locations.
    #[must_use]
    pub fn system() -> Self {
        Self {
            encrypted_dir: PathBuf::from("/etc/credstore.encrypted"),
            plain_dir: PathBuf::from("/etc/credstore"),
            dropin_dir: PathBuf::from("/etc/systemd/system/aio-ops-server.service.d"),
        }
    }

    fn dir(&self, kind: Kind) -> &Path {
        match kind {
            Kind::Encrypted => &self.encrypted_dir,
            Kind::Plain => &self.plain_dir,
        }
    }
}

/// An unlock key credential on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub kind: Kind,
    pub path: PathBuf,
}

impl Credential {
    /// How the key is stored, for messages.
    #[must_use]
    pub fn describe(&self) -> &'static str {
        match self.kind {
            Kind::Encrypted => "encrypted by systemd-creds",
            Kind::Plain => "unencrypted: systemd-creds could not encrypt it",
        }
    }
}

/// The existing credential; the encrypted store wins when both exist (the
/// server unit loads that one).
#[must_use]
pub fn existing(p: &Paths) -> Option<Credential> {
    [Kind::Encrypted, Kind::Plain].into_iter().find_map(|kind| {
        let path = p.dir(kind).join(CREDENTIAL_NAME);
        path.symlink_metadata()
            .is_ok()
            .then_some(Credential { kind, path })
    })
}

/// Writes `key` as a new credential: encrypted when `systemd-creds` can,
/// else plain.
///
/// # Errors
/// When neither store can be written.
pub fn create(p: &Paths, key: &Key32) -> anyhow::Result<Credential> {
    for kind in [Kind::Encrypted, Kind::Plain] {
        let path = p.dir(kind).join(CREDENTIAL_NAME);
        match write_at(kind, &path, key) {
            Ok(()) => return Ok(Credential { kind, path }),
            Err(e) if kind == Kind::Encrypted => {
                tracing::debug!(error = %format!("{e:#}"), "systemd-creds encrypt failed; storing the key unencrypted");
                // Leaves no empty encrypted store behind (as install_m3).
                let _ = std::fs::remove_dir(&p.encrypted_dir);
            }
            Err(e) => return Err(e),
        }
    }
    bail!("cannot store the unlock key")
}

/// Where a rotation stages the new key: `.aio-ops-vault.new` next to `cred`.
#[must_use]
pub fn staged_path(cred: &Credential) -> PathBuf {
    cred.path.with_file_name(format!(".{CREDENTIAL_NAME}.new"))
}

/// The staged key of an earlier rotation, if one was left behind.
#[must_use]
pub fn leftover_stage(cred: &Credential) -> Option<Credential> {
    let path = staged_path(cred);
    path.symlink_metadata().is_ok().then_some(Credential {
        kind: cred.kind,
        path,
    })
}

/// Writes `key` next to `cred` in the same store ([`staged_path`]). Refuses
/// when a staged key is already there: it may be the only key that opens the
/// vault. Call it with [`lock_store`] held.
///
/// # Errors
/// When a staged key exists or the file cannot be written.
pub fn stage(cred: &Credential, key: &Key32) -> anyhow::Result<Credential> {
    let path = staged_path(cred);
    anyhow::ensure!(
        path.symlink_metadata().is_err(),
        "{} already exists; it is never overwritten",
        path.display()
    );
    write_at(cred.kind, &path, key)?;
    Ok(Credential {
        kind: cred.kind,
        path,
    })
}

/// Moves a staged key over the credential, then syncs the directory.
///
/// # Errors
/// When the rename or the sync fails.
pub fn promote(staged: &Credential, cred: &Credential) -> anyhow::Result<()> {
    std::fs::rename(&staged.path, &cred.path).with_context(|| {
        format!(
            "cannot move {} to {}",
            staged.path.display(),
            cred.path.display()
        )
    })?;
    sync_dir(&cred.path)
}

/// Deletes a staged key, then syncs the directory.
///
/// # Errors
/// When the file cannot be removed.
pub fn discard(staged: &Credential) -> anyhow::Result<()> {
    std::fs::remove_file(&staged.path)
        .with_context(|| format!("cannot remove {}", staged.path.display()))?;
    sync_dir(&staged.path)
}

/// `fsync` of the directory holding `path`, so a rename or removal survives
/// a crash.
fn sync_dir(path: &Path) -> anyhow::Result<()> {
    let dir = path.parent().context("path has no directory")?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("cannot sync {}", dir.display()))
}

/// An exclusive lock on the credential's store directory, held until the
/// returned file is dropped. Two rotations never run at once.
///
/// # Errors
/// When the directory cannot be opened or locked.
pub fn lock_store(cred: &Credential) -> anyhow::Result<File> {
    let dir = cred
        .path
        .parent()
        .context("credential path has no directory")?;
    let f = File::open(dir).with_context(|| format!("cannot open {}", dir.display()))?;
    f.lock()
        .with_context(|| format!("cannot lock {}", dir.display()))?;
    Ok(f)
}

/// Writes `key` to `path` atomically (a temporary file, then a rename), root
/// 0400, in a directory created 0700.
fn write_at(kind: Kind, path: &Path, key: &Key32) -> anyhow::Result<()> {
    let dir = path.parent().context("credential path has no directory")?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))?;
    // An existing directory is narrowed to 0700 too.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot set the mode of {}", dir.display()))?;
    let tmp = dir.join(format!(".{CREDENTIAL_NAME}.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        match kind {
            Kind::Plain => file.write_all(key.expose())?,
            Kind::Encrypted => encrypt_into(key, file.try_clone()?)?,
        }
        file.sync_all()?;
        anyhow::ensure!(file.metadata()?.len() > 0, "the credential came out empty");
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o400))?;
        std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
        sync_dir(path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// True when `systemd-creds` sees a usable TPM2.
fn has_tpm2() -> bool {
    Command::new("systemd-creds")
        .arg("has-tpm2")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// `systemd-creds encrypt` with the key on its standard input and `out` as
/// its standard output.
fn encrypt_into(key: &Key32, out: File) -> anyhow::Result<()> {
    let with_key = if has_tpm2() { "auto" } else { "host" };
    let mut child = Command::new("systemd-creds")
        .args([
            "encrypt",
            &format!("--name={CREDENTIAL_NAME}"),
            &format!("--with-key={with_key}"),
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(out)
        .stderr(Stdio::null())
        .spawn()
        .context("cannot run systemd-creds")?;
    let fed = child
        .stdin
        .take()
        .context("no pipe to systemd-creds")?
        .write_all(key.expose());
    let status = child.wait().context("systemd-creds did not finish")?;
    fed.context("cannot pass the key to systemd-creds")?;
    anyhow::ensure!(status.success(), "systemd-creds encrypt failed ({status})");
    Ok(())
}

/// Reads exactly 32 bytes (a 33rd means the wrong size) into a [`Key32`].
fn read_key(mut r: impl Read, what: &Path) -> anyhow::Result<Key32> {
    let mut buf = Zeroizing::new(Vec::with_capacity(33));
    (&mut r)
        .take(33)
        .read_to_end(&mut buf)
        .with_context(|| format!("cannot read {}", what.display()))?;
    Key32::from_slice(&buf)
        .map_err(|_| anyhow::anyhow!("{} does not hold a 32-byte key", what.display()))
}

/// Reads the key held in `cred` (root only).
///
/// # Errors
/// When the file cannot be read or decrypted, or is not a 32-byte key.
pub fn read(cred: &Credential) -> anyhow::Result<Key32> {
    match cred.kind {
        Kind::Plain => read_key(
            File::open(&cred.path)
                .with_context(|| format!("cannot open {}", cred.path.display()))?,
            &cred.path,
        ),
        Kind::Encrypted => {
            let mut child = Command::new("systemd-creds")
                .arg("decrypt")
                .arg(format!("--name={CREDENTIAL_NAME}"))
                .arg(&cred.path)
                .arg("-")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .context("cannot run systemd-creds")?;
            let key = read_key(
                child.stdout.take().context("no pipe from systemd-creds")?,
                &cred.path,
            );
            let status = child.wait().context("systemd-creds did not finish")?;
            anyhow::ensure!(
                status.success(),
                "systemd-creds cannot decrypt {} ({status})",
                cred.path.display()
            );
            key
        }
    }
}

/// This host's unlock key for `recover`: the encrypted credential, else the
/// plain one, else `vault.unlock_key_file` from the config. `None` when there
/// is none.
///
/// # Errors
/// When a key exists but cannot be read.
pub fn host_unlock_key(p: &Paths, cfg: &Config) -> anyhow::Result<Option<Key32>> {
    if let Some(cred) = existing(p) {
        return read(&cred).map(Some);
    }
    load_unlock_key(cfg, None).map_err(anyhow::Error::from)
}

/// Writes the drop-ins for `kind`: always [`DROPIN`]; [`PLAIN_DROPIN`] only
/// for a plain credential (and removed otherwise).
///
/// # Errors
/// When a file cannot be written or removed.
pub fn write_dropins(p: &Paths, kind: Kind) -> anyhow::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&p.dropin_dir)
        .with_context(|| format!("cannot create {}", p.dropin_dir.display()))?;
    write_text(&p.dropin_dir.join(DROPIN_NAME), DROPIN)?;
    let plain = p.dropin_dir.join(PLAIN_DROPIN_NAME);
    match kind {
        Kind::Plain => write_text(&plain, PLAIN_DROPIN)?,
        Kind::Encrypted => match std::fs::remove_file(&plain) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("cannot remove {}", plain.display())),
        },
    }
    Ok(())
}

fn write_text(path: &Path, text: &str) -> anyhow::Result<()> {
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))
}

/// Runs `systemctl <args>`; true when it exits 0.
///
/// # Errors
/// When `systemctl` cannot be run.
pub fn systemctl(args: &[&str]) -> anyhow::Result<bool> {
    Ok(Command::new("systemctl")
        .args(args)
        .stdin(Stdio::null())
        .status()
        .context("cannot run systemctl")?
        .success())
}

/// R12: the server counts as running when its listen address accepts a TCP
/// connection within 1 s, or `systemctl is-active` says so.
#[must_use]
pub fn server_running(cfg: &Config) -> bool {
    TcpStream::connect_timeout(&cfg.listen, Duration::from_secs(1)).is_ok()
        || Command::new("systemctl")
            .args(["is-active", "--quiet", SERVER_UNIT])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(dir: &Path) -> Paths {
        Paths {
            encrypted_dir: dir.join("credstore.encrypted"),
            plain_dir: dir.join("credstore"),
            dropin_dir: dir.join("aio-ops-server.service.d"),
        }
    }

    /// The shell installer writes the same drop-ins byte for byte.
    #[test]
    fn dropins_match_install_sh() {
        let sh = include_str!("../../../../deploy/install.sh");
        let heredoc = format!("<<'M3_DROPIN_EOF'\n{DROPIN}M3_DROPIN_EOF\n");
        assert!(sh.contains(&heredoc), "install_m3 drop-in heredoc differs");
        let plain = format!("<<'M3_PLAIN_EOF'\n{PLAIN_DROPIN}M3_PLAIN_EOF\n");
        assert!(
            sh.contains(&plain),
            "install_m3 plain drop-in heredoc differs"
        );
        assert_eq!(
            DROPIN,
            "[Service]\nLoadCredentialEncrypted=aio-ops-vault\nLimitCORE=0\n"
        );
    }

    #[test]
    fn plain_credential_is_0400_in_0700_dir_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        assert_eq!(existing(&p), None);
        let key = Key32::random();
        let path = p.plain_dir.join(CREDENTIAL_NAME);
        write_at(Kind::Plain, &path, &key).unwrap();
        let cred = existing(&p).unwrap();
        assert_eq!(
            cred,
            Credential {
                kind: Kind::Plain,
                path: path.clone()
            }
        );
        let mode = |q: &Path| std::fs::metadata(q).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o400);
        assert_eq!(mode(&p.plain_dir), 0o700);
        assert_eq!(read(&cred).unwrap().expose(), key.expose());
        // Staging writes beside it and leaves the original alone.
        let next = Key32::random();
        let staged = stage(&cred, &next).unwrap();
        assert_eq!(staged.path.parent(), path.parent());
        assert_eq!(leftover_stage(&cred), Some(staged.clone()));
        assert_eq!(read(&cred).unwrap().expose(), key.expose());
        let leftovers: Vec<_> = std::fs::read_dir(&p.plain_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers.len(), 2, "{leftovers:?}");
        // A staged key is never overwritten.
        let err = stage(&cred, &Key32::random()).err().unwrap().to_string();
        assert!(err.contains("never overwritten"), "{err}");
        assert_eq!(read(&staged).unwrap().expose(), next.expose());
        promote(&staged, &cred).unwrap();
        assert_eq!(read(&cred).unwrap().expose(), next.expose());
        assert_eq!(leftover_stage(&cred), None);
    }

    #[test]
    fn existing_store_dir_is_narrowed_to_0700_and_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        std::fs::create_dir_all(&p.plain_dir).unwrap();
        std::fs::set_permissions(&p.plain_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = p.plain_dir.join(CREDENTIAL_NAME);
        write_at(Kind::Plain, &path, &Key32::random()).unwrap();
        let mode = std::fs::metadata(&p.plain_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let cred = existing(&p).unwrap();
        let held = lock_store(&cred).unwrap();
        let other = File::open(&p.plain_dir).unwrap();
        assert!(other.try_lock().is_err(), "a second lock must wait");
        drop(held);
        assert!(other.try_lock().is_ok());
    }

    #[test]
    fn dangling_symlink_counts_as_existing() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        std::fs::create_dir_all(&p.plain_dir).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone"), p.plain_dir.join(CREDENTIAL_NAME))
            .unwrap();
        assert_eq!(existing(&p).unwrap().kind, Kind::Plain);
    }

    #[test]
    fn encrypted_store_wins_and_wrong_size_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        std::fs::create_dir_all(&p.plain_dir).unwrap();
        std::fs::write(p.plain_dir.join(CREDENTIAL_NAME), [7u8; 31]).unwrap();
        let plain = existing(&p).unwrap();
        let err = read(&plain).err().unwrap().to_string();
        assert!(err.contains("32-byte"), "{err}");
        std::fs::create_dir_all(&p.encrypted_dir).unwrap();
        std::fs::write(p.encrypted_dir.join(CREDENTIAL_NAME), b"x").unwrap();
        assert_eq!(existing(&p).unwrap().kind, Kind::Encrypted);
    }

    #[test]
    fn dropins_follow_the_credential_kind() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        write_dropins(&p, Kind::Plain).unwrap();
        assert_eq!(
            std::fs::read_to_string(p.dropin_dir.join(DROPIN_NAME)).unwrap(),
            DROPIN
        );
        assert_eq!(
            std::fs::read_to_string(p.dropin_dir.join(PLAIN_DROPIN_NAME)).unwrap(),
            PLAIN_DROPIN
        );
        write_dropins(&p, Kind::Encrypted).unwrap();
        assert!(!p.dropin_dir.join(PLAIN_DROPIN_NAME).exists());
        let names: Vec<_> = std::fs::read_dir(&p.dropin_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [DROPIN_NAME], "no temporary files left");
    }
}
