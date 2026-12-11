//! Operating-system checks shared with the `vpn-cli` control daemon.
//!
//! Hidden from the documentation and outside the stability promise (ADR 0009, ADR 0010):
//! only `vpn-cli` may use these items, and they change without notice.

use std::path::Path;

use crate::Error;
use crate::profile::read_private_file;

/// Checks the daemon's runtime directory before anything in it is trusted.
///
/// On unix the directory itself (not a symlink to it) must be a directory owned by the
/// effective user, with no group or other permission bits; root is not accepted as an
/// owner, unlike for profiles. On Windows it must not be a reparse point, must be owned
/// by the user, SYSTEM or Administrators, and its DACL must grant others no more than
/// the key-file rule allows.
pub fn check_runtime_dir(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        use crate::profile::io_context;

        let meta = std::fs::symlink_metadata(path).map_err(|e| io_context(e, &path.display()))?;
        let euid = rustix::process::geteuid().as_raw();
        match runtime_dir_refusal(
            meta.file_type().is_symlink(),
            meta.is_dir(),
            meta.uid(),
            euid,
            meta.mode(),
        ) {
            Some(reason) => Err(Error::Profile(format!(
                "runtime directory {} {reason}",
                path.display()
            ))),
            None => Ok(()),
        }
    }
    #[cfg(windows)]
    {
        use crate::profile::acl::Object;
        use crate::profile::{windows_acl, windows_refusal};

        windows_acl::open_checked(path, Object::RuntimeDir)
            .map(drop)
            .map_err(|e| windows_refusal(e, path, Object::RuntimeDir, &path.display()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(Error::Profile(
            "the runtime directory cannot be checked on this OS".into(),
        ))
    }
}

/// Why a unix runtime directory with these attributes is refused, or `None` when it
/// passes: it must be a real directory owned by `euid` with mode bits `0o077` clear.
#[cfg(any(unix, test))]
pub fn runtime_dir_refusal(
    is_symlink: bool,
    is_dir: bool,
    owner: u32,
    euid: u32,
    mode: u32,
) -> Option<String> {
    if is_symlink {
        Some("must not be a symlink".into())
    } else if !is_dir {
        Some("must be a directory".into())
    } else if owner != euid {
        Some(format!("must be owned by you (owner uid {owner})"))
    } else if mode & 0o077 != 0 {
        Some(format!(
            "must not be accessible by group/others (mode {:o}; chmod 700)",
            mode & 0o7777
        ))
    } else {
        None
    }
}

/// Reads a small secret file under the key-file rules of each OS (regular file, no
/// symlink or reparse point, owner-only access). Refuses a file larger than `max` bytes.
pub fn read_secret_file(path: &Path, max: usize) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    let raw = read_private_file(path, "secret file", "secret file", max)?;
    if raw.len() > max {
        return Err(Error::Profile(format!(
            "secret file {} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(raw)
}

/// Refuses a profile name that [`Profile::load`](crate::Profile::load) would refuse, with
/// the same message, so the CLI can reject it before contacting the daemon.
pub fn check_profile_name(name: &str) -> Result<(), String> {
    crate::profile::check_name(name)
}

/// The `S-1-...` string of the current user's SID.
#[cfg(windows)]
pub fn current_user_sid_string() -> std::io::Result<String> {
    crate::profile::windows_acl::current_user_sid_string()
}

/// Keeps this process's standard handles out of children spawned afterwards, so a
/// detached child does not hold a caller's pipe open. See ADR 0010.
#[cfg(windows)]
pub fn disinherit_std_handles() {
    crate::profile::windows_acl::disinherit_std_handles();
}

#[cfg(test)]
mod tests {
    use super::runtime_dir_refusal;

    #[test]
    fn runtime_dir_rule_refuses_symlinks_files_foreign_owners_and_loose_modes() {
        assert_eq!(runtime_dir_refusal(false, true, 1000, 1000, 0o40700), None);
        assert!(
            runtime_dir_refusal(true, true, 1000, 1000, 0o700)
                .is_some_and(|r| r.contains("symlink"))
        );
        assert!(
            runtime_dir_refusal(false, false, 1000, 1000, 0o700)
                .is_some_and(|r| r.contains("directory"))
        );
        // Root is not trusted as the owner of a runtime directory.
        assert!(
            runtime_dir_refusal(false, true, 0, 1000, 0o700).is_some_and(|r| r.contains("owned"))
        );
        assert!(
            runtime_dir_refusal(false, true, 1001, 1000, 0o700)
                .is_some_and(|r| r.contains("owned"))
        );
        for mode in [0o710, 0o701, 0o750, 0o755, 0o777] {
            assert!(
                runtime_dir_refusal(false, true, 1000, 1000, mode)
                    .is_some_and(|r| r.contains("group/others")),
                "{mode:o}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn runtime_dir_check_follows_no_symlink_and_refuses_loose_modes() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().expect("tempdir");
        let dir = base.path().join("run");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        super::check_runtime_dir(&dir).expect("0700 dir accepted");

        let link = base.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");
        let err = super::check_runtime_dir(&link).expect_err("symlink refused");
        assert!(err.to_string().contains("symlink"), "{err}");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        let err = super::check_runtime_dir(&dir).expect_err("0750 refused");
        assert!(err.to_string().contains("group/others"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_reader_applies_the_key_file_rule() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon.secret");
        std::fs::write(&path, b"c2VjcmV0").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            &super::read_secret_file(&path, 64).expect("read")[..],
            b"c2VjcmV0"
        );
        let err = super::read_secret_file(&path, 4).expect_err("too large");
        assert!(err.to_string().contains("larger"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        let err = super::read_secret_file(&path, 64).expect_err("group-readable");
        assert!(err.to_string().contains("group/others"), "{err}");
    }
}
