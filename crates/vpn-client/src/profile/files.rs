//! Reading the files a profile names, each under the rule for its kind.
// Without a protocol, only `read_private_file` is used (by the runtime directory check).
#![cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(dead_code)
)]

use std::path::Path;

use zeroize::Zeroizing;

use super::io_context;
#[cfg(windows)]
use super::{acl, windows_acl, windows_refusal_as};
#[cfg(unix)]
use super::{check_unix_owner, check_unix_owner_and_mode};
use crate::Error;

/// Largest accepted WireGuard key file: one 44-byte base64 key line plus whitespace.
const MAX_KEY_FILE_BYTES: usize = 127;
/// Largest accepted certificate file: a CA bundle or a client chain.
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
/// Largest accepted PEM private key file: an RSA 8192 key is about 6.4 KiB.
const MAX_PRIVATE_KEY_BYTES: usize = 16 * 1024;
/// Largest accepted OpenVPN static key file: 256 bytes as hex with the `--genkey`
/// comments come to about 640 bytes.
const MAX_STATIC_KEY_BYTES: usize = 4 * 1024;

/// Kind of a file a profile names: each has its own access rule and size limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(all(feature = "wireguard", feature = "openvpn", feature = "ipsec")),
    allow(dead_code)
)]
pub(crate) enum FileKind {
    /// A WireGuard private or preshared key: secret, one base64 line.
    WireGuardKey,
    /// PEM certificates (a CA or a client chain): public, under the profile-file rules.
    Certificate,
    /// A PEM private key: secret.
    PrivateKey,
    /// An OpenVPN static key (tls-crypt or tls-auth): secret.
    StaticKey,
    /// A password: secret, one line of at most `max` bytes.
    Password {
        /// Longest accepted password in bytes.
        max: usize,
    },
}

impl FileKind {
    /// Whether the file must be readable by its owner only.
    fn is_secret(self) -> bool {
        self != FileKind::Certificate
    }

    /// What the file is called in refusals.
    fn what(self) -> &'static str {
        match self {
            FileKind::WireGuardKey | FileKind::PrivateKey | FileKind::StaticKey => "key file",
            FileKind::Certificate => "certificate file",
            FileKind::Password { .. } => "password file",
        }
    }

    /// Largest accepted file in bytes; a password may end with `\r\n`.
    pub(crate) fn limit(self) -> usize {
        match self {
            FileKind::WireGuardKey => MAX_KEY_FILE_BYTES,
            FileKind::Certificate => MAX_CERTIFICATE_BYTES,
            FileKind::PrivateKey => MAX_PRIVATE_KEY_BYTES,
            FileKind::StaticKey => MAX_STATIC_KEY_BYTES,
            FileKind::Password { max } => max + 2,
        }
    }

    /// The refusal of a file over [`limit`](Self::limit).
    pub(crate) fn too_large(self, path: &Path) -> Error {
        let path = path.display();
        Error::Profile(match self {
            FileKind::WireGuardKey => format!(
                "key file {path} is larger than {MAX_KEY_FILE_BYTES} bytes; it must hold one base64 key"
            ),
            FileKind::Password { max } => {
                format!("password file {path} holds more than {max} bytes")
            }
            _ => format!(
                "{} {path} is larger than {} bytes",
                self.what(),
                self.limit()
            ),
        })
    }
}

/// Reads a file a profile names under the rule for its kind: secret files through
/// [`read_private_file`], certificates under the profile-file rules. A file over the
/// kind's limit is refused. I/O errors name `field`, never the path; no error quotes
/// the contents.
#[cfg(any(
    feature = "wireguard",
    feature = "openvpn",
    feature = "ipsec",
    feature = "sstp"
))]
pub(crate) fn read_named_file(
    path: &Path,
    field: &str,
    kind: FileKind,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let limit = kind.limit();
    let raw = if kind.is_secret() {
        read_private_file(path, field, kind.what(), limit)?
    } else {
        read_public_file(path, field, kind.what(), limit)?
    };
    if raw.len() > limit {
        return Err(kind.too_large(path));
    }
    Ok(raw)
}

/// The one-line password of a password file: a trailing `\n` or `\r\n` is dropped; an
/// empty password, a NUL byte, a second line, text that is not UTF-8 or more than
/// `max` bytes are refused. Errors name the file and the rule, never the contents. The
/// returned text is allocated at its exact length, so the caller can move it into a
/// zeroizing secret without leaving a copy behind.
#[cfg(any(feature = "openvpn", feature = "ipsec", feature = "sstp"))]
pub(crate) fn password_text(raw: &[u8], path: &Path, max: usize) -> Result<String, Error> {
    let line = raw.strip_suffix(b"\n").unwrap_or(raw);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let refuse = |rule: &str| Error::Profile(format!("password file {} {rule}", path.display()));
    if line.is_empty() {
        return Err(refuse("is empty"));
    }
    if line.len() > max {
        return Err(FileKind::Password { max }.too_large(path));
    }
    if line.contains(&0) {
        return Err(refuse("contains a NUL byte"));
    }
    if line.iter().any(|&b| b == b'\n' || b == b'\r') {
        return Err(refuse("must hold one line"));
    }
    let text = std::str::from_utf8(line).map_err(|_| refuse("is not UTF-8 text"))?;
    Ok(text.to_owned())
}

/// Reads a file under the profile-file rules: a regular file (a symlink to one is
/// followed) owned by the current user or root and not writable by group or others;
/// returns at most `max + 1` bytes so the caller can refuse a larger file. I/O errors
/// name `field`, never the path.
fn read_public_file(
    path: &Path,
    field: &str,
    what: &str,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    use std::io::Read;

    let context = |e| io_context(e, &field);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;

        // Non-blocking, so a FIFO in place of the file cannot stall the open.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(context)?;
        let meta = file.metadata().map_err(context)?;
        if !meta.is_file() {
            return Err(Error::Profile(format!(
                "{what} {} must be a regular file",
                path.display()
            )));
        }
        check_unix_owner_and_mode(&meta, path)?;
        file
    };
    #[cfg(windows)]
    let file = windows_acl::open_checked(path, acl::Object::ProfileFile)
        .map_err(|e| windows_refusal_as(e, path, acl::Object::ProfileFile, what, &field))?;
    #[cfg(not(any(unix, windows)))]
    let file = {
        let _ = what;
        std::fs::File::open(path).map_err(context)?
    };
    let mut raw = Zeroizing::new(Vec::with_capacity(max + 1));
    file.take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(context)?;
    Ok(raw)
}

/// Reads a regular, non-symlink file that only its owner may access (the key-file rule
/// on each OS), returning at most `max + 1` bytes so the caller can refuse a larger
/// file. `what` names the kind of file in refusals; I/O errors name `field`, never the
/// path.
pub(crate) fn read_private_file(
    path: &Path,
    field: &str,
    what: &str,
    max: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    use std::io::Read;

    use zeroize::Zeroizing;

    let context = |e| io_context(e, &field);
    let not_regular =
        || Error::Profile(format!("{what} {} must be a regular file", path.display()));
    // Not on Windows, where every file system call on the path must go through the
    // checked open (which refuses reparse points by handle).
    #[cfg(not(windows))]
    let link = {
        let link = std::fs::symlink_metadata(path).map_err(context)?;
        if link.file_type().is_symlink() {
            return Err(Error::Profile(format!(
                "{what} {} must not be a symlink",
                path.display()
            )));
        }
        // Checked before opening: opening a FIFO blocks until a writer appears.
        if !link.is_file() {
            return Err(not_regular());
        }
        link
    };
    // On Windows the open itself refuses reparse points and checks the owner and DACL.
    #[cfg(windows)]
    let file = windows_acl::open_checked(path, acl::Object::KeyFile)
        .map_err(|e| windows_refusal_as(e, path, acl::Object::KeyFile, what, &field))?;
    // Non-blocking and not following links: a FIFO or symlink swapped in after the
    // check above cannot stall or redirect the open.
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
            .map_err(context)?
    };
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(path).map_err(context)?;
    let meta = file.metadata().map_err(context)?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // The opened file must be the one inspected above, not a swapped-in replacement.
        if (link.dev(), link.ino()) != (meta.dev(), meta.ino()) {
            return Err(not_regular());
        }

        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Profile(format!(
                "{what} {} must not be readable by group/others (chmod 600)",
                path.display()
            )));
        }
        check_unix_owner(&meta, path)?;
    }
    // Reading at most one byte past the limit into a buffer reserved for it never
    // reallocates, so no unwiped copy of the contents is left behind.
    let mut raw = Zeroizing::new(Vec::with_capacity(max + 1));
    file.take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(context)?;
    Ok(raw)
}

/// The number of PEM blocks `bytes` begins, whatever their type. A marker counts wherever
/// it stands, in either case and with any number of dashes: the PEM reader skips one that
/// is damaged or does not start a line, as after a file without a final newline, and the
/// comparison with this count then refuses the file.
#[cfg(any(feature = "sstp", feature = "ipsec"))]
fn pem_blocks(bytes: &[u8]) -> usize {
    const BEGIN: &[u8] = b"-BEGIN ";
    bytes
        .windows(BEGIN.len())
        .filter(|w| w.eq_ignore_ascii_case(BEGIN))
        .count()
}

// Typed PEM iterators skip other sections. Account for every BEGIN line so
// mixed files are not silently accepted. Reject duplicate keys before decoding.
/// The PEM objects of type `T` in the file `path` (the value of `field`), refusing
/// a file that holds anything else, and a private key file with more than one key.
#[cfg(any(feature = "sstp", feature = "ipsec"))]
pub(crate) fn pem<T: rustls::pki_types::pem::PemObject>(
    files: &mut super::NamedFiles<'_, '_>,
    path: &Path,
    field: &str,
    kind: FileKind,
) -> Result<Vec<T>, Error> {
    let (_, bytes) = files.read(path, field, kind)?;
    let invalid = || files.invalid(format_args!("{field}: invalid or unexpected PEM material"));
    let blocks = pem_blocks(&bytes);
    if blocks == 0
        || (kind == FileKind::PrivateKey && blocks != 1)
        || vpn_trust::has_stray_pem(&bytes)
    {
        return Err(invalid());
    }
    let values = T::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if values.len() != blocks {
        return Err(invalid());
    }
    Ok(values)
}

/// The one PEM object of type `T` in the file `path`, as [`pem`] reads it.
#[cfg(any(feature = "sstp", feature = "ipsec"))]
pub(crate) fn one<T: rustls::pki_types::pem::PemObject>(
    files: &mut super::NamedFiles<'_, '_>,
    path: &Path,
    field: &str,
    kind: FileKind,
) -> Result<T, Error> {
    let [value] = pem(files, path, field, kind)?
        .try_into()
        .map_err(|_| files.invalid(format_args!("{field}: expected exactly one PEM object")))?;
    Ok(value)
}

/// The TLS server `name` with the one CA certificate in the file `path` (the value of
/// `field`) and the certificate revocation lists beside it, refusing a file that holds
/// anything else.
#[cfg(any(feature = "sstp", feature = "ipsec"))]
pub(crate) fn gateway(
    files: &mut super::NamedFiles<'_, '_>,
    name: String,
    path: &Path,
    field: &str,
) -> Result<vpn_ppp_eap::Gateway, Error> {
    use rustls::pki_types::pem::{PemObject, SectionKind};

    let (_, bytes) = files.read(path, field, FileKind::Certificate)?;
    let invalid = || files.invalid(format_args!("{field}: invalid or unexpected PEM material"));
    let sections = <(SectionKind, Vec<u8>)>::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if sections.len() != pem_blocks(&bytes) || vpn_trust::has_stray_pem(&bytes) {
        return Err(invalid());
    }
    let (mut certificates, mut crls) = (Vec::new(), Vec::new());
    for (kind, der) in sections {
        match kind {
            SectionKind::Certificate => certificates.push(der),
            SectionKind::Crl => crls.push(der.into()),
            _ => return Err(invalid()),
        }
    }
    let [ca] = certificates.try_into().map_err(|_| {
        files.invalid(format_args!(
            "{field}: expected exactly one PEM certificate"
        ))
    })?;
    let gateway = vpn_ppp_eap::Gateway {
        name,
        ca: ca.into(),
    };
    gateway
        .with_crls(crls)
        .map_err(|e| files.invalid(format_args!("{field}: {e}")))
}

/// The EAP-TLS fields of a table, all present.
#[cfg(any(feature = "sstp", feature = "ipsec"))]
pub(crate) struct EapTlsFields {
    pub(crate) identity: String,
    pub(crate) server_name: String,
    pub(crate) ca: std::path::PathBuf,
    pub(crate) cert: std::path::PathBuf,
    pub(crate) key: std::path::PathBuf,
}

/// Reads the files of `fields` into an EAP-TLS identity.
#[cfg(any(feature = "sstp", feature = "ipsec"))]
pub(crate) fn eap_tls(
    files: &mut super::NamedFiles<'_, '_>,
    fields: EapTlsFields,
) -> Result<vpn_ppp_eap::EapTls, Error> {
    Ok(vpn_ppp_eap::EapTls {
        identity: fields.identity,
        server: gateway(files, fields.server_name, &fields.ca, "eap_ca_file")?,
        chain: pem(files, &fields.cert, "cert_file", FileKind::Certificate)?,
        private_key: one(files, &fields.key, "key_file", FileKind::PrivateKey)?,
    })
}
