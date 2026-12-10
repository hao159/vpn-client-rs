//! Windows access rules for key files, profile files and profile directories.
//!
//! This module is plain safe Rust over the binary SID and ACL formats, so the rules are
//! unit-tested on every platform. `windows_acl` reads the owner and the DACL of an open
//! handle and hands their bytes to [`check`].

use std::fmt;

// Access-mask bits (winnt.h). File and directory rights share values: `FILE_WRITE_DATA`
// is `FILE_ADD_FILE` and `FILE_APPEND_DATA` is `FILE_ADD_SUBDIRECTORY` on a directory.
const FILE_WRITE_DATA: u32 = 0x0000_0002;
const FILE_APPEND_DATA: u32 = 0x0000_0004;
const FILE_DELETE_CHILD: u32 = 0x0000_0040;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const DELETE: u32 = 0x0001_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// The only rights another principal may hold on a key file: none of them reveals or
/// changes the contents or the ACL.
const KEY_FILE_HARMLESS: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

/// Rights another principal must not hold on a profile file or directory: they change
/// its contents, add or remove entries, delete it, or take over its ACL or owner.
/// `GENERIC_READ` and `GENERIC_EXECUTE` map to none of these bits.
const PROFILE_WRITE: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | MAXIMUM_ALLOWED
    | GENERIC_WRITE
    | GENERIC_ALL;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x0;
const ACCESS_DENIED_ACE_TYPE: u8 = 0x1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x6;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 0x9;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 0xA;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0xC;
const INHERIT_ONLY_ACE: u8 = 0x08;

/// Most sub-authorities a SID may carry (`SID_MAX_SUB_AUTHORITIES`).
const MAX_SUB_AUTHORITIES: usize = 15;

/// What a checked object is, which decides the rule applied to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Object {
    /// A private key or preshared key file: others may neither read nor modify it.
    KeyFile,
    /// A profile `.toml` file: others may read it but not modify it.
    ProfileFile,
    /// The profile directory: others may list it but not add, remove or replace entries.
    ProfileDir,
    /// The CLI daemon's runtime directory: others may neither list nor modify it, like a
    /// key file.
    RuntimeDir,
}

/// A security identifier in its binary form.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Sid(Vec<u8>);

impl Sid {
    /// Parses one SID from the start of `bytes`; `None` when it is malformed or truncated.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Sid> {
        let (&revision, rest) = bytes.split_first()?;
        let count = usize::from(*rest.first()?);
        if revision != 1 || count > MAX_SUB_AUTHORITIES {
            return None;
        }
        let len = 8 + 4 * count;
        bytes.get(..len).map(|b| Sid(b.to_vec()))
    }
}

impl fmt::Display for Sid {
    /// The `S-1-<authority>-<sub>...` string form that `icacls` and `whoami` print.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let authority = self.0[2..8]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        write!(f, "S-{}-{authority}", self.0[0])?;
        for sub in self.0[8..].as_chunks::<4>().0 {
            write!(f, "-{}", u32::from_le_bytes(*sub))?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Why an object was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The owner is not the current user, SYSTEM or Administrators.
    Owner(Sid),
    /// The object has no DACL, which grants everyone full access.
    NullDacl,
    /// An allow entry gives `sid` rights the rule reserves for trusted principals.
    Grant { sid: Sid, mask: u32 },
    /// An entry type this check does not understand; refused rather than guessed.
    UnsupportedAce(u8),
    /// The DACL bytes do not parse.
    MalformedDacl,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Owner(sid) => write!(f, "is owned by {sid}"),
            Refusal::NullDacl => f.write_str("has no access control list"),
            Refusal::Grant { sid, mask } => write!(f, "grants {sid} access mask {mask:#010x}"),
            Refusal::UnsupportedAce(kind) => write!(f, "has an access entry of type {kind:#04x}"),
            Refusal::MalformedDacl => f.write_str("has an unreadable access control list"),
        }
    }
}

/// Checks `owner` and `dacl` (the raw ACL bytes, `None` for a NULL DACL) of an object
/// against its rule. `trusted` holds the current user, SYSTEM and Administrators: only
/// they may own the object or hold the rights the rule reserves.
pub(crate) fn check(
    object: Object,
    owner: &Sid,
    dacl: Option<&[u8]>,
    trusted: &[Sid],
) -> Result<(), Refusal> {
    if !trusted.contains(owner) {
        return Err(Refusal::Owner(owner.clone()));
    }
    let dacl = dacl.ok_or(Refusal::NullDacl)?;
    for ace in parse_acl(dacl)? {
        let (sid, mask) = match ace {
            Ace::Deny | Ace::InheritOnly => continue,
            Ace::Allow { sid, mask } => (sid, mask),
        };
        if trusted.contains(&sid) {
            continue;
        }
        let reserved = match object {
            Object::KeyFile | Object::RuntimeDir => mask & !KEY_FILE_HARMLESS,
            Object::ProfileFile | Object::ProfileDir => mask & PROFILE_WRITE,
        };
        if reserved != 0 {
            return Err(Refusal::Grant { sid, mask });
        }
    }
    Ok(())
}

/// One DACL entry, reduced to what the rules need.
enum Ace {
    /// An allow entry that applies to the object itself.
    Allow { sid: Sid, mask: u32 },
    /// A deny entry: it only narrows access, so it never causes a refusal.
    Deny,
    /// An entry that only children inherit; it does not apply to the object.
    InheritOnly,
}

/// Parses the ACEs of a binary ACL (an `ACL` header followed by `AceCount` entries).
fn parse_acl(bytes: &[u8]) -> Result<Vec<Ace>, Refusal> {
    let header = bytes.get(..8).ok_or(Refusal::MalformedDacl)?;
    let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let count = usize::from(u16::from_le_bytes([header[4], header[5]]));
    let body = bytes.get(8..size).ok_or(Refusal::MalformedDacl)?;
    let mut aces = Vec::with_capacity(count);
    let mut rest = body;
    for _ in 0..count {
        let head = rest.get(..4).ok_or(Refusal::MalformedDacl)?;
        let (kind, flags) = (head[0], head[1]);
        let ace_size = usize::from(u16::from_le_bytes([head[2], head[3]]));
        // Every entry holds at least its header and an access mask.
        if ace_size < 8 {
            return Err(Refusal::MalformedDacl);
        }
        let ace = rest.get(..ace_size).ok_or(Refusal::MalformedDacl)?;
        rest = &rest[ace_size..];
        aces.push(match kind {
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => Ace::Deny,
            _ if flags & INHERIT_ONLY_ACE != 0 => Ace::InheritOnly,
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                // Header (4), mask (4), then the SID; a callback ACE appends condition
                // data after the SID, which the allow decision ignores.
                let mask_bytes = ace.get(4..8).ok_or(Refusal::MalformedDacl)?;
                let mask = u32::from_le_bytes([
                    mask_bytes[0],
                    mask_bytes[1],
                    mask_bytes[2],
                    mask_bytes[3],
                ]);
                let sid = ace
                    .get(8..)
                    .and_then(Sid::parse)
                    .ok_or(Refusal::MalformedDacl)?;
                Ace::Allow { sid, mask }
            }
            other => return Err(Refusal::UnsupportedAce(other)),
        });
    }
    Ok(aces)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE_READ_DATA: u32 = 0x1;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const GENERIC_READ: u32 = 0x8000_0000;

    fn sid(authority: u8, subs: &[u32]) -> Sid {
        let mut bytes = vec![1, subs.len() as u8, 0, 0, 0, 0, 0, authority];
        for sub in subs {
            bytes.extend_from_slice(&sub.to_le_bytes());
        }
        Sid(bytes)
    }

    fn user() -> Sid {
        sid(5, &[21, 1_111_111_111, 2_222_222_222, 3_333_333_333, 1001])
    }
    fn other_user() -> Sid {
        sid(5, &[21, 1_111_111_111, 2_222_222_222, 3_333_333_333, 1002])
    }
    fn system() -> Sid {
        sid(5, &[18])
    }
    fn administrators() -> Sid {
        sid(5, &[32, 544])
    }
    fn users() -> Sid {
        sid(5, &[32, 545])
    }
    fn everyone() -> Sid {
        sid(1, &[0])
    }
    fn authenticated_users() -> Sid {
        sid(5, &[11])
    }

    fn trusted() -> Vec<Sid> {
        vec![user(), system(), administrators()]
    }

    fn ace(kind: u8, flags: u8, mask: u32, sid: &Sid) -> Vec<u8> {
        let size = (8 + sid.0.len()) as u16;
        let mut out = vec![kind, flags];
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
        out.extend_from_slice(&sid.0);
        out
    }

    fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let size = (8 + body.len()) as u16;
        let mut out = vec![2, 0];
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&body);
        out
    }

    fn allow(mask: u32, sid: &Sid) -> Vec<u8> {
        ace(ACCESS_ALLOWED_ACE_TYPE, 0, mask, sid)
    }

    /// The ACL a fresh file in the CI runner's `%TEMP%` carries.
    fn default_acl() -> Vec<Vec<u8>> {
        vec![
            allow(FILE_ALL_ACCESS, &system()),
            allow(FILE_ALL_ACCESS, &administrators()),
            allow(FILE_ALL_ACCESS, &user()),
        ]
    }

    fn check_with(object: Object, extra: Vec<u8>) -> Result<(), Refusal> {
        let mut aces = default_acl();
        aces.push(extra);
        check(object, &user(), Some(&acl(&aces)), &trusted())
    }

    #[test]
    fn sid_displays_in_string_form() {
        assert_eq!(administrators().to_string(), "S-1-5-32-544");
        assert_eq!(everyone().to_string(), "S-1-1-0");
        assert_eq!(
            user().to_string(),
            "S-1-5-21-1111111111-2222222222-3333333333-1001"
        );
    }

    #[test]
    fn sid_parse_rejects_bad_revision_count_and_truncation() {
        let good = administrators().0;
        assert_eq!(Sid::parse(&good), Some(administrators()));
        let mut bad_revision = good.clone();
        bad_revision[0] = 2;
        assert_eq!(Sid::parse(&bad_revision), None);
        let mut too_many = good.clone();
        too_many[1] = 16;
        assert_eq!(Sid::parse(&too_many), None);
        assert_eq!(Sid::parse(&good[..good.len() - 1]), None);
    }

    #[test]
    fn owner_only_acl_is_accepted_for_every_object() {
        for object in [Object::KeyFile, Object::ProfileFile, Object::ProfileDir] {
            check(object, &user(), Some(&acl(&default_acl())), &trusted()).expect("accepted");
        }
    }

    #[test]
    fn system_and_administrators_may_own() {
        for owner in [system(), administrators()] {
            check(
                Object::KeyFile,
                &owner,
                Some(&acl(&default_acl())),
                &trusted(),
            )
            .expect("accepted");
        }
    }

    #[test]
    fn foreign_owner_is_refused() {
        let err = check(
            Object::KeyFile,
            &other_user(),
            Some(&acl(&default_acl())),
            &trusted(),
        )
        .expect_err("foreign owner accepted");
        assert_eq!(err, Refusal::Owner(other_user()));
        assert!(err.to_string().contains("-1002"), "{err}");
    }

    #[test]
    fn null_dacl_is_refused() {
        assert_eq!(
            check(Object::ProfileFile, &user(), None, &trusted()),
            Err(Refusal::NullDacl)
        );
    }

    #[test]
    fn key_file_readable_by_others_is_refused() {
        for principal in [everyone(), users(), authenticated_users(), other_user()] {
            for mask in [FILE_READ_DATA, FILE_GENERIC_READ, GENERIC_READ] {
                let err = check_with(Object::KeyFile, allow(mask, &principal))
                    .expect_err("readable key accepted");
                assert_eq!(
                    err,
                    Refusal::Grant {
                        sid: principal.clone(),
                        mask
                    }
                );
            }
        }
    }

    #[test]
    fn key_file_modifiable_by_others_is_refused() {
        for mask in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_WRITE,
            GENERIC_ALL,
            MAXIMUM_ALLOWED,
        ] {
            check_with(Object::KeyFile, allow(mask, &users())).expect_err("modifiable key");
        }
    }

    #[test]
    fn runtime_dir_listable_by_others_is_refused() {
        const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
        let err = check_with(Object::RuntimeDir, allow(FILE_LIST_DIRECTORY, &users()))
            .expect_err("listable runtime dir");
        assert!(matches!(err, Refusal::Grant { .. }), "{err:?}");
        check_with(Object::RuntimeDir, allow(KEY_FILE_HARMLESS, &users())).expect("accepted");
    }

    #[test]
    fn key_file_tolerates_attribute_and_acl_reads_by_others() {
        check_with(Object::KeyFile, allow(KEY_FILE_HARMLESS, &users())).expect("accepted");
    }

    #[test]
    fn profile_readable_by_others_is_accepted() {
        for object in [Object::ProfileFile, Object::ProfileDir] {
            check_with(object, allow(FILE_GENERIC_READ | 0x20, &users())).expect("accepted");
            check_with(object, allow(GENERIC_READ, &everyone())).expect("accepted");
        }
    }

    #[test]
    fn profile_writable_by_others_is_refused() {
        for object in [Object::ProfileFile, Object::ProfileDir] {
            for mask in [
                FILE_GENERIC_WRITE,
                FILE_WRITE_DATA,
                FILE_APPEND_DATA,
                FILE_DELETE_CHILD,
                DELETE,
                WRITE_DAC,
                WRITE_OWNER,
                GENERIC_WRITE,
                GENERIC_ALL,
            ] {
                check_with(object, allow(mask, &users())).expect_err("writable profile");
            }
        }
    }

    #[test]
    fn deny_and_inherit_only_entries_are_ignored() {
        check_with(
            Object::KeyFile,
            ace(ACCESS_DENIED_ACE_TYPE, 0, FILE_ALL_ACCESS, &everyone()),
        )
        .expect("deny entry ignored");
        check_with(
            Object::KeyFile,
            ace(
                ACCESS_ALLOWED_ACE_TYPE,
                INHERIT_ONLY_ACE,
                FILE_ALL_ACCESS,
                &everyone(),
            ),
        )
        .expect("inherit-only entry ignored");
    }

    #[test]
    fn callback_allow_entries_are_checked_like_allow_entries() {
        let mut entry = ace(
            ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
            0,
            FILE_READ_DATA,
            &everyone(),
        );
        // Condition data after the SID, counted in the ACE size.
        entry.extend_from_slice(b"artx");
        let size = entry.len() as u16;
        entry[2..4].copy_from_slice(&size.to_le_bytes());
        check_with(Object::KeyFile, entry).expect_err("callback allow ignored");
    }

    #[test]
    fn unknown_entry_types_are_refused() {
        // ACCESS_ALLOWED_OBJECT_ACE_TYPE: a directory-service entry never set on files.
        let err = check_with(Object::ProfileFile, ace(0x5, 0, FILE_READ_DATA, &users()))
            .expect_err("object ACE accepted");
        assert_eq!(err, Refusal::UnsupportedAce(0x5));
    }

    #[test]
    fn malformed_acls_are_refused() {
        let good = acl(&default_acl());
        for cut in [0, 4, 8, 12, good.len() - 1] {
            let mut bytes = good[..cut].to_vec();
            if cut >= 4 {
                // Keep the claimed size, so the entries run past the end.
                bytes[2..4].copy_from_slice(&(good.len() as u16).to_le_bytes());
            }
            assert_eq!(
                check(Object::KeyFile, &user(), Some(&bytes), &trusted()),
                Err(Refusal::MalformedDacl),
                "cut at {cut}"
            );
        }
        let mut short_ace = good.clone();
        short_ace[10..12].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            check(Object::KeyFile, &user(), Some(&short_ace), &trusted()),
            Err(Refusal::MalformedDacl)
        );
    }
}
