//! Importing an OpenVPN client configuration (`.ovpn`) as an `[openvpn]` profile table
//! and the files it names.
//!
//! A `.ovpn` usually comes from a provider download, so it is untrusted input. The
//! importer accepts the directives this client implements, ignores with a warning the
//! ones that have no effect on it (logging, scripts, keepalive), and refuses everything
//! else by name; a refusal names the line and the directive, never a value, and no
//! message quotes an inline block. Unknown directives covered by `ignore-unknown-option`
//! or `setenv opt` are ignored too, unless they are security settings.
//!
//! The parser does no I/O: a file directive (`ca ca.crt`) is checked to name a plain
//! file directly in the `.ovpn`'s directory and read through the caller's callback.
//! Subdirectories are refused, so a hostile `.ovpn` cannot pick up a certificate and
//! key, or any other file, from deeper in a directory such as `$HOME`.
//! A password is never copied: `auth-user-pass` contributes the username only, so the
//! profile prompts for the password.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use vpn_openvpn::{MAX_CREDENTIAL_LEN, MAX_REMOTES};
use zeroize::Zeroizing;

use super::openvpn::{OpenVpnSection, UserAuthSection, parse_digest};
use super::write::DEVICE_NAMES;
use super::{FileKind, NewFile, Profile, ProfileSection, check_name};
use crate::Error;

/// Largest accepted `.ovpn` file: a CA bundle, a client chain and keys inline fit well
/// within it.
pub const MAX_OVPN_BYTES: usize = 256 * 1024;
/// Most words on one line, the directive included (openvpn's `MAX_PARMS`).
const MAX_WORDS: usize = 16;
/// openvpn's default server port.
const DEFAULT_PORT: u16 = 1194;
/// Largest accepted `auth-user-pass` file: a username line and a password line.
const AUTH_FILE_LIMIT: usize = 1024;
/// Tunnel MTUs `OpenVpnConfig::validate` accepts.
const MTU_RANGE: std::ops::RangeInclusive<u16> = 576..=9000;
/// The one data cipher the client implements.
const DATA_CIPHER: &str = "AES-256-GCM";

/// Settings of one import.
#[derive(Debug, Clone)]
pub struct ImportOptions<'a> {
    /// Name of the new profile; the files it gets are named after it.
    pub name: &'a str,
    /// Accept `auth-user-pass` without `verify-x509-name`; sets the profile flag.
    pub insecure_any_server_name: bool,
    /// Username for `auth-user-pass`, replacing the one in its file; required when the
    /// directive names no file.
    pub username: Option<&'a str>,
}

/// A file a file directive names, for the caller to read.
#[derive(Debug)]
pub struct FileRequest<'a> {
    /// Line of the directive in the `.ovpn`.
    pub line: usize,
    /// The directive (`ca`, `cert`, `key`, `tls-crypt`, `tls-auth`, `auth-user-pass`).
    pub directive: &'static str,
    /// The path, relative to the `.ovpn`'s directory: one plain component, no `..`, no
    /// root, drive, device or stream. The caller must still refuse symlinks.
    pub path: &'a Path,
    /// Largest accepted file in bytes; the caller reads at most one byte more.
    pub limit: usize,
}

/// Reads the file a [`FileRequest`] names.
pub type ReadFile<'a> = dyn FnMut(&FileRequest<'_>) -> Result<Zeroizing<Vec<u8>>, Error> + 'a;

/// A file to write beside the profile: a certificate or a key.
pub struct ImportedFile {
    /// File name in the profiles directory.
    pub name: String,
    /// The file's contents.
    pub contents: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for ImportedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedFile")
            .field("name", &self.name)
            .field("contents", &"<redacted>")
            .finish()
    }
}

/// The result of an import: a checked profile table and the files it names.
#[derive(Debug)]
pub struct Imported {
    /// The `[openvpn]` table; its file names are relative to the profiles directory.
    pub section: OpenVpnSection,
    /// The files the table names, to write with [`write_profile`](super::write_profile).
    pub files: Vec<ImportedFile>,
    /// One line per ignored directive.
    pub warnings: Vec<String>,
}

impl Imported {
    /// The files as [`write_profile`](super::write_profile) takes them.
    pub fn new_files(&self) -> Vec<NewFile<'_>> {
        self.files
            .iter()
            .map(|f| NewFile {
                name: &f.name,
                contents: &f.contents,
            })
            .collect()
    }
}

/// Converts the `.ovpn` `text` into a profile table and its files, reading each file
/// directive through `read`. The table is checked as [`Profile::load`] would check it,
/// so the written profile loads.
pub fn import(
    text: &[u8],
    options: &ImportOptions<'_>,
    read: &mut ReadFile<'_>,
) -> Result<Imported, Error> {
    check_name(options.name).map_err(Error::Profile)?;
    if text.len() > MAX_OVPN_BYTES {
        return Err(Error::Profile(format!(
            "the .ovpn file is larger than {MAX_OVPN_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(text)
        .map_err(|_| Error::Profile("the .ovpn file is not UTF-8 text".into()))?;
    let mut importer = Importer::default();
    for item in tokenize(text)? {
        importer.apply(item, false)?;
    }
    importer.finish(options, read)
}

/// One directive line, or an inline block (`<ca>...</ca>`) as the directive of its tag
/// with the block as its value.
struct Item {
    line: usize,
    name: String,
    args: Vec<String>,
    inline: Option<Zeroizing<String>>,
}

/// An error at `line`.
fn at(line: usize, why: impl std::fmt::Display) -> Error {
    Error::Profile(format!("line {line}: {why}"))
}

/// A directive name as it may appear in a message: a plain lowercase name. Anything
/// else could be a fragment of a pasted key, so it is not quoted; neither is a name of
/// hex digits only (longer than `cd`), which could be a line of a static key pasted
/// without its header.
fn shown(name: &str) -> String {
    let plain = (1..=40).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && (name.len() <= 2 || !name.bytes().all(|b| b.is_ascii_hexdigit()));
    if plain {
        format!("`{name}`")
    } else {
        "an unrecognized directive".to_owned()
    }
}

/// Splits the text into directives and inline blocks, as openvpn reads a config file:
/// a UTF-8 BOM is skipped, `#` and `;` start a comment where a word could start, single
/// quotes keep everything, double quotes and the rest of the line take `\` escapes, and
/// a leading `--` is dropped from the directive.
fn tokenize(text: &str) -> Result<Vec<Item>, Error> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text
        .split('\n')
        .enumerate()
        .map(|(i, l)| (i + 1, l.strip_suffix('\r').unwrap_or(l)));
    let mut items = Vec::new();
    while let Some((line, raw)) = lines.next() {
        if let Some(tag) = block_tag(raw.trim()) {
            let close = format!("</{tag}>");
            let mut body_lines = Vec::new();
            loop {
                let Some((_, l)) = lines.next() else {
                    return Err(at(
                        line,
                        format!("inline block {} is not closed", shown(tag)),
                    ));
                };
                if l.trim() == close {
                    break;
                }
                body_lines.push(l);
            }
            // One allocation of the final size, so no partial copy of a key is freed.
            let len = body_lines.iter().map(|l| l.len() + 1).sum();
            let mut body = Zeroizing::new(String::with_capacity(len));
            for l in body_lines {
                body.push_str(l);
                body.push('\n');
            }
            items.push(Item {
                line,
                name: tag.to_owned(),
                args: Vec::new(),
                inline: Some(body),
            });
            continue;
        }
        let words = split_line(raw).map_err(|why| at(line, why))?;
        let mut words = words.into_iter();
        let Some(first) = words.next() else {
            continue;
        };
        let args: Vec<String> = words.collect();
        if args.len() + 1 > MAX_WORDS {
            return Err(at(
                line,
                format!("{} has more than {MAX_WORDS} words", shown(&first)),
            ));
        }
        let name = first.strip_prefix("--").unwrap_or(&first).to_owned();
        items.push(Item {
            line,
            name,
            args,
            inline: None,
        });
    }
    Ok(items)
}

/// The tag of a line opening an inline block: `<tag>` with a lowercase tag.
fn block_tag(line: &str) -> Option<&str> {
    let tag = line.strip_prefix('<')?.strip_suffix('>')?;
    let plain = !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    plain.then_some(tag)
}

/// The words of one line; the error never quotes the line.
fn split_line(line: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    word.push(c);
                }
            }
            Some(_) => match c {
                '"' => quote = None,
                '\\' => word.push(chars.next().ok_or("a line ends with `\\`")?),
                _ => word.push(c),
            },
            None => {
                if c.is_whitespace() {
                    if in_word {
                        words.push(std::mem::take(&mut word));
                        in_word = false;
                    }
                    continue;
                }
                if !in_word && (c == '#' || c == ';') {
                    break;
                }
                in_word = true;
                match c {
                    '"' | '\'' => quote = Some(c),
                    '\\' => word.push(chars.next().ok_or("a line ends with `\\`")?),
                    _ => word.push(c),
                }
            }
        }
    }
    if quote.is_some() {
        return Err("a quote is not closed");
    }
    if in_word {
        words.push(word);
    }
    Ok(words)
}

/// Where the contents of a file directive come from.
enum Source {
    /// An inline block.
    Inline(Zeroizing<String>),
    /// A file path, as written.
    File(String),
    /// `[inline]`: the block is still to come.
    Pending,
}

/// A file directive with the line that set it.
struct Material {
    line: usize,
    source: Source,
}

/// The directives read so far.
#[derive(Default)]
struct Importer {
    /// `remote` lines: line, host, port, and whether the line itself names TCP or UDP.
    remotes: Vec<(usize, String, Option<u16>, Option<bool>)>,
    /// `proto`: whether remotes that name no transport use TCP.
    tcp: bool,
    port: Option<u16>,
    ca: Option<Material>,
    cert: Option<Material>,
    key: Option<Material>,
    tls_crypt: Option<Material>,
    tls_auth: Option<Material>,
    /// Direction given on the `tls-auth` line: value, line.
    tls_auth_direction: Option<(u8, usize)>,
    key_direction: Option<(u8, usize)>,
    /// `auth` digest: value, line.
    auth: Option<(String, usize)>,
    verify_x509_name: Option<String>,
    /// `auth-user-pass`: `None` inside when it names no file or block.
    auth_user_pass: Option<(usize, Option<Source>)>,
    reneg_sec: Option<u32>,
    mtu: Option<u16>,
    redirect_gateway: bool,
    /// Names listed by `ignore-unknown-option`.
    ignore_unknown: HashSet<String>,
    warnings: Vec<String>,
}

/// Directives that take an inline block.
const INLINE_DIRECTIVES: [&str; 6] = [
    "ca",
    "cert",
    "key",
    "tls-crypt",
    "tls-auth",
    "auth-user-pass",
];

/// Directives without effect on this client, ignored with a warning, and why.
fn ignored(name: &str) -> Option<&'static str> {
    Some(match name {
        "keepalive"
        | "explicit-exit-notify"
        | "resolv-retry"
        | "verb"
        | "mute"
        | "mute-replay-warnings"
        | "sndbuf"
        | "rcvbuf"
        | "allow-compression" => "has no effect in this client",
        n if n.starts_with("persist-") => "has no effect in this client",
        "script-security" | "up" | "down" | "down-pre" | "up-delay" | "up-restart" | "route-up"
        | "route-pre-down" | "ipchange" | "plugin" => "is ignored: this client runs no scripts",
        _ => return None,
    })
}

/// Directives refused by name whatever covers them, and why.
fn refusal(name: &str) -> Option<&'static str> {
    Some(match name {
        "tls-crypt-v2" | "tls-crypt-v2-verify" => "is not supported; use `tls-crypt` or `tls-auth`",
        "secret" => "(static-key mode) is not supported; this client uses TLS with `ca`",
        "connection" => {
            "is not supported; list each server as a `remote` line instead of `<connection>` blocks"
        }
        "static-challenge" => "is not supported (no one-time code with the password)",
        "pkcs12" | "cryptoapicert" => "is not supported; use `cert` and `key`",
        n if n.starts_with("pkcs11-") => "is not supported; use `cert` and `key`",
        n if n.starts_with("http-proxy") || n.starts_with("socks-proxy") => {
            "is not supported: this client connects to the server directly"
        }
        "ifconfig" | "ifconfig-ipv6" | "route-gateway" | "peer-id" | "auth-token"
        | "auth-token-user" | "ifconfig-push" => "may only be pushed by the server",
        "route" | "route-ipv6" | "dhcp-option" | "pull-filter" | "route-nopull"
        | "block-outside-dns" => {
            "is not supported: routes and DNS servers come only from the server's push and the profile, and the client never changes the host's"
        }
        _ => return None,
    })
}

/// Settings that decide whom the client trusts or what it sends: never ignored, even
/// when `ignore-unknown-option` or `setenv opt` names them.
fn is_security(name: &str) -> bool {
    matches!(
        name,
        "verify-x509-name"
            | "remote-cert-tls"
            | "cipher"
            | "ca"
            | "cert"
            | "key"
            | "auth"
            | "secret"
            | "key-direction"
            | "ns-cert-type"
            | "crl-verify"
            | "capath"
            | "extra-certs"
            | "peer-fingerprint"
    ) || [
        "tls-",
        "data-ciphers",
        "ncp-",
        "verify-",
        "remote-cert-",
        "auth-user-pass",
        "pkcs1",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}

/// Checks that `name` has `min..=max` parameters.
fn expect(line: usize, name: &str, args: &[String], min: usize, max: usize) -> Result<(), Error> {
    if (min..=max).contains(&args.len()) {
        return Ok(());
    }
    let count = match (min, max) {
        (0, 0) => "no parameters".to_owned(),
        (a, b) if a == b => format!("{a} parameter{}", if a == 1 { "" } else { "s" }),
        (a, b) => format!("{a} to {b} parameters"),
    };
    Err(at(line, format!("{} takes {count}", shown(name))))
}

fn refused(line: usize, name: &str, why: &str) -> Error {
    at(line, format!("{} {why}", shown(name)))
}

/// A host `OpenVpnConfig::validate` accepts in a remote: 1 to 253 printable ASCII
/// characters without spaces, and an IPv6 address when it holds a `:`.
fn valid_host(host: &str) -> bool {
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<std::net::Ipv6Addr>().is_ok();
    }
    let printable = host
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'[' && b != b']');
    printable
        && (1..=253).contains(&host.len())
        && (!host.contains(':') || host.parse::<std::net::Ipv6Addr>().is_ok())
}

fn parse_port(line: usize, name: &str, value: &str) -> Result<u16, Error> {
    match value.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(refused(line, name, "needs a port from 1 to 65535")),
    }
}

/// Whether a transport is TCP. The `4` and `6` variants select an address family for
/// openvpn; this client tries every address a remote resolves to.
fn is_tcp(line: usize, name: &str, value: &str) -> Result<bool, Error> {
    match value {
        "udp" | "udp4" | "udp6" => Ok(false),
        "tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client" => Ok(true),
        "tcp-server" | "tcp4-server" | "tcp6-server" => {
            Err(refused(line, name, "names a server; use `tcp-client`"))
        }
        _ => Err(refused(line, name, "names an unknown transport")),
    }
}

impl Importer {
    fn warn(&mut self, line: usize, why: impl std::fmt::Display) {
        self.warnings.push(format!("line {line}: {why}"));
    }

    /// Applies one directive; `optional` when `setenv opt` wraps it.
    fn apply(&mut self, item: Item, optional: bool) -> Result<(), Error> {
        let Item {
            line,
            name,
            args,
            inline,
        } = item;
        let name = name.as_str();
        if inline.is_some() && !INLINE_DIRECTIVES.contains(&name) {
            return Err(match refusal(name) {
                Some(why) => refused(line, name, why),
                None => at(
                    line,
                    format!("the inline block {} is not supported", shown(name)),
                ),
            });
        }
        match name {
            "client" | "pull" | "tls-client" | "nobind" | "auth-nocache" => {
                expect(line, name, &args, 0, 0)
            }
            "dev" | "dev-type" => {
                expect(line, name, &args, 1, 1)?;
                match args[0].as_str() {
                    v if v.starts_with("tun") => Ok(()),
                    v if v.starts_with("tap") => Err(refused(
                        line,
                        name,
                        "tap (a layer 2 device) is not supported, only tun",
                    )),
                    _ => Err(refused(
                        line,
                        name,
                        "names an unknown device type; only tun is supported",
                    )),
                }
            }
            "proto" => {
                expect(line, name, &args, 1, 1)?;
                self.tcp = is_tcp(line, name, &args[0])?;
                Ok(())
            }
            "remote" => {
                expect(line, name, &args, 1, 3)?;
                if !valid_host(&args[0]) {
                    return Err(refused(line, name, "has an invalid host name or address"));
                }
                let port = match args.get(1) {
                    Some(p) => Some(parse_port(line, name, p)?),
                    None => None,
                };
                let tcp = match args.get(2) {
                    Some(proto) => Some(is_tcp(line, name, proto)?),
                    None => None,
                };
                if self.remotes.len() == MAX_REMOTES {
                    return Err(at(
                        line,
                        format!(
                            "more than {MAX_REMOTES} `remote` lines; this client tries at most {MAX_REMOTES}"
                        ),
                    ));
                }
                self.remotes.push((line, args[0].clone(), port, tcp));
                Ok(())
            }
            "port" => {
                expect(line, name, &args, 1, 1)?;
                self.port = Some(parse_port(line, name, &args[0])?);
                Ok(())
            }
            "ca" | "cert" | "key" | "tls-crypt" => {
                let source = file_source(line, name, &args, inline, 1)?;
                let slot = match name {
                    "ca" => &mut self.ca,
                    "cert" => &mut self.cert,
                    "key" => &mut self.key,
                    _ => &mut self.tls_crypt,
                };
                set_material(slot, line, name, source)
            }
            "tls-auth" => {
                let source = file_source(line, name, &args, inline, 2)?;
                if let Some(direction) = args.get(1) {
                    self.tls_auth_direction = Some((parse_direction(line, name, direction)?, line));
                }
                set_material(&mut self.tls_auth, line, name, source)
            }
            "key-direction" => {
                expect(line, name, &args, 1, 1)?;
                self.key_direction = Some((parse_direction(line, name, &args[0])?, line));
                Ok(())
            }
            "auth" => {
                expect(line, name, &args, 1, 1)?;
                self.auth = Some((args[0].clone(), line));
                Ok(())
            }
            "verify-x509-name" => {
                expect(line, name, &args, 1, 2)?;
                match args.get(1).map(String::as_str) {
                    Some("name") if !args[0].trim().is_empty() => {
                        self.verify_x509_name = Some(args[0].clone());
                        Ok(())
                    }
                    Some("name") => Err(refused(line, name, "needs a non-empty name")),
                    None | Some("subject") => Err(refused(
                        line,
                        name,
                        "with the type `subject` (the default) is not supported; use `verify-x509-name <common name> name`",
                    )),
                    Some("name-prefix") => Err(refused(
                        line,
                        name,
                        "with the type `name-prefix` is not supported; use the type `name`",
                    )),
                    Some(_) => Err(refused(
                        line,
                        name,
                        "has an unknown type; use the type `name`",
                    )),
                }
            }
            "remote-cert-tls" => {
                // The client always requires the serverAuth key usage.
                expect(line, name, &args, 1, 1)?;
                if args[0] == "server" {
                    Ok(())
                } else {
                    Err(refused(
                        line,
                        name,
                        "is supported only as `remote-cert-tls server`",
                    ))
                }
            }
            "cipher" | "data-ciphers" => {
                expect(line, name, &args, 1, 1)?;
                if args[0]
                    .split(':')
                    .any(|c| c.eq_ignore_ascii_case(DATA_CIPHER))
                {
                    Ok(())
                } else {
                    Err(refused(
                        line,
                        name,
                        "must include AES-256-GCM, the only data cipher this client supports",
                    ))
                }
            }
            "auth-user-pass" => {
                let source = if inline.is_some() || !args.is_empty() {
                    Some(file_source(line, name, &args, inline, 1)?)
                } else {
                    expect(line, name, &args, 0, 1)?;
                    None
                };
                match (self.auth_user_pass.as_mut(), source) {
                    (None, source) => self.auth_user_pass = Some((line, source)),
                    (Some((_, slot @ Some(Source::Pending))), Some(Source::Inline(body))) => {
                        *slot = Some(Source::Inline(body));
                    }
                    (Some((_, Some(Source::Inline(_)))), Some(Source::Pending)) => {}
                    _ => return Err(refused(line, name, "is set twice")),
                }
                Ok(())
            }
            "reneg-sec" => {
                expect(line, name, &args, 1, 2)?;
                let seconds = args
                    .iter()
                    .map(|a| a.parse::<u32>())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| refused(line, name, "needs a number of seconds"))?;
                self.reneg_sec = Some(seconds[0]);
                Ok(())
            }
            "tun-mtu" => {
                expect(line, name, &args, 1, 1)?;
                match args[0].parse::<u16>() {
                    Ok(mtu) if MTU_RANGE.contains(&mtu) => {
                        self.mtu = Some(mtu);
                        Ok(())
                    }
                    _ => Err(refused(
                        line,
                        name,
                        "needs a number of bytes from 576 to 9000",
                    )),
                }
            }
            "redirect-gateway" => {
                // Only the session's own traffic is concerned: `def1`, `local`, the
                // `bypass-` flags and `block-local` are about routes of a host.
                for flag in &args {
                    match flag.as_str() {
                        "def1" | "local" | "autolocal" | "bypass-dhcp" | "bypass-dns"
                        | "block-local" => {}
                        "ipv6" => self.warn(
                            line,
                            "`redirect-gateway ipv6`: the tunnel carries only IPv4; IPv6 destinations stay unreachable",
                        ),
                        "!ipv4" => {
                            return Err(refused(
                                line,
                                name,
                                "with `!ipv4` is not supported: the tunnel carries only IPv4",
                            ));
                        }
                        _ => return Err(refused(line, name, "has an unknown flag")),
                    }
                }
                self.redirect_gateway = true;
                Ok(())
            }
            "tls-version-min" => {
                // The client negotiates TLS 1.2 or 1.3, never below.
                expect(line, name, &args, 1, 2)?;
                if args.get(1).is_some_and(|a| a != "or-highest") {
                    return Err(refused(
                        line,
                        name,
                        "takes only `or-highest` after the version",
                    ));
                }
                match args[0].as_str() {
                    "1.0" | "1.1" | "1.2" => Ok(()),
                    "1.3" => Err(refused(
                        line,
                        name,
                        "1.3 is not supported: this client also accepts TLS 1.2",
                    )),
                    _ => Err(refused(line, name, "names an unknown TLS version")),
                }
            }
            "compress" | "comp-lzo" => {
                expect(line, name, &args, 0, 1)?;
                let off = matches!(
                    (name, args.first().map(String::as_str)),
                    ("comp-lzo", Some("no")) | ("compress", None | Some("stub" | "stub-v2"))
                );
                if off {
                    self.warn(
                        line,
                        format!(
                            "{} (no compression) is ignored; a server that uses compression framing is refused at connect",
                            shown(name)
                        ),
                    );
                    Ok(())
                } else {
                    Err(refused(
                        line,
                        name,
                        "turns on compression, which this client does not support",
                    ))
                }
            }
            "setenv" => {
                expect(line, name, &args, 1, MAX_WORDS)?;
                if args[0] != "opt" {
                    self.warn(line, "`setenv` is ignored: this client runs no scripts");
                    return Ok(());
                }
                let Some((inner, rest)) = args[1..].split_first() else {
                    return Err(at(line, "`setenv opt` needs a directive"));
                };
                let inner = Item {
                    line,
                    name: inner.strip_prefix("--").unwrap_or(inner).to_owned(),
                    args: rest.to_vec(),
                    inline: None,
                };
                self.apply(inner, true)
            }
            "ignore-unknown-option" => {
                expect(line, name, &args, 1, MAX_WORDS)?;
                self.ignore_unknown.extend(args);
                Ok(())
            }
            _ => {
                if let Some(why) = ignored(name) {
                    self.warn(line, format!("{} {why}", shown(name)));
                    return Ok(());
                }
                if let Some(why) = refusal(name) {
                    return Err(refused(line, name, why));
                }
                let covered = optional || self.ignore_unknown.contains(name);
                if !covered {
                    Err(refused(
                        line,
                        name,
                        "is not supported; remove it, or name it in `ignore-unknown-option` if the connection works without it",
                    ))
                } else if is_security(name) {
                    Err(refused(
                        line,
                        name,
                        "is a security setting this client does not support; `ignore-unknown-option` and `setenv opt` cannot cover it",
                    ))
                } else {
                    self.warn(
                        line,
                        format!("{} is unknown and ignored as the file allows", shown(name)),
                    );
                    Ok(())
                }
            }
        }
    }

    /// Checks the directives together, reads the files and builds the table.
    fn finish(
        mut self,
        options: &ImportOptions<'_>,
        read: &mut ReadFile<'_>,
    ) -> Result<Imported, Error> {
        if self.remotes.is_empty() {
            return Err(Error::Profile(
                "no `remote` line: the server address is required".into(),
            ));
        }
        let port = self.port.unwrap_or(DEFAULT_PORT);
        let remotes = self
            .remotes
            .iter()
            .map(|(_, host, p, tcp)| {
                let p = p.unwrap_or(port);
                let scheme = if tcp.unwrap_or(self.tcp) {
                    "tcp://"
                } else {
                    ""
                };
                if host.contains(':') && !host.starts_with('[') {
                    format!("{scheme}[{host}]:{p}")
                } else {
                    format!("{scheme}{host}:{p}")
                }
            })
            .collect();
        let Some(ca) = self.ca.take() else {
            return Err(Error::Profile(
                "no `ca`: the server's CA certificate is required".into(),
            ));
        };
        match (&self.cert, &self.key) {
            (Some(cert), None) => return Err(at(cert.line, "`cert` is set without `key`")),
            (None, Some(key)) => return Err(at(key.line, "`key` is set without `cert`")),
            _ => {}
        }
        if let (Some(_), Some(auth)) = (&self.tls_crypt, &self.tls_auth) {
            return Err(at(
                auth.line,
                "both `tls-crypt` and `tls-auth` are set; a server uses one",
            ));
        }
        let mut tls_auth_digest = None;
        if let Some(material) = &self.tls_auth {
            match self.tls_auth_direction.or(self.key_direction) {
                Some((1, _)) => {}
                Some((_, line)) => {
                    return Err(at(
                        line,
                        "`tls-auth` with key direction 0 is the server's side; a client uses `key-direction 1`",
                    ));
                }
                None => {
                    return Err(at(
                        material.line,
                        "`tls-auth` needs `key-direction 1`; without a direction the key serves both directions, which this client does not support",
                    ));
                }
            }
            if let Some((digest, line)) = &self.auth {
                if parse_digest(digest).is_none() {
                    return Err(at(
                        *line,
                        "`auth` must be SHA1, SHA256 or SHA512 with `tls-auth`",
                    ));
                }
                tls_auth_digest = Some(digest.to_ascii_uppercase());
            }
        } else {
            if let Some((_, line)) = self.key_direction {
                self.warn(line, "`key-direction` is ignored without `tls-auth`");
            }
            if let Some((_, line)) = self.auth {
                self.warn(
                    line,
                    "`auth` is ignored without `tls-auth`: the data channel uses AES-256-GCM",
                );
            }
        }

        let auth_line = self.auth_user_pass.as_ref().map(|(line, _)| *line);
        if options.username.is_some() && auth_line.is_none() {
            return Err(Error::Profile(
                "--username is set, but the .ovpn has no `auth-user-pass`".into(),
            ));
        }
        if options.insecure_any_server_name {
            let why = match (auth_line, &self.verify_x509_name) {
                (None, _) => Some("the .ovpn sends no password (no `auth-user-pass`)"),
                (Some(_), Some(_)) => Some("the .ovpn pins the server with `verify-x509-name`"),
                (Some(_), None) => None,
            };
            if let Some(why) = why {
                return Err(Error::Profile(format!(
                    "--insecure-any-server-name is not needed: {why}; leave it out"
                )));
            }
        }
        let user_auth = match self.auth_user_pass.take() {
            Some((line, source)) => {
                let username = match (options.username, source) {
                    (Some(name), _) => name.to_owned(),
                    (None, Some(source)) => {
                        let raw = resolve(
                            Material { line, source },
                            "auth-user-pass",
                            AUTH_FILE_LIMIT,
                            read,
                        )?;
                        username_line(line, &raw)?
                    }
                    (None, None) => {
                        return Err(at(
                            line,
                            "`auth-user-pass` names no file to take the username from; pass --username",
                        ));
                    }
                };
                check_username(line, &username)?;
                Some(UserAuthSection {
                    username,
                    password_file: None,
                })
            }
            None => None,
        };
        if let Some(line) = auth_line
            && self.verify_x509_name.is_none()
            && !options.insecure_any_server_name
        {
            return Err(at(
                line,
                "`auth-user-pass` sends a password, and without `verify-x509-name <name> name` any server certificate from the CA would get it; add that line, or pass --insecure-any-server-name to accept any server the CA certified",
            ));
        }

        let name = options.name;
        // Which directive and line each written file comes from, to name them in errors.
        let mut origins = Vec::new();
        let mut files = Vec::new();
        let mut add = |material: Option<Material>,
                       directive: &'static str,
                       suffix: &str,
                       kind: FileKind|
         -> Result<Option<PathBuf>, Error> {
            let Some(material) = material else {
                return Ok(None);
            };
            let line = material.line;
            let contents = resolve(material, directive, kind.limit(), read)?;
            let file = format!("{name}.{suffix}");
            origins.push(Origin {
                file: file.clone(),
                directive,
                line,
            });
            files.push(ImportedFile {
                name: file.clone(),
                contents,
            });
            Ok(Some(PathBuf::from(file)))
        };
        let ca_file = add(Some(ca), "ca", "ca.crt", FileKind::Certificate)?.expect("ca is present");
        let cert_file = add(self.cert.take(), "cert", "crt", FileKind::Certificate)?;
        let key_file = add(self.key.take(), "key", "key", FileKind::PrivateKey)?;
        let tls_crypt_key_file = add(
            self.tls_crypt.take(),
            "tls-crypt",
            "tc.key",
            FileKind::StaticKey,
        )?;
        let tls_auth_key_file = add(
            self.tls_auth.take(),
            "tls-auth",
            "ta.key",
            FileKind::StaticKey,
        )?;

        let section = OpenVpnSection {
            remotes,
            ca_file,
            cert_file,
            key_file,
            verify_x509_name: self.verify_x509_name,
            insecure_any_server_name: options.insecure_any_server_name,
            tls_crypt_key_file,
            tls_auth_key_file,
            tls_auth_digest,
            reneg_sec: self.reneg_sec,
            mtu: self.mtu,
            redirect_gateway: self.redirect_gateway,
            allow_legacy: Vec::new(),
            user_auth,
        };
        check_loads(name, &section, &files, &origins)?;
        Ok(Imported {
            section,
            files,
            warnings: self.warnings,
        })
    }
}

/// The source of a file directive: its inline block, `[inline]` for a block still to
/// come, or a path. `max_args` counts the path and what may follow it.
fn file_source(
    line: usize,
    name: &str,
    args: &[String],
    inline: Option<Zeroizing<String>>,
    max_args: usize,
) -> Result<Source, Error> {
    if let Some(body) = inline {
        return Ok(Source::Inline(body));
    }
    expect(line, name, args, 1, max_args)?;
    Ok(match args[0].as_str() {
        "[inline]" => Source::Pending,
        path => Source::File(path.to_owned()),
    })
}

/// Sets a file directive once; `[inline]` and its block together count as one.
fn set_material(
    slot: &mut Option<Material>,
    line: usize,
    name: &str,
    source: Source,
) -> Result<(), Error> {
    match (slot.as_mut(), source) {
        (None, source) => *slot = Some(Material { line, source }),
        (Some(m), Source::Inline(body)) if matches!(m.source, Source::Pending) => {
            m.source = Source::Inline(body);
        }
        (Some(m), Source::Pending) if matches!(m.source, Source::Inline(_)) => {}
        _ => return Err(refused(line, name, "is set twice")),
    }
    Ok(())
}

fn parse_direction(line: usize, name: &str, value: &str) -> Result<u8, Error> {
    match value {
        "0" => Ok(0),
        "1" => Ok(1),
        _ => Err(refused(line, name, "needs the key direction 0 or 1")),
    }
}

/// The contents of a file directive, at most `limit` bytes.
fn resolve(
    material: Material,
    directive: &'static str,
    limit: usize,
    read: &mut ReadFile<'_>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let line = material.line;
    let contents = match material.source {
        Source::Inline(body) => Zeroizing::new(body.as_bytes().to_vec()),
        Source::Pending => {
            return Err(at(
                line,
                format!("`{directive} [inline]` has no `<{directive}>` block"),
            ));
        }
        Source::File(raw) => {
            let path = relative_path(&raw).map_err(|why| {
                at(
                    line,
                    format!(
                        "`{directive}`: {why} is refused; a file must sit directly beside the .ovpn"
                    ),
                )
            })?;
            read(&FileRequest {
                line,
                directive,
                path: &path,
                limit,
            })?
        }
    };
    if contents.len() > limit {
        return Err(at(
            line,
            format!("`{directive}` is larger than {limit} bytes"),
        ));
    }
    Ok(contents)
}

/// The first line of an `auth-user-pass` file or block: the username. The rest, the
/// password, is dropped.
fn username_line(line: usize, raw: &[u8]) -> Result<String, Error> {
    let first = raw.split(|&b| b == b'\n').next().unwrap_or_default();
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    match std::str::from_utf8(first) {
        Ok(name) if !name.is_empty() => Ok(name.to_owned()),
        Ok(_) => Err(at(
            line,
            "`auth-user-pass`: the first line, the username, is empty",
        )),
        Err(_) => Err(at(line, "`auth-user-pass`: the username is not UTF-8 text")),
    }
}

/// The rule `OpenVpnConfig::validate` applies to a username, checked here so the error
/// can name the line: 1 to [`MAX_CREDENTIAL_LEN`] bytes, no control characters.
fn check_username(line: usize, username: &str) -> Result<(), Error> {
    if username.is_empty()
        || username.len() > MAX_CREDENTIAL_LEN
        || username.chars().any(char::is_control)
    {
        return Err(at(
            line,
            format!(
                "`auth-user-pass`: the username must be 1 to {MAX_CREDENTIAL_LEN} bytes without control characters"
            ),
        ));
    }
    Ok(())
}

/// A path from a file directive as one plain component, a file directly in the
/// `.ovpn`'s directory, checked the same on every OS: `/` and `\` both separate, and a
/// root, `..`, a drive, a stream (`:`), a UNC or device path, a Windows device name, a
/// hidden component (starting with `.`, such as `.git` or `.ssh`), a component ending
/// in `.` or a space (which Windows strips) and a subdirectory are refused. The error
/// says which rule, never the path.
fn relative_path(raw: &str) -> Result<PathBuf, &'static str> {
    if raw.starts_with(['/', '\\']) {
        return Err("an absolute or network (UNC) path");
    }
    if raw.contains(':') {
        return Err("a drive, device or stream path");
    }
    if raw.chars().any(char::is_control) {
        return Err("a path with control characters");
    }
    let mut path = PathBuf::new();
    for part in raw.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => return Err("a path with a `..` component"),
            _ => {}
        }
        if part.starts_with('.') {
            return Err("a path with a hidden component (starting with `.`)");
        }
        if part.ends_with(['.', ' ']) {
            return Err("a path with a component ending in `.` or a space");
        }
        let folded = part.to_ascii_lowercase();
        let stem = folded.split('.').next().unwrap_or_default().trim_end();
        if DEVICE_NAMES.contains(&stem) || stem == "conin$" || stem == "conout$" {
            return Err("a Windows device name");
        }
        path.push(part);
    }
    if path.as_os_str().is_empty() {
        return Err("an empty path");
    }
    if path.components().count() > 1 {
        return Err("a path into a subdirectory");
    }
    Ok(path)
}

/// How `VpnError::Config` starts its message.
const CONFIG_PREFIX: &str = "invalid configuration: ";

/// A written file and the directive it comes from.
struct Origin {
    file: String,
    directive: &'static str,
    line: usize,
}

/// Builds the connect configuration from `section` and the in-memory `files`, as
/// loading the written profile would. An error about a file is reported against the
/// directive and line it came from.
fn check_loads(
    name: &str,
    section: &OpenVpnSection,
    files: &[ImportedFile],
    origins: &[Origin],
) -> Result<(), Error> {
    let profile = Profile {
        name: name.to_owned(),
        protocol: "openvpn".to_owned(),
        dir: PathBuf::new(),
        allow_outside_secrets: false,
        accept_new_address: false,
        reconnect: None,
        section: ProfileSection::OpenVpn(section.clone()),
    };
    let result = profile.connect_config_with(&mut |path, field, kind| {
        let file = files
            .iter()
            .find(|f| path.file_name() == Some(std::ffi::OsStr::new(&f.name)))
            .ok_or_else(|| Error::Profile(format!("{field}: no imported file")))?;
        if file.contents.len() > kind.limit() {
            return Err(kind.too_large(path));
        }
        Ok(file.contents.clone())
    });
    result
        .map(drop)
        .map_err(|e| with_origin(e, name, section, origins))
}

/// Rewrites a profile error about a generated file or its field into one naming the
/// `.ovpn` directive and line. The rule text is kept: it never quotes file contents.
fn with_origin(e: Error, name: &str, section: &OpenVpnSection, origins: &[Origin]) -> Error {
    let Error::Profile(message) = &e else {
        return e;
    };
    let field_of = |origin: &Origin| -> Option<&'static str> {
        let file = Path::new(&origin.file);
        [
            ("ca_file", Some(section.ca_file.as_path())),
            ("cert_file", section.cert_file.as_deref()),
            ("key_file", section.key_file.as_deref()),
            ("tls_crypt_key_file", section.tls_crypt_key_file.as_deref()),
            ("tls_auth_key_file", section.tls_auth_key_file.as_deref()),
        ]
        .into_iter()
        .find(|(_, path)| *path == Some(file))
        .map(|(field, _)| field)
    };
    let field_prefix = format!("invalid profile {name}: ");
    for origin in origins {
        // Errors from reading or parsing a file name its path, which ends in the name;
        // errors from the configuration check name the profile field.
        let rest = message
            .split_once(origin.file.as_str())
            .map(|(_, rest)| rest)
            .or_else(|| {
                let field = field_of(origin)?;
                let detail = message.strip_prefix(&field_prefix)?;
                let detail = detail.strip_prefix(CONFIG_PREFIX).unwrap_or(detail);
                detail.strip_prefix(field)?.strip_prefix(':')
            });
        if let Some(rest) = rest {
            let rest = rest.trim_start_matches(':').trim_start();
            let rest = rest.strip_prefix(CONFIG_PREFIX).unwrap_or(rest);
            return at(origin.line, format!("`{}`: {rest}", origin.directive));
        }
    }
    e
}

#[cfg(test)]
mod tests;
