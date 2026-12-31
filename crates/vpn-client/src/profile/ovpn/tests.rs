use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::*;
use crate::testing::pki::profile_pki;

const NAME: &str = "office";

/// A client config with inline CA, certificate and key, then `extra`.
fn with_pki(extra: &str) -> String {
    let pki = profile_pki();
    format!(
        "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nnobind\n\
         <ca>\n{}</ca>\n<cert>\n{}</cert>\n<key>\n{}</key>\n{extra}",
        pki.ca_pem, pki.client_cert_pem, pki.client_key_pem
    )
}

/// `line N:` for the `n`th line after those of `with_pki("")`.
fn line(n: usize) -> String {
    format!("line {}:", with_pki("").lines().count() + 1 + n)
}

fn options() -> ImportOptions<'static> {
    ImportOptions {
        name: NAME,
        insecure_any_server_name: false,
        username: None,
    }
}

/// Imports `text`, serving file directives from `files` and recording each request.
fn import_files(
    text: &str,
    options: &ImportOptions<'_>,
    files: &[(&str, &[u8])],
) -> (Result<Imported, Error>, Vec<(String, PathBuf)>) {
    let mut asked = Vec::new();
    let result = import(text.as_bytes(), options, &mut |req: &FileRequest<'_>| {
        asked.push((req.directive.to_owned(), req.path.to_owned()));
        files
            .iter()
            .find(|(p, _)| Path::new(p) == req.path)
            .map(|(_, c)| Zeroizing::new(c.to_vec()))
            .ok_or_else(|| Error::Profile("no such test file".into()))
    });
    (result, asked)
}

fn ok(text: &str) -> Imported {
    import_files(text, &options(), &[]).0.expect("import")
}

fn err(text: &str) -> String {
    err_with(text, &options())
}

fn err_with(text: &str, options: &ImportOptions<'_>) -> String {
    match import_files(text, options, &[]).0 {
        Ok(_) => panic!("import succeeded"),
        Err(e) => e.to_string(),
    }
}

fn contents<'a>(imported: &'a Imported, file: &str) -> &'a [u8] {
    &imported
        .files
        .iter()
        .find(|f| f.name == file)
        .unwrap_or_else(|| panic!("{file} missing"))
        .contents
}

#[test]
fn inline_blocks_become_files_named_after_the_profile() {
    let pki = profile_pki();
    let imported = ok(&with_pki(""));
    let s = &imported.section;
    assert_eq!(s.remotes, ["vpn.example.com:1194"]);
    assert_eq!(s.ca_file, Path::new("office.ca.crt"));
    assert_eq!(s.cert_file.as_deref(), Some(Path::new("office.crt")));
    assert_eq!(s.key_file.as_deref(), Some(Path::new("office.key")));
    // Inline blocks are read line by line, so they come out with `\n` endings
    // whatever the generator used (`\r\n` on Windows).
    for (file, pem) in [
        ("office.ca.crt", &pki.ca_pem),
        ("office.crt", &pki.client_cert_pem),
        ("office.key", &pki.client_key_pem),
    ] {
        assert_eq!(
            contents(&imported, file),
            pem.replace("\r\n", "\n").as_bytes()
        );
    }
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let debug = format!("{imported:?}");
    assert!(!debug.contains("PRIVATE KEY"), "{debug}");
}

#[test]
fn the_tokenizer_follows_openvpn_quoting_and_comments() {
    let pki = profile_pki();
    let text = format!(
        "\u{feff}# comment\r\n; another\r\n  --client  \r\nremote \"vpn one.example\" 1194 # trailing\r\n\
         verify-x509-name 'server \"q\"' name\nremote vpn\\ two.example 1195 ;x\n\
         <ca>\n{}</ca>\n<cert>\n{}  </cert>\n<key>\n{}</key>\n",
        pki.ca_pem.replace('\n', "\r\n"),
        pki.client_cert_pem,
        pki.client_key_pem
    );
    // Host names with spaces are refused by the configuration check, after parsing.
    let e = err(&text);
    assert!(
        e.contains("line 4: `remote` has an invalid host name"),
        "{e}"
    );

    let items = tokenize("a \"b\\\"c\" 'd\\e' f#g #h\n").unwrap();
    assert_eq!(items[0].name, "a");
    assert_eq!(items[0].args, ["b\"c", "d\\e", "f#g"]);
    assert!(split_line("x \"open").is_err());
    assert!(split_line("x 'open").is_err());
    assert!(split_line("x end\\").is_err());
    assert_eq!(split_line("x \"\"").unwrap(), ["x", ""]);
    let e = err(&with_pki(&format!("remote{}\n", " h".repeat(16))));
    assert!(
        e.contains(&line(0)) && e.contains("more than 16 words"),
        "{e}"
    );
    assert!(err(&with_pki("remote \"h\n")).contains("quote is not closed"));
}

#[test]
fn an_unclosed_block_is_refused_without_quoting_it() {
    let e = err("client\n<key>\nSECRETKEYTEXT\n");
    assert!(
        e.contains("line 2:") && e.contains("`key` is not closed"),
        "{e}"
    );
    assert!(!e.contains("SECRETKEYTEXT"), "{e}");
}

#[test]
fn errors_never_quote_values_or_key_fragments() {
    let e = err(&with_pki("ZmFrZWtleQ\n"));
    assert!(e.contains("an unrecognized directive"), "{e}");
    assert!(!e.contains("ZmFrZWtleQ"), "{e}");
    // A lowercase hex line of a static key pasted without its header.
    let hex = "e3b0c44298fc1c149afbf4c8996fb924";
    let e = err(&with_pki(&format!("{hex}\n")));
    assert!(e.contains("an unrecognized directive"), "{e}");
    assert!(!e.contains(hex), "{e}");
    assert_eq!(shown(hex), "an unrecognized directive");
    assert_eq!(shown("deadbeef"), "an unrecognized directive");
    assert_eq!(shown("cd"), "`cd`");
    assert_eq!(shown("fragment"), "`fragment`");
    assert_eq!(shown("tls-version-min"), "`tls-version-min`");
    let e = err(&with_pki("verify-x509-name SECRETNAME subject\n"));
    assert!(!e.contains("SECRETNAME"), "{e}");
    let e = err(&with_pki("remote SECRETHOST 99999\n"));
    assert!(!e.contains("SECRETHOST"), "{e}");
    let bad_ca =
        "client\nremote h 1\n<ca>\nSECRETPEM\n</ca>\n<cert>\nx\n</cert>\n<key>\ny\n</key>\n";
    let e = err(bad_ca);
    assert!(!e.contains("SECRETPEM"), "{e}");
}

#[test]
fn remotes_keep_their_order_ports_and_protocols() {
    let imported = ok(&with_pki(
        "port 443\nremote b.example\nremote 2001:db8::1 1195 udp6\nremote 192.0.2.1 1196 udp4\n",
    ));
    assert_eq!(
        imported.section.remotes,
        [
            "vpn.example.com:1194",
            "b.example:443",
            "[2001:db8::1]:1195",
            "192.0.2.1:1196"
        ]
    );
    // `port` applies to every remote without a port, wherever it appears.
    let imported = ok(&with_pki("remote c.example\nport 1300\n"));
    assert_eq!(imported.section.remotes[1], "c.example:1300");
    let imported = ok(&with_pki("").replace("remote vpn.example.com 1194", "remote d.example"));
    assert_eq!(imported.section.remotes, ["d.example:1194"]);

    let e = err(&with_pki(&"remote x 1\n".repeat(8)));
    assert!(
        e.contains(&line(7)) && e.contains("more than 8 `remote`"),
        "{e}"
    );
    assert!(err(&with_pki("remote x 0\n")).contains("`remote` needs a port"));
    assert!(err(&with_pki("port x\n")).contains("`port` needs a port"));
    assert!(err(&with_pki("remote\n")).contains("`remote` takes 1 to 3 parameters"));
    let e = err(&with_pki("").replace("remote vpn.example.com 1194\n", ""));
    assert!(e.contains("no `remote` line"), "{e}");
}

#[test]
fn a_remote_uses_its_own_transport_or_the_common_one() {
    // `proto` applies to every remote that names none, wherever it appears.
    let imported = ok(&with_pki(
        "remote b.example 443 udp\nremote 2001:db8::1 443 tcp6\nproto tcp-client\n",
    ));
    assert_eq!(
        imported.section.remotes,
        [
            "tcp://vpn.example.com:1194",
            "b.example:443",
            "tcp://[2001:db8::1]:443"
        ]
    );
    let imported = ok(&with_pki("remote b.example 443 tcp\n"));
    assert_eq!(
        imported.section.remotes,
        ["vpn.example.com:1194", "tcp://b.example:443"]
    );
}

#[test]
fn only_client_transports_and_tun_are_accepted() {
    ok(&with_pki(
        "proto udp4\nproto udp6\ndev tun0\ndev-type tun\n",
    ));
    for (input, why) in [
        ("proto tcp-server", "`proto` names a server"),
        ("proto sctp", "unknown transport"),
        ("remote h 1 tcp6-server", "`remote` names a server"),
        ("remote h 1 http", "unknown transport"),
        ("dev tap", "`dev` tap"),
        ("dev-type tap", "`dev-type` tap"),
        ("dev null", "unknown device type"),
    ] {
        let e = err(&with_pki(&format!("{input}\n")));
        assert!(e.contains(&line(0)) && e.contains(why), "{input}: {e}");
    }
}

#[test]
fn ca_is_required_and_cert_needs_key() {
    let pki = profile_pki();
    let e = err("client\nremote h 1\n");
    assert!(e.contains("no `ca`"), "{e}");
    let text = format!(
        "remote h 1\n<ca>\n{}</ca>\n<cert>\n{}</cert>\n",
        pki.ca_pem, pki.client_cert_pem
    );
    assert!(err(&text).contains("`cert` is set without `key`"));
    let text = format!(
        "remote h 1\n<ca>\n{}</ca>\n<key>\n{}</key>\n",
        pki.ca_pem, pki.client_key_pem
    );
    assert!(err(&text).contains("`key` is set without `cert`"));
    let e = err(&with_pki("ca other.crt\n"));
    assert!(
        e.contains(&line(0)) && e.contains("`ca` is set twice"),
        "{e}"
    );
}

#[test]
fn file_directives_are_read_through_the_callback() {
    let pki = profile_pki();
    let text = "client\nremote h 1194\nca ca.crt\ncert \"./client.crt\"\nkey .\\\\client.key\ntls-crypt tc.key\n";
    let files: [(&str, &[u8]); 4] = [
        ("ca.crt", pki.ca_pem.as_bytes()),
        ("client.crt", pki.client_cert_pem.as_bytes()),
        ("client.key", pki.client_key_pem.as_bytes()),
        ("tc.key", pki.static_key.as_bytes()),
    ];
    let (result, asked) = import_files(text, &options(), &files);
    let imported = result.expect("import");
    assert_eq!(
        asked,
        [
            ("ca".to_owned(), PathBuf::from("ca.crt")),
            ("cert".to_owned(), PathBuf::from("client.crt")),
            ("key".to_owned(), PathBuf::from("client.key")),
            ("tls-crypt".to_owned(), PathBuf::from("tc.key")),
        ]
    );
    assert_eq!(
        imported.section.tls_crypt_key_file.as_deref(),
        Some(Path::new("office.tc.key"))
    );
    assert_eq!(
        contents(&imported, "office.tc.key"),
        pki.static_key.as_bytes()
    );
}

#[test]
fn paths_outside_the_ovpn_directory_are_refused_before_any_read() {
    for (path, why) in [
        ("/etc/ssl/ca.crt", "absolute or network (UNC) path"),
        (
            "\\\\\\\\server\\\\share\\\\ca.crt",
            "absolute or network (UNC) path",
        ),
        ("//server/share/ca.crt", "absolute or network (UNC) path"),
        ("../ca.crt", "`..` component"),
        ("keys/../../ca.crt", "`..` component"),
        ("C:ca.crt", "drive, device or stream path"),
        ("C:\\\\ca.crt", "drive, device or stream path"),
        ("ca.crt:stream", "drive, device or stream path"),
        ("keys/NUL.crt", "Windows device name"),
        ("com1", "Windows device name"),
        ("./", "empty path"),
    ] {
        let text = format!("client\nremote h 1\nca {path}\n");
        let (result, asked) = import_files(&text, &options(), &[]);
        let e = result.unwrap_err().to_string();
        assert!(
            e.contains("line 3: `ca`: ")
                && e.contains(why)
                && e.contains("directly beside the .ovpn"),
            "{path}: {e}"
        );
        assert!(asked.is_empty(), "{path}: read {asked:?}");
    }
}

#[test]
fn an_inline_marker_takes_the_block() {
    let pki = profile_pki();
    let text = with_pki(&format!(
        "tls-auth [inline] 1\n<tls-auth>\n{}</tls-auth>\n",
        pki.static_key
    ));
    let imported = ok(&text);
    assert_eq!(
        contents(&imported, "office.ta.key"),
        pki.static_key.as_bytes()
    );
    let e = err(&with_pki("tls-auth [inline] 1\n"));
    assert!(
        e.contains(&line(0)) && e.contains("no `<tls-auth>` block"),
        "{e}"
    );
}

#[test]
fn tls_auth_needs_key_direction_one() {
    let pki = profile_pki();
    let block = format!("<tls-auth>\n{}</tls-auth>\n", pki.static_key);

    let imported = ok(&with_pki(&format!("key-direction 1\n{block}auth sha256\n")));
    let s = &imported.section;
    assert_eq!(
        s.tls_auth_key_file.as_deref(),
        Some(Path::new("office.ta.key"))
    );
    assert_eq!(s.tls_auth_digest.as_deref(), Some("SHA256"));
    let imported = ok(&with_pki(&format!("{block}key-direction 1\n")));
    assert_eq!(imported.section.tls_auth_digest, None);

    let e = err(&with_pki(&format!("{block}key-direction 0\n")));
    let lines = block.lines().count();
    assert!(e.contains(&line(lines)), "{e}");
    assert!(e.contains("key direction 0 is the server's side"), "{e}");
    let e = err(&with_pki(&block));
    assert!(
        e.contains(&line(0)) && e.contains("needs `key-direction 1`"),
        "{e}"
    );
    let e = err(&with_pki("key-direction 2\n"));
    assert!(e.contains("needs the key direction 0 or 1"), "{e}");
    let e = err(&with_pki(&format!("key-direction 1\n{block}auth MD5\n")));
    assert!(e.contains("`auth` must be SHA1, SHA256 or SHA512"), "{e}");
    let e = err(&with_pki(&format!(
        "key-direction 1\n{block}<tls-crypt>\n{}</tls-crypt>\n",
        pki.static_key
    )));
    assert!(e.contains("both `tls-crypt` and `tls-auth`"), "{e}");
}

#[test]
fn tls_auth_takes_its_direction_on_its_own_line() {
    let pki = profile_pki();
    let text = "client\nremote h 1194\nca ca.crt\ncert c.crt\nkey c.key\ntls-auth ta.key 1\n";
    let files: [(&str, &[u8]); 4] = [
        ("ca.crt", pki.ca_pem.as_bytes()),
        ("c.crt", pki.client_cert_pem.as_bytes()),
        ("c.key", pki.client_key_pem.as_bytes()),
        ("ta.key", pki.static_key.as_bytes()),
    ];
    let imported = import_files(text, &options(), &files).0.expect("import");
    assert!(imported.section.tls_auth_key_file.is_some());
    let e = import_files(&text.replace("ta.key 1", "ta.key 0"), &options(), &files)
        .0
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("line 6:") && e.contains("key direction 0"),
        "{e}"
    );
}

#[test]
fn auth_and_key_direction_without_tls_auth_are_ignored_with_a_warning() {
    let imported = ok(&with_pki("auth SHA512\nkey-direction 1\n"));
    assert_eq!(imported.section.tls_auth_digest, None);
    assert_eq!(imported.warnings.len(), 2, "{:?}", imported.warnings);
    assert!(
        imported
            .warnings
            .iter()
            .any(|w| w.starts_with(&format!("{} `auth`", line(0))))
    );
    assert!(
        imported
            .warnings
            .iter()
            .any(|w| w.starts_with(&format!("{} `key-direction`", line(1))))
    );
}

#[test]
fn verify_x509_name_accepts_only_the_name_type() {
    let imported = ok(&with_pki("verify-x509-name vpn.example.com name\n"));
    assert_eq!(
        imported.section.verify_x509_name.as_deref(),
        Some("vpn.example.com")
    );
    for (input, why) in [
        (
            "verify-x509-name C=US,CN=vpn",
            "type `subject` (the default)",
        ),
        (
            "verify-x509-name CN=vpn subject",
            "type `subject` (the default)",
        ),
        ("verify-x509-name vpn name-prefix", "type `name-prefix`"),
        ("verify-x509-name vpn other", "unknown type"),
        ("verify-x509-name \"\" name", "non-empty name"),
    ] {
        let e = err(&with_pki(&format!("{input}\n")));
        assert!(
            e.contains(&format!("{} `verify-x509-name`", line(0))) && e.contains(why),
            "{input}: {e}"
        );
    }
}

#[test]
fn remote_cert_tls_and_ciphers() {
    ok(&with_pki(
        "remote-cert-tls server\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\ncipher aes-256-gcm\ntls-version-min 1.2 or-highest\n",
    ));
    for (input, why) in [
        ("remote-cert-tls client", "only as `remote-cert-tls server`"),
        (
            "data-ciphers AES-128-GCM:CHACHA20-POLY1305",
            "must include AES-256-GCM",
        ),
        ("cipher AES-256-CBC", "must include AES-256-GCM"),
        ("tls-version-min 1.3", "1.3 is not supported"),
        ("tls-version-min 1.2 maybe", "only `or-highest`"),
    ] {
        let e = err(&with_pki(&format!("{input}\n")));
        assert!(e.contains(&line(0)) && e.contains(why), "{input}: {e}");
    }
}

#[test]
fn auth_user_pass_takes_the_username_from_its_file_and_never_the_password() {
    let text = with_pki("auth-user-pass creds.txt\nauth-nocache\nverify-x509-name vpn name\n");
    let files: [(&str, &[u8]); 1] = [("creds.txt", b"alice\r\nSECRETPASSWORD\r\n")];
    let (result, asked) = import_files(&text, &options(), &files);
    let imported = result.expect("import");
    assert_eq!(
        asked,
        [("auth-user-pass".to_owned(), PathBuf::from("creds.txt"))]
    );
    let auth = imported.section.user_auth.as_ref().expect("user_auth");
    assert_eq!(auth.username, "alice");
    assert_eq!(auth.password_file, None);
    assert_eq!(imported.files.len(), 3);
    for file in &imported.files {
        assert!(
            !file.contents.windows(6).any(|w| w == b"SECRET"),
            "{}",
            file.name
        );
    }

    let imported = ok(&with_pki(
        "<auth-user-pass>\nbob\nSECRETPASSWORD\n</auth-user-pass>\nverify-x509-name vpn name\n",
    ));
    assert_eq!(imported.section.user_auth.unwrap().username, "bob");

    // --username replaces the file's username and is the only source without a file.
    let with_name = ImportOptions {
        username: Some("carol"),
        ..options()
    };
    let imported = import_files(&text, &with_name, &[]).0.expect("import");
    assert_eq!(imported.section.user_auth.unwrap().username, "carol");
    let text = with_pki("auth-user-pass\nverify-x509-name vpn name\n");
    let e = err(&text);
    assert!(e.contains(&line(0)) && e.contains("pass --username"), "{e}");
    let imported = import_files(&text, &with_name, &[]).0.expect("import");
    assert_eq!(imported.section.user_auth.unwrap().username, "carol");

    let e = err(&with_pki(
        "<auth-user-pass>\n\npw\n</auth-user-pass>\nverify-x509-name v name\n",
    ));
    assert!(e.contains("the username, is empty"), "{e}");
    let e = err_with(
        &with_pki("auth-user-pass a\nauth-user-pass b\n"),
        &with_name,
    );
    assert!(e.contains("`auth-user-pass` is set twice"), "{e}");
}

#[test]
fn a_password_without_a_pinned_server_name_needs_the_insecure_flag() {
    let text = with_pki("<auth-user-pass>\nalice\n</auth-user-pass>\n");
    let e = err(&text);
    assert!(
        e.contains(&line(0)) && e.contains("--insecure-any-server-name"),
        "{e}"
    );
    let insecure = ImportOptions {
        insecure_any_server_name: true,
        ..options()
    };
    let imported = import_files(&text, &insecure, &[]).0.expect("import");
    assert!(imported.section.insecure_any_server_name);
    assert!(!ok(&with_pki("")).section.insecure_any_server_name);
}

#[test]
fn reneg_sec_and_tun_mtu_are_mapped() {
    let imported = ok(&with_pki("reneg-sec 600 300\ntun-mtu 1300\nauth-nocache\n"));
    assert_eq!(imported.section.reneg_sec, Some(600));
    assert_eq!(imported.section.mtu, Some(1300));
    assert!(err(&with_pki("reneg-sec -1\n")).contains("number of seconds"));
    assert!(err(&with_pki("tun-mtu 70000\n")).contains("number of bytes"));
    let e = err(&with_pki("tun-mtu 100\n"));
    assert!(
        e.contains(&line(0)) && e.contains("from 576 to 9000"),
        "{e}"
    );
}

#[test]
fn directives_without_effect_are_ignored_with_a_warning() {
    let lines = [
        "keepalive 10 60",
        "explicit-exit-notify 1",
        "persist-key",
        "persist-tun",
        "resolv-retry infinite",
        "verb 3",
        "mute 20",
        "sndbuf 0",
        "rcvbuf 0",
        "script-security 2",
        "up /etc/openvpn/update-resolv-conf",
        "down /etc/openvpn/update-resolv-conf",
        "setenv PATH /usr/bin",
        "comp-lzo no",
        "compress",
        "compress stub-v2",
        "allow-compression no",
    ];
    let imported = ok(&with_pki(&(lines.join("\n") + "\n")));
    assert_eq!(
        imported.warnings.len(),
        lines.len(),
        "{:?}",
        imported.warnings
    );
    for (i, warning) in imported.warnings.iter().enumerate() {
        assert!(warning.starts_with(&line(i)), "{warning}");
        assert!(!warning.contains("/etc/openvpn"), "{warning}");
    }
}

#[test]
fn unsupported_directives_are_refused_by_name() {
    for (input, why) in [
        ("tls-crypt-v2 v2.key", "`tls-crypt-v2` is not supported"),
        ("secret static.key", "`secret` (static-key mode)"),
        (
            "http-proxy proxy.example 8080",
            "`http-proxy` is not supported",
        ),
        (
            "socks-proxy proxy.example",
            "`socks-proxy` is not supported",
        ),
        ("pkcs12 client.p12", "`pkcs12` is not supported"),
        (
            "pkcs11-providers /lib/p11.so",
            "`pkcs11-providers` is not supported",
        ),
        (
            "static-challenge \"OTP\" 1",
            "`static-challenge` is not supported",
        ),
        (
            "ifconfig 10.0.0.2 255.255.255.0",
            "`ifconfig` may only be pushed",
        ),
        ("peer-id 3", "`peer-id` may only be pushed"),
        ("comp-lzo", "turns on compression"),
        ("comp-lzo yes", "turns on compression"),
        ("compress lz4-v2", "turns on compression"),
        (
            "redirect-gateway def2",
            "`redirect-gateway` has an unknown flag",
        ),
        (
            "<connection>\nremote h 1\n</connection>",
            "`connection` is not supported",
        ),
        (
            "<tls-crypt-v2>\nx\n</tls-crypt-v2>",
            "`tls-crypt-v2` is not supported",
        ),
        (
            "<extra-certs>\nx\n</extra-certs>",
            "inline block `extra-certs` is not supported",
        ),
        ("client extra", "`client` takes no parameters"),
    ] {
        let e = err(&with_pki(&format!("{input}\n")));
        assert!(e.contains(&line(0)) && e.contains(why), "{input}: {e}");
    }
}

#[test]
fn ignore_unknown_option_and_setenv_opt_cover_only_unknown_harmless_directives() {
    let imported = ok(&with_pki(
        "ignore-unknown-option register-dns ip-win32 register-dns\nregister-dns\nip-win32 dynamic\nsetenv opt connect-retry-max 3\nsetenv opt verify-x509-name vpn name\n",
    ));
    assert_eq!(imported.warnings.len(), 3, "{:?}", imported.warnings);
    assert_eq!(imported.section.verify_x509_name.as_deref(), Some("vpn"));

    for (lines, why) in [
        (
            "setenv opt verify-x509-name CN=vpn subject",
            "type `subject`",
        ),
        (
            "ignore-unknown-option verify-x509-name\nverify-x509-name vpn",
            "type `subject`",
        ),
        (
            "ignore-unknown-option tls-cipher\ntls-cipher DEFAULT",
            "`tls-cipher` is a security setting",
        ),
        (
            "setenv opt verify-hash ab:cd",
            "`verify-hash` is a security setting",
        ),
        (
            "setenv opt data-ciphers-fallback BF-CBC",
            "`data-ciphers-fallback` is a security setting",
        ),
        (
            "setenv opt http-proxy p 8080",
            "`http-proxy` is not supported",
        ),
        ("setenv opt tls-version-min 1.3", "1.3 is not supported"),
        (
            "ignore-unknown-option peer-id\npeer-id 1",
            "may only be pushed",
        ),
        ("setenv opt", "`setenv opt` needs a directive"),
    ] {
        let e = err(&with_pki(&format!("{lines}\n")));
        assert!(e.contains(why), "{lines}: {e}");
    }
}

#[test]
fn redirect_gateway_becomes_a_full_tunnel() {
    assert!(!ok(&with_pki("")).section.redirect_gateway);
    for line in [
        "redirect-gateway",
        "redirect-gateway def1",
        "redirect-gateway autolocal def1 bypass-dhcp bypass-dns block-local",
        "setenv opt redirect-gateway def1",
    ] {
        let imported = ok(&with_pki(&format!("{line}\n")));
        assert!(imported.section.redirect_gateway, "{line}");
        assert!(!imported.section.redirect_gateway_ipv6, "{line}");
        assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    }
    for (line, ipv4) in [
        ("redirect-gateway def1 ipv6", true),
        ("redirect-gateway ipv6 !ipv4", false),
    ] {
        let imported = ok(&with_pki(&format!("{line}\n")));
        assert_eq!(imported.section.redirect_gateway, ipv4, "{line}");
        assert!(imported.section.redirect_gateway_ipv6, "{line}");
        assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    }
}

#[test]
fn routing_and_dns_directives_are_refused_whatever_covers_them() {
    for directive in [
        "route 10.0.0.0 255.0.0.0",
        "route-ipv6 2001:db8::/32",
        "dhcp-option DNS 10.8.0.1",
        "pull-filter ignore redirect-gateway",
        "route-nopull",
        "block-outside-dns",
    ] {
        let name = directive.split(' ').next().unwrap();
        for lines in [
            directive.to_owned(),
            format!("setenv opt {directive}"),
            format!("ignore-unknown-option {name}\n{directive}"),
        ] {
            let e = err(&with_pki(&format!("{lines}\n")));
            assert!(
                e.contains(&format!(
                    "`{name}` is not supported: routes and DNS servers"
                )) && !e.contains("10.")
                    && !e.contains("2001:"),
                "{lines}: {e}"
            );
        }
    }
}

#[test]
fn ignore_unknown_option_is_a_set() {
    let names = ["a-x"; 15].join(" ");
    let imported = ok(&with_pki(&format!(
        "ignore-unknown-option {names}\nignore-unknown-option {names}\na-x\n"
    )));
    assert_eq!(imported.warnings.len(), 1, "{:?}", imported.warnings);
}

#[test]
fn hidden_and_windows_unsafe_components_are_refused_before_any_read() {
    for (path, why) in [
        (".git-credentials", "hidden component"),
        ("keys/.ssh/id", "hidden component"),
        (".../ca.crt", "hidden component"),
        ("keys./ca.crt", "ending in `.` or a space"),
        ("keys /ca.crt", "ending in `.` or a space"),
        ("ca.crt.", "ending in `.` or a space"),
    ] {
        let text = format!("client\nremote h 1\nca \"{path}\"\n");
        let (result, asked) = import_files(&text, &options(), &[]);
        let e = result.unwrap_err().to_string();
        assert!(
            e.contains("line 3: `ca`: ") && e.contains(why),
            "{path}: {e}"
        );
        assert!(asked.is_empty(), "{path}: read {asked:?}");
    }
}

#[test]
fn an_auth_user_pass_file_must_sit_beside_the_ovpn() {
    let with_pki_text = |path: &str| {
        with_pki(&format!(
            "auth-user-pass {path}\nverify-x509-name vpn name\n"
        ))
    };
    for (path, why) in [
        ("keys/creds.txt", "subdirectory"),
        (".git-credentials", "hidden component"),
    ] {
        let (result, asked) = import_files(&with_pki_text(path), &options(), &[]);
        let e = result.unwrap_err().to_string();
        assert!(
            e.contains(&format!("{} `auth-user-pass`: ", line(0))) && e.contains(why),
            "{path}: {e}"
        );
        assert!(asked.is_empty(), "{path}: read {asked:?}");
    }
}

/// A hostile `.ovpn` must not reach into a subdirectory, such as `certs/` under the
/// home directory, for another identity's certificate and key, or any other file.
#[test]
fn every_file_directive_must_sit_beside_the_ovpn() {
    let pki = profile_pki();
    let files: [(&str, &[u8]); 5] = [
        ("ca.crt", pki.ca_pem.as_bytes()),
        ("client.crt", pki.client_cert_pem.as_bytes()),
        ("client.key", pki.client_key_pem.as_bytes()),
        ("tc.key", pki.static_key.as_bytes()),
        ("certs/me.pem", pki.client_cert_pem.as_bytes()),
    ];
    let base = [
        ("ca", "ca.crt"),
        ("cert", "client.crt"),
        ("key", "client.key"),
        ("tls-crypt", "tc.key"),
    ];
    let valid: String = base.iter().map(|(d, f)| format!("{d} {f}\n")).collect();
    import_files(&format!("client\nremote h 1\n{valid}"), &options(), &files)
        .0
        .expect("every file beside the .ovpn imports");
    for directive in ["ca", "cert", "key", "tls-crypt", "tls-auth"] {
        let mut text = String::from("client\nremote h 1\n");
        for (d, f) in base {
            // tls-auth replaces tls-crypt: only one of them may be set.
            let replaced = d == directive || (d == "tls-crypt" && directive == "tls-auth");
            if !replaced {
                text.push_str(&format!("{d} {f}\n"));
            }
        }
        let direction = if directive == "tls-auth" { " 1" } else { "" };
        text.push_str(&format!("{directive} certs/me.pem{direction}\n"));
        let (result, asked) = import_files(&text, &options(), &files);
        let e = result.unwrap_err().to_string();
        assert!(
            e.contains(&format!(
                "`{directive}`: a path into a subdirectory is refused"
            )) && e.contains("directly beside the .ovpn"),
            "{directive}: {e}"
        );
        assert!(
            asked.iter().all(|(_, p)| p.components().count() == 1),
            "{directive}: read {asked:?}"
        );
    }
}

#[test]
fn flags_that_change_nothing_are_refused() {
    let with_name = ImportOptions {
        username: Some("carol"),
        ..options()
    };
    let e = err_with(&with_pki(""), &with_name);
    assert!(
        e.contains("--username is set") && e.contains("no `auth-user-pass`"),
        "{e}"
    );
    let insecure = ImportOptions {
        insecure_any_server_name: true,
        ..options()
    };
    let e = err_with(&with_pki(""), &insecure);
    assert!(
        e.contains("--insecure-any-server-name is not needed") && e.contains("no password"),
        "{e}"
    );
    let e = err_with(
        &with_pki("<auth-user-pass>\nu\n</auth-user-pass>\nverify-x509-name v name\n"),
        &insecure,
    );
    assert!(e.contains("pins the server"), "{e}");
}

#[test]
fn usernames_and_hosts_are_checked_where_they_are_read() {
    let long = "u".repeat(128);
    let e = err(&with_pki(&format!(
        "<auth-user-pass>\n{long}\n</auth-user-pass>\nverify-x509-name v name\n"
    )));
    assert!(
        e.contains(&format!(
            "{} `auth-user-pass`: the username must be 1 to 127",
            line(0)
        )) && !e.contains(&long),
        "{e}"
    );
    let imported = ok(&with_pki("remote [2001:db8::2] 1195\n"));
    assert_eq!(imported.section.remotes[1], "[2001:db8::2]:1195");
    for host in ["[vpn.example]", "2001:db8:zz::1", "[h", "h]", "a\\ b"] {
        let e = err(&with_pki(&format!("remote {host} 1\n")));
        assert!(
            e.contains(&format!("{} `remote` has an invalid host", line(0))),
            "{host}: {e}"
        );
    }
}

#[test]
fn file_errors_name_the_directive_and_line() {
    let e = err(&with_pki("").replace("BEGIN PRIVATE KEY", "BEGIN NOTHING"));
    let key_line = with_pki("").lines().position(|l| l == "<key>").unwrap() + 1;
    assert!(e.contains(&format!("line {key_line}: `key`: ")), "{e}");
    assert!(!e.contains("key_file") && !e.contains("office.key"), "{e}");
    let ca_line = with_pki("").lines().position(|l| l == "<ca>").unwrap() + 1;
    let e = err(&with_pki("").replacen("BEGIN CERTIFICATE", "BEGIN NOTHING", 1));
    assert!(e.contains(&format!("line {ca_line}: `ca`: ")), "{e}");
}

#[test]
fn the_import_is_checked_like_a_loaded_profile() {
    let pki = profile_pki();
    let e = err(&with_pki(&format!(
        "key-direction 1\n<tls-auth>\n{}\n</tls-auth>\n",
        &pki.static_key[..pki.static_key.len() / 2]
    )));
    assert!(e.contains("`tls-auth`: static key"), "{e}");
    assert!(
        import(
            b"\xff\xfe",
            &options(),
            &mut |_: &FileRequest<'_>| unreachable!()
        )
        .is_err()
    );
    let big = vec![b'#'; MAX_OVPN_BYTES + 1];
    let e = import(&big, &options(), &mut |_: &FileRequest<'_>| unreachable!()).unwrap_err();
    assert!(e.to_string().contains("larger than"), "{e}");
    let bad_name = ImportOptions {
        name: "../x",
        ..options()
    };
    assert!(err_with(&with_pki(""), &bad_name).contains("invalid profile name"));
}

#[test]
fn a_block_over_its_limit_is_refused() {
    let big = "A".repeat(FileKind::StaticKey.limit() + 1);
    let e = err(&with_pki(&format!("<tls-crypt>\n{big}\n</tls-crypt>\n")));
    assert!(
        e.contains(&line(0)) && e.contains("`tls-crypt` is larger than"),
        "{e}"
    );
    assert!(!e.contains("AAAA"), "{e}");
}
