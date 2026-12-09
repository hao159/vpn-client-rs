use super::*;

#[test]
fn every_reserved_character_is_encoded() {
    let mut form = Form::default();
    form.push("credential", "p&ss=w+rd%; ü")
        .push("realm", "a/b?c#d")
        .push("n&m", "");
    assert_eq!(
        std::str::from_utf8(form.as_bytes()).unwrap(),
        "credential=p%26ss%3Dw%2Brd%25%3B%20%C3%BC&realm=a%2Fb%3Fc%23d&n%26m="
    );
    assert_eq!(format!("{form:?}"), "Form(<redacted>)");
}

#[test]
fn unreserved_characters_stay() {
    let mut out = String::new();
    encode_component("AZaz09-._~", &mut out);
    assert_eq!(out, "AZaz09-._~");
}

#[test]
fn challenge_pairs_are_read_in_order() {
    let pairs =
        parse_pairs(b"ret=2,reqid=17,grp=a&b=c+d%;,tokeninfo=,chal_msg=Enter code\r\n,junk");
    assert_eq!(
        pairs,
        vec![
            ("ret".to_owned(), "2".to_owned()),
            ("reqid".to_owned(), "17".to_owned()),
            ("grp".to_owned(), "a&b=c+d%;".to_owned()),
            ("tokeninfo".to_owned(), String::new()),
            ("chal_msg".to_owned(), "Enter code".to_owned()),
        ]
    );
}

#[test]
fn html_inputs_are_read_with_any_quoting() {
    let html = br#"<form><input type="hidden" name="magic" value="4-5&amp;6">
        <INPUT TYPE='hidden' NAME='reqid' VALUE='99'/><input type=hidden name=grpid value=0,1,>
        <input name="credential" type="password"><input type=submit value=Go></form>"#;
    let inputs = parse_inputs(html);
    let got: Vec<(&str, &str, &str)> = inputs
        .iter()
        .map(|i| (i.name.as_str(), i.kind.as_str(), i.value.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("magic", "hidden", "4-5&6"),
            ("reqid", "hidden", "99"),
            ("grpid", "hidden", "0,1,"),
            ("credential", "password", ""),
        ]
    );
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    const ALPHABET: &[u8] = b"<input =\"'>/&;,a\xc3\xa9";
    for _ in 0..20_000 {
        let len = (next() % 200) as usize;
        let buf: Vec<u8> = (0..len)
            .map(|_| {
                let r = next();
                if r % 4 == 0 {
                    (r >> 8) as u8
                } else {
                    ALPHABET[(r >> 16) as usize % ALPHABET.len()]
                }
            })
            .collect();
        let _ = parse_inputs(&buf);
        let _ = parse_pairs(&buf);
    }
}
