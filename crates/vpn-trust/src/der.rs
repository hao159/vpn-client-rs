//! The little DER this crate reads itself: webpki keeps neither the validity of a trust
//! anchor nor the issue date of a revocation list. Everything else about a certificate
//! or list is checked by webpki.

use std::time::Duration;

use rustls::pki_types::UnixTime;

const INTEGER: u8 = 0x02;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
/// `[0] EXPLICIT Version`, absent from a version 1 certificate.
const VERSION: u8 = 0xa0;

/// Splits the first element off `input`: its tag, its contents and what follows it. Only
/// definite, minimally encoded lengths of at most four bytes are DER here.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if !(1..=4).contains(&count) {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let len = bytes.iter().fold(0u64, |len, b| (len << 8) | u64::from(*b));
        if bytes[0] == 0 || len < 0x80 {
            return None;
        }
        (usize::try_from(len).ok()?, rest)
    };
    let (contents, rest) = rest.split_at_checked(len)?;
    Some((tag, contents, rest))
}

/// The contents of the first element, which must have `tag`, and what follows it.
fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, contents, rest) = tlv(input)?;
    (found == tag).then_some((contents, rest))
}

/// Splits the first complete SEQUENCE, header included, off `input`.
pub(crate) fn split_sequence(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, rest) = expect(input, SEQUENCE)?;
    Some(input.split_at(input.len() - rest.len()))
}

/// Whether `der` is built like a revocation list of any kind, supported or not: a version or
/// none, an algorithm and an issuer, then a time. No certificate, request or key has the time
/// there.
pub(crate) fn is_list(der: &[u8]) -> bool {
    let after_issuer = || {
        let (signed, _) = expect(der, SEQUENCE)?;
        let (info, _) = expect(signed, SEQUENCE)?;
        let info = expect(info, INTEGER).map_or(info, |(_, rest)| rest);
        let (_, issuer) = expect(info, SEQUENCE)?;
        let (_, rest) = expect(issuer, SEQUENCE)?;
        Some(tlv(rest)?.0)
    };
    matches!(after_issuer(), Some(UTC_TIME | GENERALIZED_TIME))
}

/// The to-be-signed part of a certificate from its serial number on.
fn from_serial(cert: &[u8]) -> Option<&[u8]> {
    let (signed, _) = expect(cert, SEQUENCE)?;
    let (tbs, _) = expect(signed, SEQUENCE)?;
    Some(match tlv(tbs)? {
        (VERSION, _, rest) => rest,
        _ => tbs,
    })
}

/// notBefore and notAfter of a certificate.
pub(crate) fn validity(cert: &[u8]) -> Option<(UnixTime, UnixTime)> {
    let (_, rest) = expect(from_serial(cert)?, INTEGER)?;
    let (_signature, rest) = expect(rest, SEQUENCE)?;
    let (_issuer, rest) = expect(rest, SEQUENCE)?;
    let (validity, _) = expect(rest, SEQUENCE)?;
    let (not_before, rest) = time(validity)?;
    let (not_after, rest) = time(rest)?;
    rest.is_empty().then_some((not_before, not_after))
}

/// thisUpdate of a certificate revocation list.
pub(crate) fn this_update(crl: &[u8]) -> Option<UnixTime> {
    let (signed, _) = expect(crl, SEQUENCE)?;
    let (tbs, _) = expect(signed, SEQUENCE)?;
    let (_version, rest) = expect(tbs, INTEGER)?;
    let (_signature, rest) = expect(rest, SEQUENCE)?;
    let (_issuer, rest) = expect(rest, SEQUENCE)?;
    Some(time(rest)?.0)
}

/// The contents of a certificate's issuer name and serial number, which together name it
/// in a revocation list.
pub(crate) fn issuer_and_serial(cert: &[u8]) -> Option<(&[u8], &[u8])> {
    let (serial, rest) = expect(from_serial(cert)?, INTEGER)?;
    let (_signature, rest) = expect(rest, SEQUENCE)?;
    Some((expect(rest, SEQUENCE)?.0, serial))
}

/// Reads a Time in the only forms RFC 5280 §4.1.2.5 allows: UTCTime `YYMMDDHHMMSSZ` and
/// GeneralizedTime `YYYYMMDDHHMMSSZ`. A time before 1970 becomes 1970.
fn time(input: &[u8]) -> Option<(UnixTime, &[u8])> {
    let (tag, text, rest) = tlv(input)?;
    let digits = text.strip_suffix(b"Z")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |digits: &[u8]| {
        digits
            .iter()
            .fold(0i64, |n, digit| n * 10 + i64::from(digit - b'0'))
    };
    let (year, fields) = match (tag, digits.len()) {
        (UTC_TIME, 12) => {
            let year = number(&digits[..2]);
            (if year >= 50 { 1900 } else { 2000 } + year, &digits[2..])
        }
        (GENERALIZED_TIME, 14) => (number(&digits[..4]), &digits[4..]),
        _ => return None,
    };
    let field = |n: usize| number(&fields[2 * n..2 * n + 2]);
    let (month, day, hour, minute, second) = (field(0), field(1), field(2), field(3), field(4));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Days since 1970-01-01, counting years from March so that a leap day ends its year.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400);
    let days = 365 * y + leap_days + (153 * m + 2) / 5 + day - 1 - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    let since_epoch = Duration::from_secs(u64::try_from(seconds).unwrap_or(0));
    Some((UnixTime::since_unix_epoch(since_epoch), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seconds(tag: u8, text: &str) -> Option<u64> {
        let mut der = vec![tag, u8::try_from(text.len()).unwrap()];
        der.extend_from_slice(text.as_bytes());
        time(&der).map(|(time, rest)| {
            assert!(rest.is_empty());
            time.as_secs()
        })
    }

    #[test]
    fn times_convert_to_unix_seconds() {
        for (tag, text, expected) in [
            (UTC_TIME, "700101000000Z", 0),
            (UTC_TIME, "000229235959Z", 951_868_799),
            (UTC_TIME, "491231235959Z", 2_524_607_999),
            (GENERALIZED_TIME, "20500101000000Z", 2_524_608_000),
            (GENERALIZED_TIME, "21000301000000Z", 4_107_542_400),
            (GENERALIZED_TIME, "99991231235959Z", 253_402_300_799),
            // Before the epoch.
            (UTC_TIME, "500101000000Z", 0),
            (GENERALIZED_TIME, "00000101000000Z", 0),
        ] {
            assert_eq!(seconds(tag, text), Some(expected), "{text}");
        }
        // Against an independent calendar, over leap years and century rules.
        let mut date = ::time::Date::from_ordinal_date(1970, 1).unwrap();
        while date.year() < 2110 {
            let text = format!(
                "{:04}{:02}{:02}120000Z",
                date.year(),
                u8::from(date.month()),
                date.day()
            );
            let expected = date.midnight().assume_utc().unix_timestamp() + 43_200;
            assert_eq!(
                seconds(GENERALIZED_TIME, &text),
                u64::try_from(expected).ok()
            );
            date += ::time::Duration::days(13);
        }
    }

    #[test]
    fn malformed_times_are_refused() {
        for (tag, text) in [
            (UTC_TIME, ""),
            (UTC_TIME, "Z"),
            (UTC_TIME, "7001010000Z"),
            (UTC_TIME, "700101000000"),
            (UTC_TIME, "700101000000+0100"),
            (UTC_TIME, "70010100000aZ"),
            (UTC_TIME, "20500101000000Z"),
            (UTC_TIME, "701301000000Z"),
            (UTC_TIME, "700001000000Z"),
            (UTC_TIME, "700100000000Z"),
            (UTC_TIME, "710229000000Z"),
            (UTC_TIME, "700431000000Z"),
            (UTC_TIME, "700101240000Z"),
            (UTC_TIME, "700101006000Z"),
            (UTC_TIME, "700101000060Z"),
            (GENERALIZED_TIME, "21000229000000Z"),
            (GENERALIZED_TIME, "20500101000000.5Z"),
            (INTEGER, "700101000000Z"),
        ] {
            assert_eq!(seconds(tag, text), None, "{text}");
        }
    }

    #[test]
    fn only_minimal_definite_lengths_are_read() {
        let long = [&[SEQUENCE, 0x81, 0x80][..], &[0; 0x80], &[1]].concat();
        let (sequence, rest) = split_sequence(&long).unwrap();
        assert_eq!((sequence.len(), rest), (0x83, &[1][..]));
        for bad in [
            &[][..],
            &[SEQUENCE],
            &[SEQUENCE, 1],
            &[SEQUENCE, 0x80, 0, 0],
            &[SEQUENCE, 0x81, 1, 0],
            &[SEQUENCE, 0x82, 0, 0x80],
            &[SEQUENCE, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[SEQUENCE, 0x85, 1, 0, 0, 0, 0],
            &[INTEGER, 0],
        ] {
            assert_eq!(split_sequence(bad), None, "{bad:?}");
        }
    }
}
