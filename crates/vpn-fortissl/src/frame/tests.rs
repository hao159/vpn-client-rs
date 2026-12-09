use super::*;

fn framed(ppp: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode(ppp, &mut out);
    out
}

#[test]
fn the_header_carries_both_lengths_and_the_marker() {
    let f = framed(&[0xff, 0x03, 0xc0, 0x21, 9, 9]);
    assert_eq!(&f[..6], &[0x00, 0x0c, 0x50, 0x50, 0x00, 0x06]);
    assert_eq!(f.len(), 12);
}

#[test]
fn several_frames_in_one_read_and_one_frame_over_several_reads() {
    let a = vec![1u8; 10];
    let b = vec![2u8; 300];
    let mut stream = framed(&a);
    stream.extend(framed(&b));
    stream.extend(framed(&a));
    let mut d = Decoder::new(1354 + PPP_OVERHEAD);
    d.push(&stream);
    assert_eq!(d.next_packet().unwrap().unwrap(), a);
    assert_eq!(d.next_packet().unwrap().unwrap(), b);
    assert_eq!(d.next_packet().unwrap().unwrap(), a);
    assert_eq!(d.next_packet().unwrap(), None);

    let mut d = Decoder::new(1354 + PPP_OVERHEAD);
    let mut got = Vec::new();
    for byte in &stream {
        d.push(std::slice::from_ref(byte));
        while let Some(p) = d.next_packet().unwrap() {
            got.push(p);
        }
    }
    assert_eq!(got, vec![a.clone(), b, a]);
    assert_eq!(d.buffered(), 0);
}

#[test]
fn a_broken_stream_is_an_error() {
    let mut d = Decoder::new(100);
    d.push(&[0x00, 0x0a, 0x50, 0x51, 0x00, 0x04, 1, 2, 3, 4]);
    assert_eq!(d.next_packet(), Err(FrameError::BadMagic));
    let mut d = Decoder::new(100);
    d.push(&[0x00, 0x0a, 0x50, 0x50, 0x00, 0x05, 1, 2, 3, 4]);
    assert_eq!(d.next_packet(), Err(FrameError::LengthMismatch));
}

#[test]
fn an_oversized_frame_is_dropped_and_counted_even_in_pieces() {
    let big = vec![7u8; 2000];
    let small = vec![1u8; 8];
    let mut stream = framed(&big);
    stream.extend(framed(&small));
    let mut d = Decoder::new(1354 + PPP_OVERHEAD);
    let mut got = Vec::new();
    for piece in stream.chunks(100) {
        d.push(piece);
        while let Some(p) = d.next_packet().unwrap() {
            got.push(p);
        }
        // The oversized frame is skipped as it arrives, never held.
        assert!(d.buffered() <= 100, "{}", d.buffered());
    }
    assert_eq!(got, vec![small]);
    assert_eq!(d.take_dropped(), 1);
    assert_eq!(d.take_dropped(), 0);
}

#[test]
fn at_most_one_partial_frame_stays_buffered() {
    let max = 1354 + PPP_OVERHEAD;
    let mut stream = Vec::new();
    for i in 0..40u8 {
        stream.extend(framed(&vec![i; max]));
    }
    let mut d = Decoder::new(max);
    for piece in stream.chunks(READ_CHUNK) {
        d.push(piece);
        while d.next_packet().unwrap().is_some() {}
        assert!(d.buffered() < HEADER_LEN + max);
    }
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut seed = 0x5050_5050_1234_4321u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..5_000 {
        let mut d = Decoder::new((next() % 2000) as usize);
        for _ in 0..(next() % 6) {
            let len = (next() % 64) as usize;
            let mut buf: Vec<u8> = (0..len).map(|_| (next() >> 24) as u8).collect();
            if next() % 2 == 0 && buf.len() >= 4 {
                buf[2] = 0x50;
                buf[3] = 0x50;
            }
            d.push(&buf);
            while let Ok(Some(_)) = d.next_packet() {}
        }
    }
}
