//! Fortinet SSL VPN framing: encoding one PPP packet into a frame, and reassembling a
//! 64 KiB stream of frames that arrives in chunks of several sizes (TLS records rarely
//! line up with frames).

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use vpn_fortissl::testing::fuzz::{MAX_PPP, encode_frame, reassemble_frames};

const SIZES: [usize; 3] = [64, 576, 1400];
const STREAM: usize = 64 * 1024;
/// Chunk sizes: one byte, an odd small size, a TCP segment and a full TLS record.
const CHUNKS: [usize; 4] = [1, 97, 1460, 16 * 1024];

/// A PPP-in-frame payload of `len` bytes: IPv4 protocol field, then the packet.
fn ppp(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[..2].copy_from_slice(&[0x00, 0x21]);
    p[2] = 0x45;
    p
}

fn framing(c: &mut Criterion) {
    let mut group = c.benchmark_group("fortissl_frame_encode");
    for size in SIZES {
        let packet = ppp(size);
        let mut out = Vec::with_capacity(size + 16);
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| {
                out.clear();
                encode_frame(std::hint::black_box(&packet), &mut out);
            })
        });
    }
    group.finish();

    // About 64 KiB of 1400-byte packets, framed.
    let packet = ppp(1400.min(MAX_PPP));
    let mut stream = Vec::with_capacity(STREAM + 2048);
    let mut frames = 0;
    while stream.len() < STREAM {
        encode_frame(&packet, &mut stream);
        frames += 1;
    }
    let mut group = c.benchmark_group("fortissl_frame_reassembly_64k");
    group.throughput(Throughput::Bytes(stream.len() as u64));
    for chunk in CHUNKS {
        group.bench_function(BenchmarkId::from_parameter(chunk), |b| {
            b.iter(|| {
                assert_eq!(
                    reassemble_frames(std::hint::black_box(&stream), chunk),
                    Some(frames)
                )
            })
        });
    }
    group.finish();
}

criterion_group!(benches, framing);
criterion_main!(benches);
