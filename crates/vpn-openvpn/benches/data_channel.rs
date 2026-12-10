//! OpenVPN data-channel (AES-256-GCM) seal and open per packet. Keys are set up once.
//! Opens are timed on packets sealed beforehand (untimed) by the same handle, in order,
//! so the replay window accepts every one.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use vpn_openvpn::testing::fuzz::DataChannelHandle;

const SIZES: [usize; 3] = [64, 576, 1400];
/// Packets sealed ahead of each timed run of opens; bounds memory for large `iters`.
const CHUNK: u64 = 1024;

/// An IPv4 packet of `len` bytes.
fn packet(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 208, 0, 1]);
    p[16..20].copy_from_slice(&[10, 208, 0, 2]);
    p
}

fn data_channel(c: &mut Criterion) {
    let mut group = c.benchmark_group("openvpn_data_aes_256_gcm");
    for size in SIZES {
        let plain = packet(size);
        group.throughput(Throughput::Bytes(size as u64));
        let mut sealer = DataChannelHandle::new();
        group.bench_function(BenchmarkId::new("seal", size), |b| {
            b.iter(|| sealer.seal(std::hint::black_box(&plain)))
        });
        let handle = RefCell::new(DataChannelHandle::new());
        group.bench_function(BenchmarkId::new("open", size), |b| {
            b.iter_custom(|iters| {
                let mut total = Duration::ZERO;
                let mut left = iters;
                while left > 0 {
                    let n = left.min(CHUNK);
                    let sealed: Vec<Vec<u8>> =
                        (0..n).map(|_| handle.borrow_mut().seal(&plain)).collect();
                    let start = Instant::now();
                    for p in &sealed {
                        assert!(handle.borrow_mut().open(std::hint::black_box(p)));
                    }
                    total += start.elapsed();
                    left -= n;
                }
                total
            })
        });
    }
    group.finish();
}

criterion_group!(benches, data_channel);
criterion_main!(benches);
