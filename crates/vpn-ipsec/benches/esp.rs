//! ESP seal and open per packet, with AES-GCM and with AES-CBC/HMAC-SHA2-256. Keys are
//! set up once per handle. Opens are timed on packets sealed beforehand (untimed) by the
//! same handle, in order, so the replay window accepts every one.

use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use vpn_ipsec::testing::fuzz::{EspCbcHandle, EspGcmHandle};

const SIZES: [usize; 3] = [64, 576, 1400];
/// Packets sealed ahead of each timed run of opens; bounds memory for large `iters`.
const CHUNK: u64 = 1024;

/// An IPv4 packet of `len` bytes, the shape ESP carries.
fn packet(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 209, 0, 1]);
    p[16..20].copy_from_slice(&[10, 209, 0, 2]);
    p
}

/// Times `iters` opens of packets that `seal` produced beforehand, in chunks.
fn time_opens(
    iters: u64,
    mut seal: impl FnMut() -> Vec<u8>,
    mut open: impl FnMut(&[u8]) -> bool,
) -> Duration {
    let mut total = Duration::ZERO;
    let mut left = iters;
    while left > 0 {
        let n = left.min(CHUNK);
        let sealed: Vec<Vec<u8>> = (0..n).map(|_| seal()).collect();
        let start = Instant::now();
        for p in &sealed {
            assert!(open(std::hint::black_box(p)), "a fresh packet was refused");
        }
        total += start.elapsed();
        left -= n;
    }
    total
}

fn esp(c: &mut Criterion) {
    let mut group = c.benchmark_group("esp_aes_gcm");
    for size in SIZES {
        let plain = packet(size);
        group.throughput(Throughput::Bytes(size as u64));
        let mut sealer = EspGcmHandle::new();
        group.bench_function(BenchmarkId::new("seal", size), |b| {
            b.iter(|| sealer.seal(std::hint::black_box(&plain)))
        });
        let handle = std::cell::RefCell::new(EspGcmHandle::new());
        group.bench_function(BenchmarkId::new("open", size), |b| {
            b.iter_custom(|iters| {
                time_opens(
                    iters,
                    || handle.borrow_mut().seal(&plain),
                    |p| handle.borrow_mut().open(p),
                )
            })
        });
    }
    group.finish();

    let mut group = c.benchmark_group("esp_aes_cbc_hmac_sha256");
    for size in SIZES {
        let plain = packet(size);
        group.throughput(Throughput::Bytes(size as u64));
        let mut sealer = EspCbcHandle::new();
        group.bench_function(BenchmarkId::new("seal", size), |b| {
            b.iter(|| sealer.seal(std::hint::black_box(&plain)))
        });
        let handle = std::cell::RefCell::new(EspCbcHandle::new());
        group.bench_function(BenchmarkId::new("open", size), |b| {
            b.iter_custom(|iters| {
                time_opens(
                    iters,
                    || handle.borrow_mut().seal(&plain),
                    |p| handle.borrow_mut().open(p),
                )
            })
        });
    }
    group.finish();
}

criterion_group!(benches, esp);
criterion_main!(benches);
