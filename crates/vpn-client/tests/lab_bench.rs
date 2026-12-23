//! One measured run against the Debian lab, for `scripts/interop/debian-lab/bench.py`.
//!
//! The same generator drives this library's session or, with `VPNRS_BENCH_STOCK` set, the
//! sockets of the operating system, which a stock client's tunnel interface carries. It is
//! ignored: it needs the lab and the container that `bench.py` starts.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use vpn_client::{ConnectOptions, Profile, Session, VpnClient};

const ECHO: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(172, 30, 54, 10)), 7);
const WEB: SocketAddr = SocketAddr::new(ECHO.ip(), 80);
/// `bench-target.py`: counts uploads and returns datagrams.
const BENCH: SocketAddr = SocketAddr::new(ECHO.ip(), 5001);
/// Payload of a measured datagram; it fits every tunnel of the lab.
const DATAGRAM: usize = 1200;

/// Where the traffic goes.
#[derive(Clone)]
enum Net {
    Session(Arc<Session>),
    System,
}

enum Udp {
    Session(vpn_client::UdpSocket),
    System(tokio::net::UdpSocket),
}

impl Udp {
    async fn send(&self, data: &[u8], to: SocketAddr) -> bool {
        match self {
            Udp::Session(s) => s.send_to(data, to).await.is_ok(),
            Udp::System(s) => s.send_to(data, to).await.is_ok(),
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> Option<usize> {
        match self {
            Udp::Session(s) => s.recv_from(buf).await.ok().map(|(n, _)| n),
            Udp::System(s) => s.recv_from(buf).await.ok().map(|(n, _)| n),
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

impl Net {
    async fn tcp(&self, to: SocketAddr) -> Box<dyn Stream> {
        match self {
            Net::Session(s) => Box::new(s.tcp_connect(to).await.expect("tcp")),
            Net::System => Box::new(tokio::net::TcpStream::connect(to).await.expect("tcp")),
        }
    }

    async fn udp(&self) -> Option<Udp> {
        match self {
            Net::Session(s) => {
                let own = s.current_tunnel_config().addresses[0].addr();
                s.udp_bind(SocketAddr::new(own, 0)).ok().map(Udp::Session)
            }
            Net::System => {
                let s = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
                Some(Udp::System(s))
            }
        }
    }

    /// Sends a datagram every 10 ms until one is answered.
    async fn first_answer(&self) {
        let mut buf = [0u8; 64];
        loop {
            let Some(udp) = self.udp().await else {
                sleep(Duration::from_millis(10)).await;
                continue;
            };
            for _ in 0..50 {
                if !udp.send(b"first", ECHO).await {
                    break;
                }
                if let Ok(Some(_)) = timeout(Duration::from_millis(10), udp.recv(&mut buf)).await {
                    return;
                }
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Bytes per second of an HTTP download of 64 MiB.
    async fn download(&self) -> f64 {
        let mut s = self.tcp(WEB).await;
        s.write_all(b"GET /vpnrs-64m HTTP/1.0\r\nHost: target\r\n\r\n")
            .await
            .expect("request");
        let (mut total, mut buf) = (0usize, vec![0u8; 64 * 1024]);
        let started = Instant::now();
        loop {
            match s.read(&mut buf).await.expect("read") {
                0 => break,
                n => total += n,
            }
        }
        assert!(total > 64 * 1024 * 1024, "short download: {total}");
        total as f64 / started.elapsed().as_secs_f64()
    }

    /// Bytes per second of an upload of `size` bytes, until the target has counted them all.
    async fn upload(&self, size: usize) -> f64 {
        let mut s = self.tcp(BENCH).await;
        let block = vec![0x5au8; 64 * 1024];
        let started = Instant::now();
        let mut left = size;
        while left > 0 {
            let n = left.min(block.len());
            s.write_all(&block[..n]).await.expect("write");
            left -= n;
        }
        s.shutdown().await.expect("shutdown");
        let mut counted = String::new();
        s.read_to_string(&mut counted).await.expect("read");
        assert_eq!(counted.trim(), size.to_string());
        size as f64 / started.elapsed().as_secs_f64()
    }

    /// Echoes datagrams at `mbit` for `lasting`; the part of them lost and the goodput in
    /// bytes per second, one direction.
    async fn datagrams(&self, mbit: f64, lasting: Duration) -> (f64, f64) {
        let udp = Arc::new(self.udp().await.expect("udp"));
        let count = (mbit * 1e6 / 8.0 / DATAGRAM as f64 * lasting.as_secs_f64()) as u32;
        let started = Instant::now();
        let sender = {
            let udp = Arc::clone(&udp);
            tokio::spawn(async move {
                let payload = [0x33u8; DATAGRAM];
                let mut sent = 0;
                while sent < count {
                    let due = (started.elapsed().as_secs_f64() / lasting.as_secs_f64()
                        * f64::from(count)) as u32;
                    while sent < due.min(count) {
                        udp.send(&payload, BENCH).await;
                        sent += 1;
                    }
                    sleep(Duration::from_millis(1)).await;
                }
            })
        };
        let (mut got, mut buf) = (0u32, vec![0u8; 2048]);
        let mut last = Instant::now();
        while got < count {
            match timeout(Duration::from_millis(500), udp.recv(&mut buf)).await {
                Ok(Some(_)) => {
                    got += 1;
                    last = Instant::now();
                }
                _ if sender.is_finished() => break,
                _ => {}
            }
        }
        sender.await.expect("sender");
        let secs = (last - started).as_secs_f64();
        let lost = 1.0 - f64::from(got) / f64::from(count);
        (lost, f64::from(got) * DATAGRAM as f64 / secs)
    }
}

/// CPU time of this container in seconds, which counts a stock client beside us as well as
/// the kernel's work for both.
fn cpu() -> f64 {
    std::fs::read_to_string("/sys/fs/cgroup/cpu.stat")
        .ok()
        .and_then(|s| {
            let usec = s.lines().find_map(|l| l.strip_prefix("usage_usec "))?;
            usec.parse::<f64>().ok()
        })
        .map_or(f64::NAN, |usec| usec / 1e6)
}

/// Resident memory in KiB of the processes with a name in `VPNRS_BENCH_STOCK`, or of this one.
fn memory(stock: Option<&str>) -> u64 {
    let rss = |pid: &str| {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let field = |name: &str| {
            let line = status.lines().find_map(|l| l.strip_prefix(name))?;
            Some(line.trim().trim_end_matches(" kB").to_owned())
        };
        (
            field("Name:").unwrap_or_default(),
            field("VmHWM:").and_then(|v| v.parse::<u64>().ok()),
        )
    };
    let Some(names) = stock else {
        return rss("self").1.unwrap_or(0);
    };
    std::fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|pid| pid.bytes().all(|b| b.is_ascii_digit()))
        .map(|pid| rss(&pid))
        .filter(|(name, _)| names.split(',').any(|n| n == name))
        .filter_map(|(_, rss)| rss)
        .sum()
}

/// Fails with the name of a step that takes longer than any lab path needs.
async fn step<T>(name: &str, work: impl Future<Output = T>) -> T {
    match timeout(Duration::from_secs(45), work).await {
        Ok(done) => done,
        Err(_) => panic!("{name} did not end"),
    }
}

async fn open() -> Net {
    if std::env::var_os("VPNRS_BENCH_STOCK").is_some() {
        return Net::System;
    }
    let dir = std::env::var_os("VPNRS_DEBIAN_PROFILES").expect("VPNRS_DEBIAN_PROFILES");
    let name = std::env::var("VPNRS_BENCH_PROFILE").expect("VPNRS_BENCH_PROFILE");
    let config = Profile::load(dir.as_ref(), &name)
        .and_then(Profile::into_connect_config)
        .expect("profile");
    let session = VpnClient::new()
        .connect_rebinding(config, ConnectOptions::default())
        .await
        .expect("connect");
    Net::Session(Arc::new(session))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Debian lab; a measurement"]
async fn one_run() {
    let stock = std::env::var("VPNRS_BENCH_STOCK").ok();
    let mbit: f64 = std::env::var("VPNRS_BENCH_UDP_MBIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40.0);
    let started = Instant::now();
    let net = open().await;
    timeout(Duration::from_secs(40), net.first_answer())
        .await
        .expect("no answer through the tunnel");
    let connect = started.elapsed().as_secs_f64();
    // Fills caches and opens the server's TCP window; not measured.
    step("warm-up", net.upload(4 * 1024 * 1024)).await;
    let before = cpu();
    let down = step("download", net.download()).await;
    let cpu_down = cpu() - before;
    let up = step("upload", net.upload(64 * 1024 * 1024)).await;
    let (lost, udp) = step("datagrams", net.datagrams(mbit, Duration::from_secs(3))).await;
    println!(
        "BENCH {{\"connect_ms\":{:.1},\"tcp_down_mbit\":{:.2},\"tcp_up_mbit\":{:.2},\
         \"udp_echo_mbit\":{:.2},\"udp_lost_pct\":{:.3},\"cpu_s_per_gib\":{:.2},\"rss_mib\":{:.1}}}",
        connect * 1e3,
        down * 8.0 / 1e6,
        up * 8.0 / 1e6,
        udp * 8.0 / 1e6,
        lost * 100.0,
        cpu_down * 16.0,
        memory(stock.as_deref()) as f64 / 1024.0,
    );
}

/// Prints every pause in the answers longer than a second, while `bench.py` interrupts the
/// service. It ends after `VPNRS_BENCH_PAUSES` of them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Debian lab; a measurement"]
async fn pauses() {
    let wanted: u32 = std::env::var("VPNRS_BENCH_PAUSES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let net = open().await;
    net.first_answer().await;
    println!("READY");
    let mut seen = 0;
    let mut last = Instant::now();
    while seen < wanted {
        let answered = timeout(Duration::from_secs(300), net.first_answer()).await;
        answered.expect("the service did not come back");
        let pause = last.elapsed();
        if pause > Duration::from_millis(300) {
            seen += 1;
            println!("PAUSE {:.3}", pause.as_secs_f64());
        }
        last = Instant::now();
        sleep(Duration::from_millis(20)).await;
    }
}
