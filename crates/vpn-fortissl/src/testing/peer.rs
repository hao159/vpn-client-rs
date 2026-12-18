//! The fixture's side of the tunnel: 6-byte frames, scripted LCP and IPCP, and an IPv4
//! responder on the inner address.
//!
//! It is written independently of the client's codec, from the protocol notes and RFC
//! 1661/1332/1877. To exercise the client's reassembly it writes its negotiation frames
//! several per TLS record and splits every IPv4 frame across two records.

use std::net::Ipv4Addr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::gateway::{Shared, TunnelEnd, TunnelPhase};
use super::{ASSIGNED, DNS};

/// The gateway's own IPCP address.
pub const GATEWAY_PPP_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 212, 134, 1);
/// Second DNS server IPCP proposes by default.
pub const DNS2: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 54);
/// The LCP Authentication-Protocol option type, which the client must refuse.
pub const LCP_OPT_AUTH: u8 = 3;
/// A protocol the client does not speak (CCP).
pub const UNKNOWN_PROTOCOL: u16 = 0x80fd;
pub(super) const LCP: u16 = 0xc021;
pub(super) const IPCP: u16 = 0x8021;
pub(super) const IPV4: u16 = 0x0021;
pub(super) const MAGIC: u32 = 0x5a5a_1234;
/// Header of a TLS 1.2/1.3 application-data record with 32 bytes of payload. With a
/// constant filler as payload, no key decrypts it.
const CORRUPT_RECORD_HEADER: [u8; 5] = [0x17, 0x03, 0x03, 0x00, 0x20];

/// How the fixture's PPP side behaves.
#[derive(Debug, Clone)]
pub struct PppScript {
    /// MRU the gateway requests in LCP.
    pub mru: u16,
    /// Extra options in the gateway's LCP Configure-Request (type, value).
    pub extra_lcp_options: Vec<(u8, Vec<u8>)>,
    /// Nak the client's first LCP Configure-Request with this MRU.
    pub nak_mru: Option<u16>,
    /// Address IPCP assigns.
    pub ipcp_address: Ipv4Addr,
    /// DNS servers IPCP proposes.
    pub ipcp_dns: [Ipv4Addr; 2],
    /// Never answer LCP Echo-Requests.
    pub ignore_echo: bool,
    /// Never answer an LCP Terminate-Request.
    pub ignore_terminate: bool,
    /// Once IPCP is open, send a packet of [`UNKNOWN_PROTOCOL`].
    pub send_unknown_protocol: bool,
    /// Once IPCP is open, send a frame longer than the client's MRU, then an IPv4
    /// packet for the client.
    pub send_oversized_frame: bool,
    /// Hand inner packets to the test through
    /// [`Gateway::inner_packets`](super::Gateway::inner_packets) instead of reflecting
    /// them back with source and destination swapped.
    pub forward_inner: bool,
    /// Once IPCP is open, keep the connection but never read from it again, as a
    /// gateway behind a path that silently drops traffic.
    pub stop_reading_once_open: bool,
}

impl Default for PppScript {
    fn default() -> Self {
        Self {
            mru: 1354,
            extra_lcp_options: Vec::new(),
            nak_mru: None,
            ipcp_address: ASSIGNED,
            ipcp_dns: [DNS, DNS2],
            ignore_echo: false,
            ignore_terminate: false,
            send_unknown_protocol: false,
            send_oversized_frame: false,
            forward_inner: false,
            stop_reading_once_open: false,
        }
    }
}

pub(super) fn frame(protocol: u16, info: &[u8]) -> Vec<u8> {
    let ppp_len = 4 + info.len();
    let mut out = Vec::with_capacity(6 + ppp_len);
    out.extend_from_slice(&((ppp_len + 6) as u16).to_be_bytes());
    out.extend_from_slice(&[0x50, 0x50]);
    out.extend_from_slice(&(ppp_len as u16).to_be_bytes());
    out.extend_from_slice(&[0xff, 0x03]);
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(info);
    out
}

pub(super) fn ctl(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut info = vec![code, id];
    info.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    info.extend_from_slice(data);
    frame(protocol, &info)
}

fn options(mut data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while data.len() >= 2 {
        let len = usize::from(data[1]);
        if len < 2 || len > data.len() {
            break;
        }
        out.push((data[0], data[2..len].to_vec()));
        data = &data[len..];
    }
    out
}

pub(super) fn encode_options(opts: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (ty, v) in opts {
        out.push(*ty);
        out.push((v.len() + 2) as u8);
        out.extend_from_slice(v);
    }
    out
}

struct Peer {
    script: PppScript,
    shared: Arc<Shared>,
    lcp_options: Vec<(u8, Vec<u8>)>,
    lcp_id: u8,
    lcp_acked_by_client: bool,
    client_lcp_acked: bool,
    nak_sent: bool,
    client_mru: u16,
    ipcp_started: bool,
    ipcp_acked_by_client: bool,
    client_ipcp_acked: bool,
    open_actions_done: bool,
}

impl Peer {
    fn lcp_request(&mut self) -> Vec<u8> {
        self.lcp_id = self.lcp_id.wrapping_add(1);
        ctl(LCP, 1, self.lcp_id, &encode_options(&self.lcp_options))
    }

    /// Handles one PPP packet; returns frames to send.
    fn handle(&mut self, ppp: &[u8]) -> Vec<Vec<u8>> {
        let ppp = ppp.strip_prefix(&[0xff, 0x03]).unwrap_or(ppp);
        if ppp.len() < 2 {
            return Vec::new();
        }
        let protocol = u16::from_be_bytes([ppp[0], ppp[1]]);
        let info = &ppp[2..];
        match protocol {
            IPV4 => self.ipv4(info),
            LCP | IPCP if info.len() >= 4 => {
                let len = usize::from(u16::from_be_bytes([info[2], info[3]])).min(info.len());
                let (code, id, data) = (info[0], info[1], &info[4..len.max(4)]);
                if protocol == LCP {
                    self.lcp(code, id, data)
                } else {
                    self.ipcp(code, id, data)
                }
            }
            _ => Vec::new(),
        }
    }

    fn lcp(&mut self, code: u8, id: u8, data: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        match code {
            1 => {
                let opts = options(data);
                {
                    let mut st = self.shared.lock();
                    if st.counters.client_lcp_options.is_empty() {
                        st.counters.client_lcp_options = opts.iter().map(|(t, _)| *t).collect();
                    }
                }
                if let Some(mru) = self.script.nak_mru
                    && !self.nak_sent
                {
                    self.nak_sent = true;
                    out.push(ctl(
                        LCP,
                        3,
                        id,
                        &encode_options(&[(1, mru.to_be_bytes().to_vec())]),
                    ));
                    return out;
                }
                for (ty, v) in &opts {
                    if *ty == 1 && v.len() == 2 {
                        self.client_mru = u16::from_be_bytes([v[0], v[1]]);
                        self.shared.lock().counters.client_mru = Some(self.client_mru);
                    }
                }
                self.client_lcp_acked = true;
                out.push(ctl(LCP, 2, id, data));
            }
            2 if id == self.lcp_id => self.lcp_acked_by_client = true,
            3 | 4 if id == self.lcp_id => {
                let refused: Vec<u8> = options(data).iter().map(|(t, _)| *t).collect();
                if code == 4 {
                    self.shared
                        .lock()
                        .counters
                        .rejected_lcp_options
                        .extend(&refused);
                    self.lcp_options.retain(|(t, _)| !refused.contains(t));
                }
                out.push(self.lcp_request());
            }
            5 => {
                self.shared.lock().counters.lcp_terminates += 1;
                if !self.script.ignore_terminate {
                    out.push(ctl(LCP, 6, id, &[]));
                }
            }
            8 => {
                if data.len() >= 2 {
                    let p = u16::from_be_bytes([data[0], data[1]]);
                    self.shared.lock().counters.protocol_rejects.push(p);
                }
            }
            9 => {
                self.shared.lock().counters.echo_requests += 1;
                if !self.script.ignore_echo {
                    let mut reply = MAGIC.to_be_bytes().to_vec();
                    reply.extend_from_slice(data.get(4..).unwrap_or(&[]));
                    out.push(ctl(LCP, 10, id, &reply));
                }
            }
            11 => self.shared.lock().counters.discard_requests += 1,
            _ => {}
        }
        if self.lcp_acked_by_client && self.client_lcp_acked && !self.ipcp_started {
            self.ipcp_started = true;
            let opts = [(3u8, GATEWAY_PPP_ADDRESS.octets().to_vec())];
            out.push(ctl(IPCP, 1, 1, &encode_options(&opts)));
        }
        out
    }

    fn ipcp(&mut self, code: u8, id: u8, data: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        match code {
            1 => {
                let wanted = |ty: u8| -> Option<Ipv4Addr> {
                    match ty {
                        3 => Some(self.script.ipcp_address),
                        129 => Some(self.script.ipcp_dns[0]),
                        131 => Some(self.script.ipcp_dns[1]),
                        _ => None,
                    }
                };
                let mut nak = Vec::new();
                for (ty, v) in options(data) {
                    if let Some(want) = wanted(ty)
                        && v != want.octets()
                    {
                        nak.push((ty, want.octets().to_vec()));
                    }
                }
                if nak.is_empty() {
                    self.client_ipcp_acked = true;
                    out.push(ctl(IPCP, 2, id, data));
                } else {
                    out.push(ctl(IPCP, 3, id, &encode_options(&nak)));
                }
            }
            2 if id == 1 => self.ipcp_acked_by_client = true,
            _ => {}
        }
        if self.ipcp_acked_by_client && self.client_ipcp_acked && !self.open_actions_done {
            self.open_actions_done = true;
            if self.script.send_unknown_protocol {
                out.push(ctl(UNKNOWN_PROTOCOL, 1, 7, &[]));
            }
            if self.script.send_oversized_frame {
                let big = vec![0u8; usize::from(self.client_mru) + 100];
                out.push(frame(IPV4, &big));
                // A valid packet after it shows that the stream is still in sync.
                out.push(frame(IPV4, &udp_probe()));
            }
        }
        out
    }

    fn ipv4(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        self.shared.lock().counters.ipv4_packets += 1;
        if packet.len() < 20 {
            return Vec::new();
        }
        let mut p = packet.to_vec();
        let (src, dst) = (p[12..16].to_vec(), p[16..20].to_vec());
        p[12..16].copy_from_slice(&dst);
        p[16..20].copy_from_slice(&src);
        vec![frame(IPV4, &p)]
    }
}

/// A minimal IPv4 packet from [`super::INNER_PEER`] to the assigned address.
pub fn udp_probe() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&super::INNER_PEER.octets());
    p[16..20].copy_from_slice(&ASSIGNED.octets());
    p
}

/// Takes one complete frame's PPP packet from `buf`; `Err` when the stream is not
/// framed.
fn take_frame(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ()> {
    if buf.len() < 6 {
        return Ok(None);
    }
    let total = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    let ppp_len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    if buf[2..4] != [0x50, 0x50] || total != ppp_len + 6 {
        return Err(());
    }
    if buf.len() < total {
        return Ok(None);
    }
    let ppp = buf[6..total].to_vec();
    buf.drain(..total);
    Ok(Some(ppp))
}

/// Sends `frames` in one write, so several frames share a TLS record.
async fn write_batch<W: AsyncWrite + Unpin>(w: &mut W, frames: &[Vec<u8>]) -> std::io::Result<()> {
    w.write_all(&frames.concat()).await?;
    w.flush().await
}

/// Sends an IPv4 frame in two writes, so it spans two TLS records.
async fn write_split<W: AsyncWrite + Unpin>(w: &mut W, f: &[u8]) -> std::io::Result<()> {
    let cut = f.len().min(7);
    w.write_all(&f[..cut]).await?;
    w.flush().await?;
    w.write_all(&f[cut..]).await?;
    w.flush().await
}

/// Writes one application-data record that no key decrypts, below TLS. Call it only
/// after every TLS write was flushed, so it lands on a record boundary.
async fn write_corrupt_record(raw: &mut Option<tokio::net::TcpStream>) {
    if let Some(raw) = raw.as_mut() {
        let mut record = CORRUPT_RECORD_HEADER.to_vec();
        record.resize(CORRUPT_RECORD_HEADER.len() + 32, 0xa5);
        let _ = raw.write_all(&record).await;
    }
}

/// Injects a corrupted record, then keeps the connection open until the client closes
/// it, so only the record can end the attempt.
async fn corrupt_and_hold<R: AsyncRead + Unpin>(
    raw: &mut Option<tokio::net::TcpStream>,
    rd: &mut R,
) {
    write_corrupt_record(raw).await;
    let mut sink = [0u8; 1024];
    while matches!(rd.read(&mut sink).await, Ok(n) if n > 0) {}
}

async fn recv_inner(rx: &mut Option<mpsc::Receiver<Bytes>>) -> Option<Bytes> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Runs the PPP side of one tunnel connection. `initial` holds bytes that followed the
/// upgrade request.
pub(super) async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    mut raw: Option<tokio::net::TcpStream>,
    initial: Vec<u8>,
    shared: Arc<Shared>,
) {
    let mut tunnel_end = shared.tunnel_end.subscribe();
    let script = shared.script.ppp.clone();
    let inner = if script.forward_inner {
        shared.take_inner()
    } else {
        None
    };
    let (to_test, mut from_test) = match inner {
        Some((tx, rx)) => (Some(tx), Some(rx)),
        None => (None, None),
    };
    let mut lcp_options = vec![
        (1u8, script.mru.to_be_bytes().to_vec()),
        (5u8, MAGIC.to_be_bytes().to_vec()),
    ];
    lcp_options.extend(script.extra_lcp_options.iter().cloned());
    let mut peer = Peer {
        script,
        shared,
        lcp_options,
        lcp_id: 0,
        lcp_acked_by_client: false,
        client_lcp_acked: false,
        nak_sent: false,
        client_mru: 1500,
        ipcp_started: false,
        ipcp_acked_by_client: false,
        client_ipcp_acked: false,
        open_actions_done: false,
    };
    let corruption = peer.shared.take_corruption();
    let (mut rd, mut wr) = tokio::io::split(io);
    if corruption == Some(TunnelPhase::Upgrade) {
        corrupt_and_hold(&mut raw, &mut rd).await;
        return;
    }
    let mut buf = initial;
    // The gateway speaks first.
    let mut out = vec![peer.lcp_request()];
    if corruption == Some(TunnelPhase::Negotiation) {
        if write_batch(&mut wr, &out).await.is_ok() {
            corrupt_and_hold(&mut raw, &mut rd).await;
        }
        return;
    }
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        loop {
            match take_frame(&mut buf) {
                Ok(Some(ppp)) => {
                    let is_ipv4 = ppp
                        .strip_prefix(&[0xff, 0x03])
                        .unwrap_or(&ppp)
                        .starts_with(&[0x00, 0x21]);
                    if is_ipv4 && let Some(tx) = &to_test {
                        peer.shared.lock().counters.ipv4_packets += 1;
                        let at = if ppp.starts_with(&[0xff, 0x03]) { 4 } else { 2 };
                        let _ = tx.try_send(Bytes::copy_from_slice(&ppp[at..]));
                        continue;
                    }
                    for f in peer.handle(&ppp) {
                        if is_ipv4 {
                            if write_split(&mut wr, &f).await.is_err() {
                                return;
                            }
                        } else {
                            out.push(f);
                        }
                    }
                }
                Ok(None) => break,
                Err(()) => return,
            }
        }
        if !out.is_empty() {
            if write_batch(&mut wr, &out).await.is_err() {
                return;
            }
            out.clear();
        }
        if peer.script.stop_reading_once_open && peer.open_actions_done {
            // Hold both halves open, so the client's writes fill the pipe and block.
            let _held = (rd, wr);
            std::future::pending::<()>().await;
            return;
        }
        tokio::select! {
            event = tunnel_end.recv() => {
                match event {
                    Ok(TunnelEnd::CorruptRecord) => {
                        // Every earlier write was flushed, so this lands on a
                        // record boundary.
                        write_corrupt_record(&mut raw).await;
                        continue;
                    }
                    Ok(TunnelEnd::Terminate) => { let _ = write_batch(&mut wr, &[ctl(LCP, 5, 42, &[])]).await; }
                    Ok(TunnelEnd::TlsClose) => { let _ = wr.shutdown().await; }
                    Ok(TunnelEnd::TransportLoss) | Err(_) => {}
                }
                return;
            }
            r = rd.read(&mut chunk) => match r {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            },
            Some(p) = recv_inner(&mut from_test) => {
                if write_split(&mut wr, &frame(IPV4, &p)).await.is_err() {
                    return;
                }
            }
        }
    }
}
