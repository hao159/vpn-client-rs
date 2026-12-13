# Tự kiểm thử vpn-client-rs

**Chạy nhanh:** nếu đã có mã nguồn và cache, bắt đầu ở mục 2.
Không cần kích hoạt GitHub Actions, đăng nhập VM từ xa hay dùng tài khoản VPN.
Các kết quả cũ dưới đây luôn gắn với phiên bản đã chạy, không phải chứng nhận cho
nhánh vừa kéo về.

## 1. Lấy mã và chuẩn bị cache một lần

Dùng Linux x86-64, tài khoản thường, Git, Bash 4+, Python 3, trình biên dịch C
và rustup. Bước này cần mạng nếu máy chưa có mã hoặc phụ thuộc. Từ **thư mục
mới**, lấy riêng nhánh thử, không đụng tới bản đang làm:

```bash
git clone --branch feat/vpn-matrix-next --single-branch https://github.com/hao159/vpn-client-rs.git vpn-client-lab
cd vpn-client-lab
git rev-parse HEAD
git status --short
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy
cargo fetch --locked
```

Nếu đã có bản clone riêng trên đúng nhánh, kiểm tra `git branch --show-current`
và `git status --short`. Chỉ khi cây làm việc sạch mới dùng
`git pull --ff-only origin feat/vpn-matrix-next` rồi cập nhật cache.
Đối chiếu `git rev-parse HEAD` với SHA được bàn giao. Khi cần lặp lại trên
máy không có mạng, chuẩn bị sẵn cả source, toolchain và cache Cargo
(registry **và** git, gồm bản vá smoltcp) trên cùng hệ điều hành/kiến trúc.

## 2. Kiểm thử offline

Chạy từ thư mục gốc. [Script](../../scripts/interop/verify-local.sh) mặc định
chỉ kiểm tra công cụ, cache và `Cargo.lock`. Nó không tự cài gói hoặc gọi SSH.
Các bài thử dùng bộ nhớ hoặc socket cục bộ. Không truyền profile hay mật khẩu thật.

```bash
bash scripts/interop/verify-local.sh --preflight
bash scripts/interop/verify-local.sh --focused
bash scripts/interop/verify-local.sh --workspace
```

- `--preflight` không kết nối VPN. Nếu thiếu gói, quay lại mục 1 khi có mạng.
- `--focused` kiểm tra các điều kiện của bộ lab bằng dữ liệu giả, rồi chạy
  registry, SSTP, CSTP, Fortinet SSL, IPsec và L2TP. Tại `377de56` có **312**
  bài Rust đạt (5 + 6 + 1 + 3 + 278 + 19). Số bài có thể tăng khi cập nhật.
- `--workspace` biên dịch riêng từng feature, kiểm tra registry rồi chạy
  workspace với `--all-features --locked --offline --no-fail-fast`. Không cộng
  số bài của hai lệnh. `ignored` là chưa chạy. `EPERM` khi tạo socket Unix
  là lỗi môi trường cần kiểm tra lại trên Linux bình thường, **không** tính đạt.
- Nếu test dừng, giữ mã lỗi, tên test và SHA. Không dùng `--ignored` cho
  cả workspace: nhiều ca live cần peer chuyên dụng.

### Kiểm tra riêng tính năng mới

```bash
cargo test --offline --locked -p vpn-client-rs --no-default-features --features sstp --test sstp
cargo test --offline --locked -p vpn-client-rs --no-default-features --features anyconnect --test anyconnect_offline
cargo test --offline --locked -p vpn-ipsec --lib --features l2tp-rekey transport_review::control::ppp::ipv4
```

- [SSTP](profiles.md#sstp): thư viện đọc/ghi TOML với CA của HTTPS và EAP
  tách biệt, chứng chỉ client và tệp khóa có kiểm tra quyền. Không có CLI
  hoặc tự kết nối lại.
- [CSTP](../../crates/vpn-anyconnect/README.md) tại `296618f`: 7 ca giả lập,
  gồm `Profile::load_anyconnect` đọc chính sách TOML không chứa bí mật.
  Ứng dụng đối chiếu IP, cổng và tên TLS với đích đã được phép, truyền CA DER
  và cookie mới trong bộ nhớ cho mỗi lần thử. Không ghi cookie vào TOML;
  `Profile::load` thông thường không cấp quyền mở phiên.
- [L2TP/IPsec](../reports/l2tp-transport-offline.md) tại `de6e3ab`: bộ lọc
  trên phải chạy 7 ca (4 IPv4 + 3 đổi khóa). Đây là **một phần** của 281 bài
  IPsec; 19 bài L2TP thuộc crate khác. Chỉ mô phỏng một lần thay CHILD_SA
  do client yêu cầu. Luồng dữ liệu tạm dừng đến khi peer xác nhận xóa SA cũ.
  Thời hạn và hạn mức gói không được đặt lại.

CI tại `377de56` đã dừng theo yêu cầu sau khi các bước định dạng, Clippy
và test workspace đạt trên ba hệ điều hành. Không coi cả lượt đó là đạt
hay dùng nó để kết luận cho các thay đổi sau này.

## 3. WireGuard trên localhost, không Docker

Cần Go theo [go.mod](../../scripts/interop/netstack-peer/go.mod), Bash, Python 3
và UDP `127.0.0.1:51820` còn trống. Khi còn mạng, nạp cache riêng bằng
`(cd scripts/interop/netstack-peer && go mod download)`. Sau đó chạy lần lượt:

```bash
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 GOPROXY=off GOTOOLCHAIN=local
bash scripts/interop/run-loopback.sh library
bash scripts/interop/run-loopback.sh foreground
bash scripts/interop/run-loopback.sh daemon
bash scripts/interop/run-loopback.sh soak
```

`library` cần đủ 5 ca và handshake. `daemon` phải giữ ID phiên, ngắt luồng cũ,
bắt tay mới, echo được qua listener cũ rồi dọn phiên. `soak` gồm 100 MiB và
200 giây. Đây là wireguard-go cùng máy, IPv4/IPv6 **bên trong** đường hầm;
kênh ngoài vẫn là IPv4 loopback. [Kết quả cũ](../reports/ci-matrix-2026-12.md):
macOS 26 và Windows Server 2025 mỗi bên 5/5 tại `2e4c1de`; Linux daemon
`53ef176` phục hồi sau khi tạm dừng peer, không phải khởi động lại peer.
Không chạy script POSIX này trong PowerShell.

## 4. Lab peer thật trên Linux dùng một lần

**Không phải chế độ offline thuần.** Chỉ chạy khi chủ máy chủ động chọn trên
VM Linux x86-64 sạch, có thể hủy sau mỗi ca. Không dùng máy production, máy
đang giữ kết nối công ty hay Docker từ xa. Không chạy script bằng root.
Cần Docker rootful cục bộ (`/var/run/docker.sock`, quyền tương đương quản trị),
`/dev/net/tun`, OpenSSL, iproute2, `strace -yy` được phép theo dõi tiến trình
con. Docker tạo bridge và container tạm; **peer** cần TUN/NET_ADMIN, client
Rust thì không. Việc kéo image/cài gói vào container có thể cần mạng.

Mở shell mới trong VM, không đặt `VPNRS_VM`, `VPNRS_VM_KEY`, `VPNRS_VM_PEER_IP`,
`VPNRS_M2_IMAGE` hay cấu hình Docker từ xa. `--lab-check` chỉ xem điều kiện
tĩnh, không chạm daemon. Đừng chạy trực tiếp bộ điều khiển từ xa mặc định.

```bash
bash scripts/interop/verify-local.sh --lab-check
# Chọn đúng MỘT ca trên một VM sạch. Ví dụ kiểm tra đổi khóa:
VPNRS_DISPOSABLE_DOCKER=1 bash scripts/interop/verify-local.sh --lab auth-only-token
```

Thay đối số cuối bằng đúng một tên dưới đây. [Lab lịch sử](../reports/linux-peer-lab-2026-12.md)
`718f5d8` đã qua cả bốn; bản vừa kéo về phải tự chạy lại mới được tính.

| Ca | Điều kiện đạt |
| --- | --- |
| `auth-only` | OpenVPN 2.6.14, xác minh tên và CA máy chủ, không dùng chứng chỉ client, TCP echo và kết thúc phiên |
| `cli-auth-only` | Import, hỏi mật khẩu, kết nối, xem trạng thái, echo qua proxy và ngắt; kiểm tra daemon và đối chứng |
| `auth-only-token` | Một lần xác minh mật khẩu, ít nhất hai lần làm mới token. Trước đây 360/360 ICMP trong 36 giây, không phải cam kết hiệu năng |
| `client-natt` | strongSwan 6.0.1: đối chứng dùng ESP nguyên bản, client Rust dùng ESP trong UDP; phải khớp endpoint và SA lúc echo, rồi xóa SA. Không chứng minh NAT vật lý hoặc FortiGate |

Kiểm tra mã thoát 0, đúng tên ca, `teardown: PASS` và `host-snapshot: PASS`
trong `target/interop-m2/<run-id>/summary.txt` hoặc `target/interop-m3/<run-id>/summary.txt`.
Giữ log thô, ảnh chụp mạng, cấu hình và khóa trong VM. Khi báo lỗi chỉ gửi
SHA, OS, phiên bản peer, tên ca, trạng thái và thông báo đã ẩn dữ liệu nhạy cảm.

### Thử riêng ocserv

Nhánh có bộ lab thủ công từ `f6e3677`. Cần Linux x86-64, Python 3.10+,
OpenSSL 3 và GNU coreutils. Không dùng lệnh `--lab` ở trên cho ocserv.

1. `bash scripts/interop/ocserv/run.sh --preflight` chỉ kiểm tra cục bộ,
   không cần Docker. Dòng `live gateway NOT RUN` là bình thường.
2. Trên VM dùng một lần, khi còn mạng chạy
   `bash scripts/interop/ocserv/run.sh --prepare` để tạo image. Thao tác
   này không mở phiên VPN.
3. Giữ nguyên mã và toolchain, ngắt mạng ngoài của VM rồi chạy
   `bash scripts/interop/ocserv/run.sh --run`. Ghi riêng các mốc DNS,
   kết nối TCP, ghi/đọc đủ payload TCP, UDP và ngắt phiên. Không coi DNS
   thành công là đã qua toàn bộ luồng.

## 5. Những gì chưa thể kết luận

| Đường kết nối | Đã kiểm tra | Chưa đủ bằng chứng |
| --- | --- | --- |
| [SSTP](../research/sstp-transport.md) | HTTPS, EAP-TLS hai chiều, IPv4 TCP/UDP, DNS A/AAAA qua IPv4 và chuyển sang TCP | Chưa thử Windows RRAS. Cần máy chủ lab đúng chính sách, kiểm tra chứng chỉ, định tuyến, DNS và đóng phiên; AAAA không phải tải IPv6 |
| [AnyConnect/CSTP](../../crates/vpn-anyconnect/README.md) | IPv4 và dual stack với peer giả lập. [ocserv 1.3.0-2, `60495a4`](https://github.com/hao159/vpn-client-rs/actions/runs/49129730930/job/151129746197): OpenConnect đăng nhập, Rust nhận IPv4, kiểm tra tuyến, DNS, TCP/UDP echo và ngắt phiên; lab đã gỡ TUN | Chỉ một phiên IPv4 trên Linux. Chưa xác nhận IPv6 với ocserv, Cisco, DTLS, SSO hoặc đăng nhập trực tiếp bằng Rust |
| [L2TP/IPsec](../reports/l2tp-transport-offline.md) | `vpn-ipsec/l2tp-ipv4` nội bộ: IKEv2 → ESP → L2TP → EAP-TLS → IPCP → UDP 996 byte và TCP 4.096 byte giữa hai stack giả lập | Tối đa 30 giây và tổng 1.024 gói được chấp nhận giữa hai địa chỉ. Không có engine công khai, socket ngoài, DNS, NAT, đổi khóa định kỳ, đổi khóa IKE hoặc xác nhận gateway |
| [Fortinet](../adr/0008-fortinet.md) | IPsec và SSL có bài thử cục bộ riêng | Đợi licence full-encryption và FortiGate lab được phép; phải thử riêng IPsec và firmware có hỗ trợ SSL VPN tunnel mode |

Mã workspace dùng [MIT](../../LICENSE-MIT) hoặc [Apache-2.0](../../LICENSE-APACHE).
Peer ngoài có điều khoản riêng. Repository không cấp licence FortiGate và không
cần tài khoản thật cho các bước trên. Xem thêm [ma trận đầy đủ](../PROTOCOL_MATRIX.md).
