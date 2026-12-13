// Standalone, single-use SSTP test peer. TLS and the exporter are implemented
// by Go's standard library; the SSTP/PPP dialogue is scripted, not RRAS.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

func check(ok bool) {
	if !ok {
		_, _, line, _ := runtime.Caller(1)
		// No panic containing certificate, handshake, or payload bytes.
		panic(fmt.Sprintf("fixture condition failed on line %d", line))
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		_, _, line, _ := runtime.Caller(1)
		panic(fmt.Sprintf("fixture operation failed on line %d (%T)", line, err))
	}
	return v
}

type issuer struct {
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
}

func makeIssuer(name string) issuer {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der := must(x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key))
	return issuer{must(x509.ParseCertificate(der)), key}
}

func (i issuer) issue(name string, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: []string{name},
		NotBefore: i.ca.NotBefore, NotAfter: i.ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der := must(x509.CreateCertificate(rand.Reader, cert, i.ca, &key.PublicKey, i.key))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func arrange(dir, endpoint string) (*tls.Config, *tls.Config) {
	https, auth := makeIssuer("HTTPS Test"), makeIssuer("EAP Test")
	outer := https.issue("outer.test", 2, x509.ExtKeyUsageServerAuth)
	inner := auth.issue("inner.test", 2, x509.ExtKeyUsageServerAuth)
	user := auth.issue("client.test", 3, x509.ExtKeyUsageClientAuth)
	write := func(name, kind string, der []byte) {
		data := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
		check(os.WriteFile(filepath.Join(dir, name), data, 0600) == nil)
	}
	write("outer.pem", "CERTIFICATE", https.ca.Raw)
	write("inner.pem", "CERTIFICATE", auth.ca.Raw)
	write("client.pem", "CERTIFICATE", user.Certificate[0])
	write("client.key", "PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(user.PrivateKey)))
	profile := fmt.Sprintf(`protocol = "sstp"
[sstp]
endpoint = "%s"
gateway_name = "outer.test"
gateway_ca_file = "outer.pem"
eap_identity = "anonymous"
eap_server_name = "inner.test"
eap_ca_file = "inner.pem"
cert_file = "client.pem"
key_file = "client.key"
routes = ["10.11.12.1/32"]
`, endpoint)
	check(os.WriteFile(filepath.Join(dir, "fixture.toml"), []byte(profile), 0600) == nil)
	roots := x509.NewCertPool()
	roots.AddCert(auth.ca)
	return &tls.Config{Certificates: []tls.Certificate{outer}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true},
		&tls.Config{Certificates: []tls.Certificate{inner}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
}

const (
	lcp  = 0xc021
	eap  = 0xc227
	ipcp = 0x8021
)

var be = binary.BigEndian

type peer struct{ net.Conn }

func (p peer) write(b []byte) { check(must(p.Write(b)) == len(b)) }

func (p peer) frame() []byte {
	h := make([]byte, 4)
	must(io.ReadFull(p, h))
	size := int(be.Uint16(h[2:]))
	check(h[0] == 16 && size >= 8 && size <= 4095)
	b := make([]byte, size)
	copy(b, h)
	must(io.ReadFull(p, b[4:]))
	return b
}

func (p peer) packet(proto uint16) []byte {
	b := p.frame()
	check(b[1] == 0 && be.Uint16(b[4:]) == 0xff03 && be.Uint16(b[6:]) == proto)
	return b[8:]
}

func (p peer) send(proto uint16, b []byte) {
	f := []byte{16, 0, 0, 0, 255, 3, 0, 0}
	be.PutUint16(f[2:], uint16(len(b)+8))
	be.PutUint16(f[6:], proto)
	p.write(append(f, b...))
}

func (p peer) expect(proto uint16, b []byte) { check(bytes.Equal(p.packet(proto), b)) }

func (p peer) open(port int) []byte {
	b := make([]byte, 0, 512)
	for !bytes.HasSuffix(b, []byte("\r\n\r\n")) {
		check(len(b) < 8192)
		var c [1]byte
		must(io.ReadFull(p, c[:]))
		b = append(b, c[0])
	}
	check(bytes.HasPrefix(b, []byte("SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n")))
	check(bytes.Contains(b, []byte(fmt.Sprintf("\r\nHost: outer.test:%d\r\n", port))))
	check(bytes.Contains(b, []byte("\r\nContent-Length: 18446744073709551615\r\n")))
	p.write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n"))
	check(bytes.Equal(p.frame(), []byte{16, 1, 0, 14, 0, 1, 0, 1, 0, 1, 0, 6, 0, 1}))
	nonce := make([]byte, 32)
	must(rand.Read(nonce))
	p.write(append([]byte{16, 1, 0, 48, 0, 2, 0, 1, 0, 4, 0, 40, 0, 0, 0, 2}, nonce...))
	p.expect(lcp, []byte{1, 1, 0, 4})
	p.send(lcp, []byte{1, 9, 0, 12, 1, 4, 5, 120, 3, 4, 0xc2, 0x27})
	p.expect(lcp, []byte{2, 9, 0, 12, 1, 4, 5, 120, 3, 4, 0xc2, 0x27})
	p.send(lcp, []byte{2, 1, 0, 4})
	return nonce
}

// Adapt Go's TLS stream to EAP-TLS flights. Buffer writes until the server
// needs another flight or explicitly sends its protected success indication.
type eapTLS struct {
	peer
	id                byte
	inbound, outbound bytes.Buffer
}

func (s *eapTLS) request(body []byte) []byte {
	s.id++
	req := append([]byte{1, s.id, 0, 0}, body...)
	be.PutUint16(req[2:], uint16(len(req)))
	s.send(eap, req)
	res := s.packet(eap)
	check(len(res) >= 5 && res[0] == 2 && res[1] == s.id && int(be.Uint16(res[2:])) == len(res) && res[4] == body[0])
	// Duplicate every request. A restart, fragment skip, or fresh TLS
	// response would break the transcript or byte-for-byte equality.
	s.send(eap, req)
	s.expect(eap, res)
	return res[5:]
}

func (s *eapTLS) collect(res []byte) {
	expected := -1
	for {
		check(len(res) >= 2 && res[0]&0x3f == 0)
		flags := res[0]
		res = res[1:]
		if flags&0x80 != 0 {
			check(expected < 0 && len(res) > 4)
			expected = int(be.Uint32(res))
			res = res[4:]
		}
		s.inbound.Write(res)
		check(s.inbound.Len() <= 65536)
		if flags&0x40 == 0 {
			break
		}
		check(s.inbound.Len() < expected)
		res = s.request([]byte{13, 0})
	}
	check(expected < 0 || s.inbound.Len() == expected)
}

func (s *eapTLS) flush() []byte {
	total := s.outbound.Len()
	check(total > 0)
	for {
		body := []byte{13, 0}
		if s.outbound.Len() > 211 {
			body[1] = 0x40
			if s.outbound.Len() == total {
				body[1] |= 0x80
				body = be.AppendUint32(body, uint32(total))
			}
		}
		body = append(body, s.outbound.Next(211)...)
		res := s.request(body)
		if s.outbound.Len() == 0 {
			return res
		}
		check(bytes.Equal(res, []byte{0}))
	}
}

func (s *eapTLS) Read(b []byte) (int, error) {
	if s.inbound.Len() == 0 {
		s.collect(s.flush())
	}
	return s.inbound.Read(b)
}

func (s *eapTLS) Write(b []byte) (int, error) {
	check(s.outbound.Len()+len(b) <= 65536)
	return s.outbound.Write(b)
}

func mac(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func (p peer) authenticate(inner *tls.Config, nonce, leaf []byte) {
	s := &eapTLS{peer: p, id: 253} // Exercise wrap-around as well as duplicates.
	check(string(s.request([]byte{1})) == "anonymous")
	s.collect(s.request([]byte{13, 32}))
	tlsPeer := tls.Server(s, inner)
	check(tlsPeer.Handshake() == nil)
	state := tlsPeer.ConnectionState()
	check(state.ServerName == "inner.test" && len(state.VerifiedChains) > 0)
	check(state.PeerCertificates[0].VerifyHostname("client.test") == nil)
	check(must(tlsPeer.Write([]byte{0})) == 1)
	check(bytes.Equal(s.flush(), []byte{0}))
	p.send(eap, []byte{3, s.id, 0, 4})
	key := must(state.ExportKeyingMaterial("EXPORTER_EAP_TLS_Key_Material", []byte{13}, 128))
	cmk := mac(key[:32], []byte("SSTP inner method derived CMK\x20\x00\x01"))
	hash := sha256.Sum256(leaf)
	want := append([]byte{16, 1, 0, 112, 0, 4, 0, 1, 0, 3, 0, 104, 0, 0, 0, 2}, nonce...)
	want = append(want, hash[:]...)
	tag := mac(cmk, append(want, make([]byte, 32)...))
	check(hmac.Equal(p.frame(), append(want, tag...)))
	fmt.Println("PASS independent Go mutual EAP-TLS 1.3, exact retransmissions and SHA-256 binding")
}

func (p peer) ipcp() {
	p.expect(ipcp, []byte{1, 1, 0, 22, 3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0, 131, 6, 0, 0, 0, 0})
	p.send(0x80fd, []byte{1, 12, 0, 4})
	p.expect(lcp, []byte{8, 1, 0, 10, 0x80, 0xfd, 1, 12, 0, 4})
	p.send(ipcp, []byte{4, 1, 0, 10, 131, 6, 0, 0, 0, 0})
	p.expect(ipcp, []byte{1, 2, 0, 16, 3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0})
	p.send(ipcp, []byte{3, 2, 0, 16, 3, 6, 10, 11, 12, 2, 129, 6, 10, 11, 12, 1})
	p.expect(ipcp, []byte{1, 3, 0, 16, 3, 6, 10, 11, 12, 2, 129, 6, 10, 11, 12, 1})
	p.send(ipcp, []byte{2, 3, 0, 16, 3, 6, 10, 11, 12, 2, 129, 6, 10, 11, 12, 1})
	p.send(ipcp, []byte{1, 45, 0, 10, 3, 6, 10, 11, 12, 1})
	p.expect(ipcp, []byte{2, 45, 0, 10, 3, 6, 10, 11, 12, 1})
}

// Swap source/destination as complete words; both one's-complement checksums
// are invariant. No IP traffic leaves the process and no host TUN is created.
func (p peer) echo(probe bool) {
	pkt := p.packet(0x21)
	check(len(pkt) == 540 && pkt[0] == 0x45 && be.Uint16(pkt[2:]) == 540 && pkt[9] == 17)
	check(bytes.Equal(pkt[12:20], []byte{10, 11, 12, 2, 10, 11, 12, 1}))
	check(be.Uint16(pkt[20:]) == 9001 && be.Uint16(pkt[22:]) == 9000 && be.Uint16(pkt[24:]) == 520)
	// Resolve the server's control exchange before the client can issue
	// another datagram, even on a very fast local loopback.
	if probe {
		p.send(0x8057, []byte{1, 13, 0, 14, 1, 10, 2, 0, 0, 0, 0, 0, 0, 7})
		p.expect(lcp, []byte{8, 2, 0, 20, 0x80, 0x57, 1, 13, 0, 14, 1, 10, 2, 0, 0, 0, 0, 0, 0, 7})
		p.write([]byte{16, 1, 0, 8, 0, 8, 0, 0})
		check(bytes.Equal(p.frame(), []byte{16, 1, 0, 8, 0, 9, 0, 0}))
	}
	pkt[15], pkt[19] = pkt[19], pkt[15]
	be.PutUint16(pkt[20:], 9000)
	be.PutUint16(pkt[22:], 9001)
	p.send(0x21, pkt)
}

func exercise(l *net.TCPListener, outer, inner *tls.Config, soak bool) {
	check(l.SetDeadline(time.Now().Add(15*time.Second)) == nil)
	tcp := must(l.AcceptTCP())
	defer tcp.Close()
	check(tcp.RemoteAddr().(*net.TCPAddr).IP.IsLoopback())
	check(tcp.SetDeadline(time.Now().Add(90*time.Second)) == nil)
	tlsPeer := tls.Server(tcp, outer)
	check(tlsPeer.Handshake() == nil && tlsPeer.ConnectionState().ServerName == "outer.test")
	p := peer{tlsPeer}
	nonce := p.open(tcp.LocalAddr().(*net.TCPAddr).Port)
	p.authenticate(inner, nonce, outer.Certificates[0].Certificate[0])
	p.ipcp()
	p.echo(true)
	request := []byte{16, 1, 0, 8, 0, 8, 0, 0}
	reply := []byte{16, 1, 0, 8, 0, 9, 0, 0}
	if soak {
		start := time.Now()
		check(bytes.Equal(p.frame(), request))
		interval := time.Since(start)
		check(interval >= 59*time.Second && interval < 65*time.Second)
		p.write(reply)
		fmt.Println("PASS wall-clock SSTP idle probe", interval.Round(time.Millisecond))
	}
	p.echo(false)
	check(bytes.Equal(p.frame(), []byte{16, 1, 0, 20, 0, 6, 0, 1, 0, 2, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0}))
	fmt.Println("PASS IPCP, split filter, two UDP echoes, server probe and client disconnect")
}

func main() {
	check(len(os.Args) == 3 && (os.Args[1] == "smoke" || os.Args[1] == "soak") && filepath.IsAbs(os.Args[2]))
	check(os.Getuid() != 0)
	l := must(net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	defer l.Close()
	dir := must(os.MkdirTemp("", "sstp-check-"))
	defer func() { check(os.RemoveAll(dir) == nil) }()
	outer, inner := arrange(dir, l.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[2], "--ignored", "--exact", "scripted_go_peer", "--color", "never")
	cmd.Dir = dir
	cmd.Env = []string{"VPNRS_SSTP_LAB=" + os.Args[1]}
	var result bytes.Buffer
	cmd.Stdout = &result
	check(cmd.Start() == nil)
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	exercise(l, outer, inner, os.Args[1] == "soak")
	check(cmd.Wait() == nil)
	check(bytes.Count(result.Bytes(), []byte("test result: ok. 1 passed; 0 failed; 0 ignored;")) == 1)
	fmt.Println("PASS one Rust public profile test; no external gateway or RRAS assertion")
}
