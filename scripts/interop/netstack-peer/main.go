// Command netstack-peer is a WireGuard peer for the client's live interop tests on
// hosts without a WireGuard driver, such as hosted macOS and Windows CI runners.
//
// It runs wireguard-go on a userspace network stack, so it needs no TUN device, driver,
// root or administrator rights, and it shares no code with the client's boringtun
// engine. It listens for WireGuard on 127.0.0.1:51820 only and fails when that port is
// taken. Inside the tunnel, at 10.99.0.1, it serves:
//
//   - a TCP echo on port 7,
//   - a UDP echo on port 7,
//   - DNS over UDP on port 53, where desktop.test has one A record, 10.99.0.7.
//
// At start it generates both key pairs and writes the client profile <name>.toml and
// its key file <name>.key into -profile-dir (directory 0700 and files 0600 on unix; on
// Windows they inherit the directory's ACL). It never prints a key. It prints READY
// once every listener is up, and writes "HANDSHAKE ok" to -status-file as soon as the
// first handshake with the client completes. SIGINT or SIGTERM stops it.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	listenPort    = 51820
	tunnelMTU     = 1420
	keepaliveSecs = 25
	echoPort      = 7
	dnsPort       = 53
	dnsName       = "desktop.test."
	dnsTTL        = 60
	handshakeOK   = "HANDSHAKE ok\n"
	pollInterval  = 100 * time.Millisecond
)

var (
	loopback  = netip.MustParseAddr("127.0.0.1")
	peerIP    = netip.MustParseAddr("10.99.0.1")
	clientIP  = netip.MustParseAddr("10.99.0.2")
	dnsAnswer = netip.MustParseAddr("10.99.0.7")
	tunnelNet = netip.MustParsePrefix("10.99.0.0/24")
	validName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	errUsage  = errors.New("usage")
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("netstack-peer: ")
	if err := run(); err != nil {
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		log.Fatal(err)
	}
}

func run() error {
	fs := flag.NewFlagSet("netstack-peer", flag.ContinueOnError)
	profileDir := fs.String("profile-dir", "", "directory that receives the client profile and key file (required)")
	profileName := fs.String("profile", "desktop", "client profile name, [A-Za-z0-9_-]{1,64}")
	statusFile := fs.String("status-file", "", "file that receives \"HANDSHAKE ok\" after the first handshake (required)")
	wrongPeerKey := fs.Bool("wrong-peer-key", false, "negative control: write an unrelated peer public key into the profile, so no handshake can complete")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return errUsage
	}
	switch {
	case fs.NArg() != 0:
		return fmt.Errorf("unexpected arguments: %q", fs.Args())
	case *profileDir == "" || *statusFile == "":
		return errors.New("-profile-dir and -status-file are required")
	case !validName.MatchString(*profileName):
		return fmt.Errorf("invalid -profile %q (allowed: 1-64 of A-Z a-z 0-9 _ -)", *profileName)
	}
	// A status file left over from an earlier run must not pass for this run's handshake.
	if err := os.Remove(*statusFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale status file: %w", err)
	}

	peerKeys, err := newKeyPair()
	if err != nil {
		return err
	}
	clientKeys, err := newKeyPair()
	if err != nil {
		return err
	}
	profilePeerKey := peerKeys.public
	if *wrongPeerKey {
		unrelated, err := newKeyPair()
		if err != nil {
			return err
		}
		profilePeerKey = unrelated.public
		log.Print("negative control: the profile names an unrelated peer public key")
	}

	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{peerIP}, nil, tunnelMTU)
	if err != nil {
		return fmt.Errorf("create netstack: %w", err)
	}
	dev := device.NewDevice(tun, &loopbackBind{}, device.NewLogger(device.LogLevelError, "wireguard: "))
	defer dev.Close()
	// The peer has no endpoint: it learns the client's address from the handshake.
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\nreplace_peers=true\npublic_key=%s\nallowed_ip=%s\n",
		hex.EncodeToString(peerKeys.private[:]), listenPort,
		hex.EncodeToString(clientKeys.public[:]), netip.PrefixFrom(clientIP, 32))
	if err := dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("configure device: %w", err)
	}
	if err := dev.Up(); err != nil {
		return fmt.Errorf("listen on %s: %w", netip.AddrPortFrom(loopback, listenPort), err)
	}

	tcpEcho, err := tnet.ListenTCP(net.TCPAddrFromAddrPort(netip.AddrPortFrom(peerIP, echoPort)))
	if err != nil {
		return fmt.Errorf("tunnel TCP echo listener: %w", err)
	}
	defer tcpEcho.Close()
	udpEcho, err := tnet.ListenUDP(net.UDPAddrFromAddrPort(netip.AddrPortFrom(peerIP, echoPort)))
	if err != nil {
		return fmt.Errorf("tunnel UDP echo listener: %w", err)
	}
	defer udpEcho.Close()
	dns, err := tnet.ListenUDP(net.UDPAddrFromAddrPort(netip.AddrPortFrom(peerIP, dnsPort)))
	if err != nil {
		return fmt.Errorf("tunnel DNS listener: %w", err)
	}
	defer dns.Close()

	if err := writeProfile(*profileDir, *profileName, clientKeys.private, profilePeerKey); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go serveTCPEcho(tcpEcho)
	go serveUDPEcho(udpEcho)
	go serveDNS(dns)
	go watchHandshake(ctx, dev, *statusFile)

	fmt.Println("READY")
	<-ctx.Done()
	log.Print("stopping")
	return nil
}

// keyPair is a clamped X25519 private key and its public key.
type keyPair struct {
	private [32]byte
	public  [32]byte
}

func newKeyPair() (keyPair, error) {
	var kp keyPair
	if _, err := rand.Read(kp.private[:]); err != nil {
		return kp, fmt.Errorf("generate key: %w", err)
	}
	kp.private[0] &= 248
	kp.private[31] = (kp.private[31] & 127) | 64
	key, err := ecdh.X25519().NewPrivateKey(kp.private[:])
	if err != nil {
		return kp, fmt.Errorf("derive public key: %w", err)
	}
	copy(kp.public[:], key.PublicKey().Bytes())
	return kp, nil
}

// writeProfile writes <name>.key and <name>.toml into dir. Both are created fresh, so
// an existing file (or a symlink planted in its place) makes it fail instead of
// being followed or overwritten.
func writeProfile(dir, name string, clientPrivate, peerPublic [32]byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create profile directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		// MkdirAll keeps the mode of an existing directory; the client refuses one
		// that group or others can write.
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("restrict profile directory: %w", err)
		}
	}
	keyFile := name + ".key"
	if err := createFile(filepath.Join(dir, keyFile), base64.StdEncoding.EncodeToString(clientPrivate[:])+"\n"); err != nil {
		return fmt.Errorf("write client key file: %w", err)
	}
	profile := fmt.Sprintf(`protocol = "wireguard"

[wireguard]
private_key_file = %q
addresses = ["%s"]
dns = ["%s"]
mtu = %d

[wireguard.peer]
public_key = "%s"
endpoint = "%s"
allowed_ips = ["%s"]
persistent_keepalive = %d
`, keyFile, netip.PrefixFrom(clientIP, 32), peerIP, tunnelMTU,
		base64.StdEncoding.EncodeToString(peerPublic[:]), netip.AddrPortFrom(loopback, listenPort),
		tunnelNet, keepaliveSecs)
	if err := createFile(filepath.Join(dir, name+".toml"), profile); err != nil {
		return fmt.Errorf("write client profile: %w", err)
	}
	return nil
}

func createFile(path, contents string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, contents); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// watchHandshake polls the device until a peer reports a completed handshake, then
// records it in path. The file outlives the process, so a forced stop cannot hide it.
func watchHandshake(ctx context.Context, dev *device.Device, path string) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		state, err := dev.IpcGet()
		if err != nil {
			log.Printf("read device state: %v", err)
			continue
		}
		if !handshakeCompleted(state) {
			continue
		}
		if err := os.WriteFile(path, []byte(handshakeOK), 0o644); err != nil {
			log.Printf("write status file: %v", err)
			return
		}
		log.Print("first handshake completed")
		return
	}
}

// handshakeCompleted reports whether the UAPI state has a non-zero
// last_handshake_time_sec. Only that key is read: the state also holds the private key.
func handshakeCompleted(state string) bool {
	for line := range strings.Lines(state) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "last_handshake_time_sec="); ok && v != "0" {
			return true
		}
	}
	return false
}

func serveTCPEcho(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			log.Printf("tcp echo: accept: %v", err)
			return
		}
		// gVisor clears the remote address on reset, so keep it for the log.
		from := c.RemoteAddr().String()
		go func() {
			defer c.Close()
			if _, err := io.Copy(c, c); err != nil {
				log.Printf("tcp echo %s: %v", from, err)
			}
		}()
	}
}

func serveUDPEcho(c net.PacketConn) {
	buf := make([]byte, 64*1024)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			log.Printf("udp echo: read: %v", err)
			return
		}
		if _, err := c.WriteTo(buf[:n], from); err != nil {
			log.Printf("udp echo: reply to %s: %v", from, err)
		}
	}
}

func serveDNS(c net.PacketConn) {
	buf := make([]byte, 64*1024)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			log.Printf("dns: read: %v", err)
			return
		}
		reply, err := answerDNS(buf[:n])
		if err != nil {
			log.Printf("dns: dropped query from %s: %v", from, err)
			continue
		}
		if _, err := c.WriteTo(reply, from); err != nil {
			log.Printf("dns: reply to %s: %v", from, err)
		}
	}
}

// answerDNS answers one query: desktop.test IN A gets one record, other types for that
// name get an empty NOERROR answer, and every other name gets NXDOMAIN.
func answerDNS(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil {
		return nil, fmt.Errorf("parse header: %w", err)
	}
	if header.Response {
		return nil, errors.New("not a query")
	}
	question, err := p.Question()
	if err != nil {
		return nil, fmt.Errorf("parse question: %w", err)
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return nil, errors.New("want exactly one question")
	}

	reply := dnsmessage.Header{
		ID:               header.ID,
		Response:         true,
		OpCode:           header.OpCode,
		Authoritative:    true,
		RecursionDesired: header.RecursionDesired,
	}
	known := strings.EqualFold(question.Name.String(), dnsName) && question.Class == dnsmessage.ClassINET
	switch {
	case header.OpCode != 0:
		reply.RCode = dnsmessage.RCodeNotImplemented
	case !known:
		reply.RCode = dnsmessage.RCodeNameError
	}

	b := dnsmessage.NewBuilder(make([]byte, 0, 512), reply)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(question); err != nil {
		return nil, err
	}
	if reply.RCode == dnsmessage.RCodeSuccess && question.Type == dnsmessage.TypeA {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		rr := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: dnsTTL}
		if err := b.AResource(rr, dnsmessage.AResource{A: dnsAnswer.As4()}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// loopbackBind is a conn.Bind on one IPv4 UDP socket bound to 127.0.0.1, so the peer
// is reachable from this host only. wireguard-go's default bind listens on every
// interface.
type loopbackBind struct {
	mu sync.Mutex
	c  *net.UDPConn
}

// endpoint is a peer address seen by loopbackBind.
type endpoint netip.AddrPort

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e endpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}
func (e endpoint) DstIP() netip.Addr { return netip.AddrPort(e).Addr() }
func (e endpoint) SrcIP() netip.Addr { return netip.Addr{} }

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, port)))
	if err != nil {
		return nil, 0, err
	}
	b.c = c
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = endpoint(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *loopbackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return nil
	}
	err := b.c.Close()
	b.c = nil
	return err
}

func (b *loopbackBind) SetMark(uint32) error { return nil }

func (b *loopbackBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst, ok := ep.(endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, netip.AddrPort(dst)); err != nil {
			return err
		}
	}
	return nil
}

func (b *loopbackBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return endpoint(ap), nil
}

func (b *loopbackBind) BatchSize() int { return 1 }
