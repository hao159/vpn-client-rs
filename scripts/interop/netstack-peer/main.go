// Command netstack-peer is a WireGuard peer for the client's live interop tests on
// hosts without a WireGuard driver, such as hosted macOS and Windows CI runners.
//
// It runs wireguard-go on a userspace network stack, so it needs no TUN device, driver,
// root or administrator rights, and it shares no code with the client's boringtun
// engine. It binds only 127.0.0.1 or, with -outer6, [::1], on a UDP port the OS
// assigns, so a port reserved or held on the host cannot stop it; the profile names
// the port it got.
// With -psk the two peers also share a fresh random key, written in a separate
// private file. Inside the tunnel, at 10.99.0.1 and fd99::1, it serves:
//
//   - a TCP echo on port 7,
//   - a UDP echo on port 7,
//   - DNS over UDP on port 53: desktop.test A 10.99.0.7 and v6.test AAAA fd99::7.
//
// At start it generates both key pairs and writes the client profile <name>.toml and
// its key file <name>.key into -profile-dir, which must not exist yet (directory 0700
// and files 0600 on unix; on Windows a protected DACL for the current user, SYSTEM and
// Administrators, which the files inherit). It never prints a key. It prints READY
// once every listener is up, and writes "HANDSHAKE ok" to -status-file as soon as the
// first handshake with the client completes. SIGINT or SIGTERM stops it.
//
// With -state-file it also saves its own private key, the client's public key, the
// PSK and its address to that new private file. A later process started with -resume
// and the same -state-file restarts the peer: same keys and address, but no WireGuard
// session, tunnel connections or profile write. It never reads the client's key.
//
// With -listen it binds one IPv4 address and port instead, for an isolated lab network
// such as the NAT lab, where the client reaches it only through an address
// translator. Each time a datagram arrives from a source other than the previous
// datagram's, it logs "datagram source changed to <addr:port>", so the lab can see
// the client's translated address move.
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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	tunnelMTU     = 1420
	keepaliveSecs = 25
	echoPort      = 7
	dnsPort       = 53
	dnsName       = "desktop.test."
	dnsName6      = "v6.test."
	dnsTTL        = 60
	handshakeOK   = "HANDSHAKE ok\n"
	pollInterval  = 100 * time.Millisecond
	statsInterval = 10 * time.Second
	// sendErrorLogEvery limits how often repeated send errors are logged.
	sendErrorLogEvery = 1000
)

var (
	peerIP     = netip.MustParseAddr("10.99.0.1")
	peerIP6    = netip.MustParseAddr("fd99::1")
	clientIP6  = netip.MustParseAddr("fd99::2")
	tunnelNet6 = netip.MustParsePrefix("fd99::/64")
	dnsAnswer6 = netip.MustParseAddr("fd99::7")
	clientIP   = netip.MustParseAddr("10.99.0.2")
	dnsAnswer  = netip.MustParseAddr("10.99.0.7")
	tunnelNet  = netip.MustParsePrefix("10.99.0.0/24")
	validName  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	errUsage   = errors.New("usage")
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
	outer6 := fs.Bool("outer6", false, "bind the WireGuard UDP socket only to [::1]")
	usePSK := fs.Bool("psk", false, "use a fresh ephemeral preshared key as well as both static keys")
	wrongPeerKey := fs.Bool("wrong-peer-key", false, "negative control: write an unrelated peer public key into the profile, so no handshake can complete")
	stateFile := fs.String("state-file", "", "new private file that receives the peer's keys and address, for a later -resume")
	resume := fs.Bool("resume", false, "restart from -state-file: same keys and address, fresh WireGuard state, no profile write")
	listenOn := fs.String("listen", "", "bind this IPv4 address:port instead of loopback; only on an isolated lab network")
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
	case *resume && *stateFile == "":
		return errors.New("-resume requires -state-file")
	case *resume && (*outer6 || *usePSK || *wrongPeerKey || *listenOn != ""):
		return errors.New("-resume takes the address and keys from -state-file only")
	case *listenOn != "" && *outer6:
		return errors.New("-listen and -outer6 are exclusive")
	}
	var listenAddr netip.AddrPort
	if *listenOn != "" {
		var err error
		listenAddr, err = netip.ParseAddrPort(*listenOn)
		if err != nil || !listenAddr.Addr().Is4() || listenAddr.Addr().IsUnspecified() || listenAddr.Port() == 0 {
			return fmt.Errorf("invalid -listen %q: want a specific IPv4 address and a non-zero port", *listenOn)
		}
	}
	// A status file left over from an earlier run must not pass for this run's handshake.
	if err := os.Remove(*statusFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale status file: %w", err)
	}

	var st peerState
	if *resume {
		var err error
		if st, err = readState(*stateFile); err != nil {
			return err
		}
		log.Print("restarting from saved keys and address, with no WireGuard session")
	} else {
		peerKeys, err := newKeyPair()
		if err != nil {
			return err
		}
		clientKeys, err := newKeyPair()
		if err != nil {
			return err
		}
		st = peerState{peerPrivate: peerKeys.private, peerPublic: peerKeys.public,
			clientPrivate: clientKeys.private, clientPublic: clientKeys.public}
		st.listen = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)
		if *outer6 {
			st.listen = netip.AddrPortFrom(netip.IPv6Loopback(), 0)
		}
		if listenAddr.IsValid() {
			st.listen = listenAddr
		}
		if *usePSK {
			st.psk = new([32]byte)
			if _, err := rand.Read(st.psk[:]); err != nil {
				return fmt.Errorf("generate PSK: %w", err)
			}
		}
	}
	profilePeerKey := st.peerPublic
	if *wrongPeerKey {
		unrelated, err := newKeyPair()
		if err != nil {
			return err
		}
		profilePeerKey = unrelated.public
		log.Print("negative control: the profile names an unrelated peer public key")
	}

	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{peerIP, peerIP6}, nil, tunnelMTU)
	if err != nil {
		return fmt.Errorf("create netstack: %w", err)
	}
	loopback := st.listen.Addr()
	bind := &loopbackBind{addr: loopback, lab: listenAddr.IsValid()}
	dev := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelError, "wireguard: "))
	defer dev.Close()
	// The peer has no endpoint: it learns the client's address from the handshake.
	// listen_port=0 lets the OS pick a free port, which bind reports after Up. A
	// restart asks for the saved port again.
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\nreplace_peers=true\npublic_key=%s\nallowed_ip=%s\nallowed_ip=%s\n",
		hex.EncodeToString(st.peerPrivate[:]), st.listen.Port(),
		hex.EncodeToString(st.clientPublic[:]), netip.PrefixFrom(clientIP, 32), netip.PrefixFrom(clientIP6, 128))
	if st.psk != nil {
		uapi += "preshared_key=" + hex.EncodeToString(st.psk[:]) + "\n"
	}
	if err := dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("configure device: %w", err)
	}
	if err := dev.Up(); err != nil {
		return fmt.Errorf("listen on %s: %w", loopback, err)
	}
	listen, err := bind.localAddr()
	if err != nil {
		return err
	}
	log.Printf("listening on %s", listen)

	for _, addr := range []netip.Addr{peerIP, peerIP6} {
		tcpEcho, err := tnet.ListenTCP(net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr, echoPort)))
		if err != nil {
			return fmt.Errorf("tunnel TCP echo listener: %w", err)
		}
		defer tcpEcho.Close()
		udpEcho, err := tnet.ListenUDP(net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, echoPort)))
		if err != nil {
			return fmt.Errorf("tunnel UDP echo listener: %w", err)
		}
		defer udpEcho.Close()
		dns, err := tnet.ListenUDP(net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, dnsPort)))
		if err != nil {
			return fmt.Errorf("tunnel DNS listener: %w", err)
		}
		defer dns.Close()

		go serveTCPEcho(tcpEcho)
		go serveUDPEcho(udpEcho)
		go serveDNS(dns)
	}

	if *resume {
		if listen != st.listen {
			return fmt.Errorf("restarted on %s, not the saved %s", listen, st.listen)
		}
	} else {
		if err := writeProfile(*profileDir, *profileName, st.clientPrivate, profilePeerKey, listen, st.psk); err != nil {
			return err
		}
		st.listen = listen
		if *stateFile != "" {
			if err := writeState(*stateFile, st); err != nil {
				return err
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go watchDevice(ctx, dev, *statusFile)

	fmt.Println("READY")
	<-ctx.Done()
	log.Print("stopping")
	return nil
}

// peerState is what a restarted peer needs: its keys, the client's public key, the
// PSK and the address it listens on. The client's private key is only kept in memory
// until the profile is written; it is never saved here.
type peerState struct {
	peerPrivate, peerPublic     [32]byte
	clientPrivate, clientPublic [32]byte
	psk                         *[32]byte
	listen                      netip.AddrPort
}

func writeState(path string, st peerState) error {
	text := fmt.Sprintf("peer_private=%s\npeer_public=%s\nclient_public=%s\nlisten=%s\n",
		hex.EncodeToString(st.peerPrivate[:]), hex.EncodeToString(st.peerPublic[:]),
		hex.EncodeToString(st.clientPublic[:]), st.listen)
	if st.psk != nil {
		text += "psk=" + hex.EncodeToString(st.psk[:]) + "\n"
	}
	if err := createFile(path, text); err != nil {
		return fmt.Errorf("write peer state: %w", err)
	}
	return nil
}

func readState(path string) (peerState, error) {
	var st peerState
	data, err := os.ReadFile(path)
	if err != nil {
		return st, fmt.Errorf("read peer state: %w", err)
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || seen[key] {
			return st, errors.New("malformed peer state")
		}
		seen[key] = true
		var dst *[32]byte
		switch key {
		case "peer_private":
			dst = &st.peerPrivate
		case "peer_public":
			dst = &st.peerPublic
		case "client_public":
			dst = &st.clientPublic
		case "psk":
			st.psk = new([32]byte)
			dst = st.psk
		case "listen":
			if st.listen, err = netip.ParseAddrPort(value); err != nil || !st.listen.Addr().IsLoopback() || st.listen.Port() == 0 {
				return st, errors.New("malformed peer state")
			}
			continue
		default:
			return st, errors.New("malformed peer state")
		}
		if b, err := hex.DecodeString(value); err != nil || len(b) != 32 {
			return st, errors.New("malformed peer state")
		} else {
			copy(dst[:], b)
		}
	}
	if !seen["peer_private"] || !seen["peer_public"] || !seen["client_public"] || !seen["listen"] {
		return st, errors.New("incomplete peer state")
	}
	return st, nil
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

// writeProfile creates dir and writes <name>.key and <name>.toml into it. The directory
// and all files are created fresh, so an existing one (or a symlink planted in its
// place) makes it fail instead of being followed or overwritten.
func writeProfile(dir, name string, clientPrivate, peerPublic [32]byte, listen netip.AddrPort, psk *[32]byte) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return fmt.Errorf("create parent of the profile directory: %w", err)
	}
	if err := mkdirPrivate(dir); err != nil {
		return fmt.Errorf("create profile directory: %w", err)
	}
	keyFile := name + ".key"
	if err := createFile(filepath.Join(dir, keyFile), base64.StdEncoding.EncodeToString(clientPrivate[:])+"\n"); err != nil {
		return fmt.Errorf("write client key file: %w", err)
	}
	profile := fmt.Sprintf(`protocol = "wireguard"

[wireguard]
private_key_file = %q
addresses = ["%s", "%s"]
dns = ["%s"]
mtu = %d

[wireguard.peer]
public_key = "%s"
endpoint = "%s"
allowed_ips = ["%s", "%s"]
persistent_keepalive = %d
`, keyFile, netip.PrefixFrom(clientIP, 32), netip.PrefixFrom(clientIP6, 128), peerIP, tunnelMTU,
		base64.StdEncoding.EncodeToString(peerPublic[:]), listen,
		tunnelNet, tunnelNet6, keepaliveSecs)
	if psk != nil {
		pskFile := name + ".psk"
		if err := createFile(filepath.Join(dir, pskFile), base64.StdEncoding.EncodeToString(psk[:])+"\n"); err != nil {
			return fmt.Errorf("write client PSK file: %w", err)
		}
		profile += fmt.Sprintf("preshared_key_file = %q\n", pskFile)
	}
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

// watchDevice polls the device state. When a peer first reports a completed handshake
// it records that in path; the file outlives the process, so a forced stop cannot hide
// it. It also logs the peer's handshake time and byte counters whenever they change,
// at most every statsInterval.
func watchDevice(ctx context.Context, dev *device.Device, path string) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	recorded := false
	var lastStats string
	var lastLogged time.Time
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
		stats := peerStats(state)
		if !recorded && stats["last_handshake_time_sec"] != "0" && stats["last_handshake_time_sec"] != "" {
			if err := os.WriteFile(path, []byte(handshakeOK), 0o644); err != nil {
				log.Printf("write status file: %v", err)
			} else {
				log.Print("first handshake completed")
			}
			recorded = true
		}
		line := fmt.Sprintf("peer stats: last_handshake_time_sec=%s rx_bytes=%s tx_bytes=%s",
			stats["last_handshake_time_sec"], stats["rx_bytes"], stats["tx_bytes"])
		if line != lastStats && time.Since(lastLogged) >= statsInterval {
			log.Print(line)
			lastStats, lastLogged = line, time.Now()
		}
	}
}

// peerStats picks the handshake time and byte counters out of the UAPI state. Only
// these keys are read: the state also holds the private key.
func peerStats(state string) map[string]string {
	stats := make(map[string]string, 3)
	for line := range strings.Lines(state) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		switch {
		case !ok:
		case key == "last_handshake_time_sec", key == "rx_bytes", key == "tx_bytes":
			stats[key] = value
		}
	}
	return stats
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

// answerDNS answers one query: desktop.test IN A and v6.test IN AAAA get one record each,
// other types for either name get an empty NOERROR answer, and every other name gets NXDOMAIN.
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
	v4 := strings.EqualFold(question.Name.String(), dnsName)
	v6 := strings.EqualFold(question.Name.String(), dnsName6)
	known := (v4 || v6) && question.Class == dnsmessage.ClassINET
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
	if reply.RCode == dnsmessage.RCodeSuccess && ((v4 && question.Type == dnsmessage.TypeA) || (v6 && question.Type == dnsmessage.TypeAAAA)) {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		rr := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: dnsTTL}
		if v6 {
			err = b.AAAAResource(rr, dnsmessage.AAAAResource{AAAA: dnsAnswer6.As16()})
		} else {
			err = b.AResource(rr, dnsmessage.AResource{A: dnsAnswer.As4()})
		}
		if err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// loopbackBind is a conn.Bind on one family-specific loopback socket, so the peer
// is reachable from this host only. wireguard-go's default bind listens on every
// interface. It logs the first datagram in each direction and socket errors, which
// wireguard-go itself reports only at its verbose level.
type loopbackBind struct {
	addr netip.Addr
	// lab allows the one non-loopback IPv4 address given by -listen.
	lab        bool
	mu         sync.Mutex
	c          *net.UDPConn
	received   atomic.Bool
	sent       atomic.Bool
	sendErrors atomic.Uint64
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
	network := "udp4"
	switch {
	case b.addr == netip.MustParseAddr("127.0.0.1"):
	case b.addr == netip.IPv6Loopback():
		network = "udp6"
	case b.lab && b.addr.Is4():
	default:
		return nil, 0, errors.New("the test peer requires a loopback bind")
	}
	c, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b.addr, port)))
	if err != nil {
		return nil, 0, err
	}
	// Our loopback bind bypasses wireguard-go's standard conn/controlfns.go.
	// Match its per-socket queue requests before starting traffic. Otherwise
	// bursts arriving while the consumer is descheduled can overflow the
	// small default UDP queue. The OS may clamp either value; do not adjust
	// host limits or request any privileged override.
	const socketBuffer = 7 << 20
	readErr := c.SetReadBuffer(socketBuffer)
	writeErr := c.SetWriteBuffer(socketBuffer)
	log.Printf("udp buffer requests: %d bytes each, read error=%v, write error=%v",
		socketBuffer, readErr, writeErr)
	b.c = c
	// wireguard-go calls each ReceiveFunc from one goroutine, so last needs no lock.
	var last netip.AddrPort
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("udp receive: %v", err)
			}
			return 0, err
		}
		if !b.received.Swap(true) {
			log.Printf("first datagram from %s", from)
		} else if from != last {
			log.Printf("datagram source changed to %s", from)
		}
		last = from
		sizes[0] = n
		eps[0] = endpoint(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

// localAddr is the address and port of the open socket.
func (b *loopbackBind) localAddr() (netip.AddrPort, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return netip.AddrPort{}, errors.New("the WireGuard socket is not open")
	}
	return b.c.LocalAddr().(*net.UDPAddr).AddrPort(), nil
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
	if !b.sent.Swap(true) {
		log.Printf("first datagram to %s", netip.AddrPort(dst))
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, netip.AddrPort(dst)); err != nil {
			if n := b.sendErrors.Add(1); n%sendErrorLogEvery == 1 {
				log.Printf("udp send (error %d): %v", n, err)
			}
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
