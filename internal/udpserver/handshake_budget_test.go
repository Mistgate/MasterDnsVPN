package udpserver

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/security"
)

func TestHandshakeBudgetGlobalAndPerNetwork(t *testing.T) {
	b := newHandshakeBudget(2000, 500)
	now := time.Unix(1_700_000_000, 0)

	// One network gets its burst (a quarter second of its rate) and no more.
	one := netip.MustParseAddr("192.0.2.1")
	admitted := 0
	for i := 0; i < 1000; i++ {
		if b.allow(one, now) {
			admitted++
		}
	}
	if admitted != 125 {
		t.Fatalf("one network was admitted %d times at one instant, want its burst of 125", admitted)
	}
	// The share refills with time, up to the burst.
	later := now.Add(time.Second)
	admitted = 0
	for i := 0; i < 1000; i++ {
		if b.allow(one, later) {
			admitted++
		}
	}
	if admitted != 125 {
		t.Fatalf("after a second the network was admitted %d times, want 125", admitted)
	}

	// Many networks together are held by the global budget, a quarter second of
	// 2000 per second. The 125 tokens the first network took are already spent.
	b = newHandshakeBudget(2000, 500)
	admitted = 0
	for i := 0; i < 5000; i++ {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})
		if b.allow(addr, now) {
			admitted++
		}
	}
	if admitted != 500 {
		t.Fatalf("5000 networks were admitted %d times at one instant, want the global burst of 500", admitted)
	}
	if !b.allow(netip.MustParseAddr("203.0.113.9"), now.Add(time.Second)) {
		t.Fatal("the global budget did not refill")
	}
	// The sustained rate is the global rate: 2000 per second, however many networks.
	b = newHandshakeBudget(2000, 500)
	admitted = 0
	for step := 0; step < 100; step++ {
		at := now.Add(time.Duration(step) * 10 * time.Millisecond)
		for i := 0; i < 100; i++ {
			addr := netip.AddrFrom4([4]byte{10, byte(step), byte(i), 1})
			if b.allow(addr, at) {
				admitted++
			}
		}
	}
	if admitted > 500+2000 || admitted < 2000 {
		t.Fatalf("one second of a flood from many networks was admitted %d times, want about 2000 plus the burst", admitted)
	}
}

// garbageInitQuery is a query whose name decodes to a well-formed INIT of nobody:
// right length, right version, a fresh timestamp and a fresh ephemeral key. It
// is what a sender who knows the format and nothing else can make.
func garbageInitQuery(t *testing.T) []byte {
	t.Helper()
	message := make([]byte, security.SessionInitSize)
	if _, err := rand.Read(message); err != nil {
		t.Fatal(err)
	}
	message[0] = security.ProtocolVersion
	binary.BigEndian.PutUint32(message[9:13], uint32(time.Now().Unix()))
	query, err := DnsParser.BuildTunnelTXTQuestionPacket(testZone, baseCodec.EncodeToBytes(message), Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// A flood of well-formed garbage costs the server at most the handshake budget
// in X25519 operations, from one network and from many, and does not keep a
// device on another network from handshaking.
func TestUnauthenticatedFloodIsHeldByTheHandshakeBudget(t *testing.T) {
	server, credential := zoneTestServer(t)
	flood := netip.MustParseAddrPort("192.0.2.77:5300")

	const packets = 4000
	start := time.Now()
	for i := 0; i < packets; i++ {
		if response := server.HandleQuery(flood, garbageInitQuery(t), 0, false); len(response) != 0 {
			t.Fatalf("garbage INIT %d got a %d byte answer", i, len(response))
		}
	}
	elapsed := time.Since(start).Seconds()
	limited := server.Stats().HandshakeLimited
	maxAdmitted := 125 + 500*elapsed
	if float64(packets-int(limited)) > maxAdmitted+1 {
		t.Fatalf("%d of %d garbage INITs reached the key operation in %.2f s, the per-network bound is %.0f", packets-int(limited), packets, elapsed, maxAdmitted)
	}
	if limited == 0 {
		t.Fatal("the handshake budget never refused anything")
	}

	// A device on another network is not affected by the flood.
	var parameters [security.InitParametersSize]byte
	_, init, err := security.NewClientHandshake(credential, testServerPublic(t), parameters, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	query, err := DnsParser.BuildTunnelTXTQuestionPacket(testZone, baseCodec.EncodeToBytes(init), Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if response := server.HandleQuery(netip.MustParseAddrPort("198.51.100.5:5300"), query, 0, false); len(response) == 0 {
		t.Fatal("a device on another network got no ACCEPT during a flood from one network")
	}

	// Garbage from many networks is held by the global budget, whatever the
	// number of networks.
	before := server.Stats().HandshakeLimited
	const spread = 5000
	start = time.Now()
	for i := 0; i < spread; i++ {
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 9}), 5300)
		server.HandleQuery(src, garbageInitQuery(t), 0, false)
	}
	elapsed = time.Since(start).Seconds()
	reached := spread - int(server.Stats().HandshakeLimited-before)
	if maxReached := 500 + 2000*elapsed; float64(reached) > maxReached+1 {
		t.Fatalf("%d of %d garbage INITs from different networks reached the key operation in %.2f s, the global bound is %.0f", reached, spread, elapsed, maxReached)
	}
}

// With no static key the server cannot open any device id: INIT and probes are
// not answered.
func TestServerWithoutStaticKeyAnswersNoHandshake(t *testing.T) {
	server, credential := zoneTestServer(t)
	server.SetServerKey(nil)
	var parameters [security.InitParametersSize]byte
	_, init, err := security.NewClientHandshake(credential, testServerPublic(t), parameters, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	query, err := DnsParser.BuildTunnelTXTQuestionPacket(testZone, baseCodec.EncodeToBytes(init), Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if response := server.HandleQuery(netip.MustParseAddrPort("192.0.2.1:53"), query, 0, false); len(response) != 0 {
		t.Fatalf("an INIT was answered without a server key: %d bytes", len(response))
	}
}
