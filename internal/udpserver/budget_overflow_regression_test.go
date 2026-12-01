package udpserver

import (
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/security"
)

func TestFullSourceBudgetDoesNotAmplifyAuthenticatedInit(t *testing.T) {
	server, credential := zoneTestServer(t)
	now := time.Now()
	server.sourceBudget.mu.Lock()
	server.sourceBudget.nextPurge = now.Add(time.Minute)
	for i := 0; i < maxBudgetBuckets; i++ {
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 8), byte(i)})
		server.sourceBudget.buckets[budgetPrefix(addr)] = &budgetBucket{last: now}
	}
	server.sourceBudget.mu.Unlock()
	var parameters [security.InitParametersSize]byte
	_, init, err := security.NewClientHandshake(credential, testServerPublic(t), parameters, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	query, err := DnsParser.BuildTunnelTXTQuestionPacket(testZone, baseCodec.EncodeToBytes(init), Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		t.Fatal(err)
	}
	response := server.HandleQuery(netip.MustParseAddrPort("192.0.2.1:1234"), query, 0, false)
	if len(response) == 0 || len(response) > len(query) || !hasTC(response) {
		t.Fatalf("query %d bytes, response %d bytes", len(query), len(response))
	}
}
