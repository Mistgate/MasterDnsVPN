package udpserver

import (
	"testing"

	Enums "masterdnsvpn-go/internal/enums"
)

func TestTruncatedAnswerTransportBoundary(t *testing.T) {
	server, _ := zoneTestServer(t)
	query := dnsQuery(t, testZone, Enums.DNS_RECORD_TYPE_SOA, 0)
	for _, tc := range []struct {
		limit      int
		wantAnswer bool
	}{
		{len(query) - 1, false}, {len(query), true}, {len(query) + 1, true},
	} {
		response := server.HandleQuery(resolverA, query, tc.limit, false)
		if (len(response) > 0) != tc.wantAnswer || len(response) > tc.limit {
			t.Errorf("limit %d: got %d bytes", tc.limit, len(response))
		}
		if len(response) > 0 && !hasTC(response) {
			t.Errorf("limit %d: expected TC", tc.limit)
		}
	}
}
