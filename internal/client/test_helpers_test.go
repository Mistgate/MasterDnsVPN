package client

import (
	"encoding/hex"
	"testing"
	"time"

	"masterdnsvpn-go/internal/config"
	"masterdnsvpn-go/internal/logger"
	"masterdnsvpn-go/internal/security"
	"masterdnsvpn-go/internal/udpserver"
)

const testDeviceCredential = "0102030405060708.0000000000000000000000000000000000000000000000000000000000000000"

// testServerPrivateKey is the static key of every test server; its public half is
// what the test clients are configured with.
const testServerPrivateKey = "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"

func clientTestServerKey() *security.ServerKey {
	key, err := security.ParseServerKey(testServerPrivateKey)
	if err != nil {
		panic(err)
	}
	return key
}

func clientTestServerPublic() [security.ServerKeySize]byte { return clientTestServerKey().Public() }

func clientTestServerPublicString() string {
	public := clientTestServerPublic()
	return hex.EncodeToString(public[:])
}

func clientTestCredential() security.Credential {
	credential, err := security.ParseCredential(testDeviceCredential)
	if err != nil {
		panic(err)
	}
	return credential
}

func clientTestUDPServer(cfg config.ServerConfig, log *logger.Logger) *udpserver.Server {
	index, err := security.NewMemoryCredentialIndex([]security.Credential{clientTestCredential()})
	if err != nil {
		panic(err)
	}
	server := udpserver.New(cfg, log)
	server.SetServerKey(clientTestServerKey())
	server.SetCredentialIndex(index)
	return server
}

func buildTestClientWithResolvers(cfg config.ClientConfig, keys ...string) *Client {
	cfg.AutoSaveRankedResolvers = false
	cfg.ServerPublicKey = clientTestServerPublicString()
	c := New(cfg, nil, clientTestCredential())
	c.active_streams = make(map[uint16]*Stream_client)

	connections := make([]Connection, 0, len(keys))
	ptrs := make([]*Connection, 0, len(keys))
	for i, key := range keys {
		conn := Connection{
			Key:           key,
			Domain:        key + ".example.com",
			Resolver:      "127.0.0.1",
			ResolverPort:  5300 + i,
			ResolverLabel: "127.0.0.1:" + string(rune('0'+i)),
		}
		connections = append(connections, conn)
	}
	for i := range connections {
		ptrs = append(ptrs, &connections[i])
	}
	c.balancer.SetConnections(ptrs)
	for _, key := range keys {
		c.balancer.SetConnectionMTU(key, 120, 180, 220)
		c.balancer.SetConnectionValidity(key, true)
	}
	return c
}

func waitForResolverHealthCondition(t *testing.T, timeout time.Duration, cond func() bool, message string) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	if cond() {
		return
	}
	t.Fatal(message)
}

// newClientForTest is New with the test server's public key filled in when the
// configuration has none, so that a client built from a bare configuration can
// handshake with clientTestUDPServer.
func newClientForTest(cfg config.ClientConfig, log *logger.Logger, credential security.Credential) *Client {
	if cfg.ServerPublicKey == "" {
		cfg.ServerPublicKey = clientTestServerPublicString()
	}
	return New(cfg, log, credential)
}
