package security

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const vectorTimestamp = uint32(0x65010203)

var (
	vectorParameters = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}
	vectorPolicy     = []byte{0x10, 0x20, 0x30}
)

func seq(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

func vectorCredential() Credential {
	var credential Credential
	copy(credential.KID[:], seq(0, CredentialIDSize))
	copy(credential.Key[:], seq(0, CredentialKeySize))
	credential.ID = "0001020304050607"
	return credential
}

func vectorPrivateKey(t testing.TB, first byte) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().NewPrivateKey(seq(first, 32))
	if err != nil {
		t.Fatalf("NewPrivateKey failed: %v", err)
	}
	return key
}

func vectorServerKey(t testing.TB) *ServerKey {
	t.Helper()
	key, err := NewServerKey(seq(0x60, 32))
	if err != nil {
		t.Fatalf("NewServerKey failed: %v", err)
	}
	return key
}

func vectorParametersArray() [InitParametersSize]byte {
	var parameters [InitParametersSize]byte
	copy(parameters[:], vectorParameters)
	return parameters
}

type vectorSet struct {
	init, accept     []byte
	keys             DirectionalKeys
	frame0, frame5   []byte
	frame5Plain      []byte
	clientCipher     *SessionCipher
	serverCipher     *SessionCipher
	credential       Credential
	index            *MemoryCredentialIndex
	serverKey        *ServerKey
	serverPublic     [ServerKeySize]byte
	clientHandshake  *ClientHandshake
	clientPrivateKey *ecdh.PrivateKey
}

func newVectorSet(t testing.TB) vectorSet {
	t.Helper()
	var v vectorSet
	v.credential = vectorCredential()
	var err error
	if v.index, err = NewMemoryCredentialIndex([]Credential{v.credential}); err != nil {
		t.Fatal(err)
	}
	v.serverKey = vectorServerKey(t)
	v.serverPublic = v.serverKey.Public()
	v.clientPrivateKey = vectorPrivateKey(t, 0x20)
	if v.init, err = BuildSessionInit(v.credential, v.serverPublic, vectorParametersArray(), vectorTimestamp, v.clientPrivateKey); err != nil {
		t.Fatal(err)
	}
	if v.clientHandshake, err = newClientHandshakeWithPrivateKey(v.credential, v.init, v.clientPrivateKey); err != nil {
		t.Fatal(err)
	}
	if v.accept, v.keys, err = BuildSessionAccept(v.credential, v.init, 0x7e, vectorPolicy, vectorPrivateKey(t, 0x40)); err != nil {
		t.Fatal(err)
	}
	if v.serverCipher, err = NewSessionCipher(0x7e, v.keys.ServerToClient, v.keys.ClientToServer); err != nil {
		t.Fatal(err)
	}
	if v.clientCipher, err = NewSessionCipher(0x7e, v.keys.ClientToServer, v.keys.ServerToClient); err != nil {
		t.Fatal(err)
	}
	v.frame5Plain = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	if v.frame0, err = v.clientCipher.Seal(v.frame5Plain); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 5; i++ {
		if _, err = v.clientCipher.Seal(v.frame5Plain); err != nil {
			t.Fatal(err)
		}
	}
	if v.frame5, err = v.clientCipher.Seal(v.frame5Plain); err != nil {
		t.Fatal(err)
	}
	return v
}

func newClientHandshakeWithPrivateKey(credential Credential, initMessage []byte, private *ecdh.PrivateKey) (*ClientHandshake, error) {
	if len(initMessage) != SessionInitSize || private == nil {
		return nil, ErrInvalidMessage
	}
	return &ClientHandshake{credential: credential, private: private, init: append([]byte(nil), initMessage...)}, nil
}

// Expected bytes for the fixed inputs above, pinned as literals. They were
// produced by the independent reference in reference_test.go (see
// TestReferenceImplementationMatchesPinnedVectors) and are the compatibility
// contract for every later client and server.
const (
	pinnedInit         = "0298f578954e75a5da65010203358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254be85ea78de4610fc661eab49a3741d084b3e07d8f92782c4cd"
	pinnedAccept       = "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51ae545051766d312c4389e778ed31d11d48f4ab010"
	pinnedC2S          = "ceee56f7f99b97a9f2b476a4af9a72ce7633cb06073f4061731020956e08e136"
	pinnedS2C          = "b86d39f7c7102869845241cb85d5fee0108907eec1d35d2a4a6f825b6ab0008d"
	pinnedFrame0       = "7e00000000d0d6ed89fc879a347ae5827f03be7f7231c09e2df1e6dae2"
	pinnedFrame5       = "7e0000000540da4f36dd0d1a6d2182f45142d8533d02dd959e19d44b67"
	pinnedProbe        = "0250de8d3590eb269f1a493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d6553f100909192939495969764006137bcfe9c5425f399d7e29b47df525c96f9533e50acfdf14dbe06"
	pinnedAnswer       = "02516553f1009091929394959697751c7d22bca1c1453de69ad9e79f791ba7bc66d60090c1427840906e2472"
	pinnedServerPublic = "675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f"
)

const pinnedProbeTS = uint32(1_700_000_000)

func TestReferenceImplementationMatchesPinnedVectors(t *testing.T) {
	v := newVectorSet(t)
	credential := vectorCredential()
	clientPrivate := seq(0x20, 32)
	serverPrivate := seq(0x40, 32)

	serverStatic := seq(0x60, 32)
	if !bytes.Equal(v.serverPublic[:], refPublic(serverStatic)) {
		t.Fatal("server public key differs from the reference")
	}
	wantInit := refInit(credential.KID[:], credential.Key[:], vectorTimestamp, clientPrivate, refPublic(serverStatic), vectorParameters)
	if !bytes.Equal(v.init, wantInit) {
		t.Fatalf("INIT differs from the reference:\n got %x\nwant %x", v.init, wantInit)
	}
	if len(v.init) != 70 || SessionInitSize != 70 {
		t.Fatalf("INIT must be 1+8+4+32+9+16 = 70 bytes, got %d", len(v.init))
	}
	wantAccept, c2s, s2c := refAccept(credential.Key[:], wantInit, clientPrivate, serverPrivate, 0x7e, vectorPolicy)
	if !bytes.Equal(v.accept, wantAccept) {
		t.Fatalf("ACCEPT differs from the reference:\n got %x\nwant %x", v.accept, wantAccept)
	}
	if len(v.accept) != 32+1+len(vectorPolicy)+16 {
		t.Fatalf("ACCEPT must be e_s 32 + AEAD(sid, policy), got %d bytes", len(v.accept))
	}
	if !bytes.Equal(v.keys.ClientToServer[:], c2s) || !bytes.Equal(v.keys.ServerToClient[:], s2c) {
		t.Fatalf("directional keys differ from the reference")
	}
	if bytes.Equal(c2s, s2c) {
		t.Fatal("the two directions must have different keys")
	}
	if want := refFrame(c2s, 0x7e, 0, v.frame5Plain); !bytes.Equal(v.frame0, want) {
		t.Fatalf("frame 0 differs from the reference:\n got %x\nwant %x", v.frame0, want)
	}
	if want := refFrame(c2s, 0x7e, 5, v.frame5Plain); !bytes.Equal(v.frame5, want) {
		t.Fatalf("frame 5 differs from the reference:\n got %x\nwant %x", v.frame5, want)
	}
	if len(v.frame0) != FramePrefixSize+len(v.frame5Plain)+16 || v.frame0[0] != 0x7e || !bytes.Equal(v.frame0[1:5], []byte{0, 0, 0, 0}) || !bytes.Equal(v.frame5[1:5], []byte{0, 0, 0, 5}) {
		t.Fatalf("frame layout is sid | ctr(4, big endian) | ciphertext+tag: %x", v.frame5)
	}

	random8 := seq(0x90, 8)
	probe, err := sealProbeWithEphemeral(credential, v.serverPublic, []byte("probe-payload"), time.Unix(int64(pinnedProbeTS), 0), bytes.NewReader(random8), vectorPrivateKey(t, 0x80))
	if err != nil {
		t.Fatal(err)
	}
	if want := refProbe(credential.KID[:], credential.Key[:], pinnedProbeTS, seq(0x80, 32), refPublic(serverStatic), random8, []byte("probe-payload")); !bytes.Equal(probe, want) {
		t.Fatalf("probe differs from the reference:\n got %x\nwant %x", probe, want)
	}
	if len(probe) != 54+len("probe-payload")+16 {
		t.Fatalf("probe is 54 header bytes + payload + 16 tag, got %d", len(probe))
	}
	answer, err := SealProbeAnswer(credential, []byte("answer-payload"), time.Unix(int64(pinnedProbeTS), 0), bytes.NewReader(random8))
	if err != nil {
		t.Fatal(err)
	}
	if want := refProbeAnswer(credential.Key[:], pinnedProbeTS, random8, []byte("answer-payload")); !bytes.Equal(answer, want) {
		t.Fatalf("probe answer differs from the reference:\n got %x\nwant %x", answer, want)
	}

	for name, pair := range map[string][2]string{
		"init": {hex.EncodeToString(v.init), pinnedInit}, "accept": {hex.EncodeToString(v.accept), pinnedAccept},
		"c2s": {hex.EncodeToString(c2s), pinnedC2S}, "s2c": {hex.EncodeToString(s2c), pinnedS2C},
		"frame0": {hex.EncodeToString(v.frame0), pinnedFrame0}, "frame5": {hex.EncodeToString(v.frame5), pinnedFrame5},
		"probe": {hex.EncodeToString(probe), pinnedProbe}, "answer": {hex.EncodeToString(answer), pinnedAnswer},
		"server public": {hex.EncodeToString(v.serverPublic[:]), pinnedServerPublic},
	} {
		if pair[0] != pair[1] {
			t.Errorf("pinned %s vector changed:\n got %s\nwant %s", name, pair[0], pair[1])
		}
	}
}

func TestHandshakeEndToEndAgreesOnKeys(t *testing.T) {
	credential := vectorCredential()
	index, _ := NewMemoryCredentialIndex([]Credential{credential})
	now := time.Unix(1_700_000_000, 0)
	serverKey := vectorServerKey(t)
	handshake, initMessage, err := NewClientHandshake(credential, serverKey.Public(), vectorParametersArray(), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotCredential, init, err := OpenSessionInit(initMessage, serverKey, index, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotCredential.ID != credential.ID || !bytes.Equal(init.Parameters[:], vectorParameters) || init.Timestamp != uint32(now.Unix()) {
		t.Fatalf("server read different INIT contents: %+v", init)
	}
	serverPrivate, _ := ecdh.X25519().GenerateKey(rand.Reader)
	accept, serverKeys, err := BuildSessionAccept(gotCredential, initMessage, 9, vectorPolicy, serverPrivate)
	if err != nil {
		t.Fatal(err)
	}
	accepted, clientKeys, err := handshake.OpenAccept(accept)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.SessionID != 9 || !bytes.Equal(accepted.Policy, vectorPolicy) {
		t.Fatalf("client read different ACCEPT contents: %+v", accepted)
	}
	if clientKeys != serverKeys {
		t.Fatal("client and server derived different keys")
	}
	client, _ := NewSessionCipher(9, clientKeys.ClientToServer, clientKeys.ServerToClient)
	server, _ := NewSessionCipher(9, serverKeys.ServerToClient, serverKeys.ClientToServer)
	up, _ := client.Seal([]byte("up"))
	down, _ := server.Seal([]byte("down"))
	if plain, _, err := server.Open(up); err != nil || string(plain) != "up" {
		t.Fatalf("server could not open client frame: %q %v", plain, err)
	}
	if plain, _, err := client.Open(down); err != nil || string(plain) != "down" {
		t.Fatalf("client could not open server frame: %q %v", plain, err)
	}
	// Reflection: a direction's own frames do not open under the same direction's keys.
	if _, _, err := client.Open(up); err == nil {
		t.Fatal("client accepted its own uplink frame as downlink")
	}
	if _, _, err := server.Open(down); err == nil {
		t.Fatal("server accepted its own downlink frame as uplink")
	}
}

func TestEveryFlippedByteFailsAuthentication(t *testing.T) {
	v := newVectorSet(t)
	now := time.Unix(int64(vectorTimestamp), 0)
	for i := range v.init {
		mutated := append([]byte(nil), v.init...)
		mutated[i] ^= 1
		if _, _, err := OpenSessionInit(mutated, v.serverKey, v.index, now, nil); err == nil {
			t.Errorf("mutated INIT byte %d was accepted", i)
		}
	}
	for i := range v.accept {
		mutated := append([]byte(nil), v.accept...)
		mutated[i] ^= 1
		if _, _, err := v.clientHandshake.OpenAccept(mutated); err == nil {
			t.Errorf("mutated ACCEPT byte %d was accepted", i)
		}
	}
	for i := range v.frame0 {
		mutated := append([]byte(nil), v.frame0...)
		mutated[i] ^= 1
		receiver, err := NewSessionCipher(0x7e, v.keys.ServerToClient, v.keys.ClientToServer)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := receiver.Open(mutated); err == nil {
			t.Errorf("mutated frame byte %d was accepted", i)
		}
	}
	probe, err := SealProbe(v.credential, v.serverPublic, []byte("probe"), now, bytes.NewReader(seq(1, 8)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range probe {
		mutated := append([]byte(nil), probe...)
		mutated[i] ^= 1
		if _, _, err := OpenProbe(mutated, v.serverKey, v.index, nil); err == nil {
			t.Errorf("mutated probe byte %d was accepted", i)
		}
	}
	answer, err := SealProbeAnswer(v.credential, []byte("answer"), now, bytes.NewReader(seq(1, 8)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range answer {
		mutated := append([]byte(nil), answer...)
		mutated[i] ^= 1
		if _, err := OpenProbeAnswer(mutated, v.credential); err == nil {
			t.Errorf("mutated probe answer byte %d was accepted", i)
		}
	}
	// Truncation and extension are rejected as well.
	for _, size := range []int{0, 1, FramePrefixSize, len(v.frame0) - 1} {
		receiver, _ := NewSessionCipher(0x7e, v.keys.ServerToClient, v.keys.ClientToServer)
		if _, _, err := receiver.Open(v.frame0[:size]); err == nil {
			t.Errorf("frame truncated to %d bytes was accepted", size)
		}
	}
	if _, _, err := OpenSessionInit(append(append([]byte(nil), v.init...), 0), v.serverKey, v.index, now, nil); err == nil {
		t.Error("INIT with a trailing byte was accepted")
	}
}

// The frame AAD covers the protocol version in addition to sid and ctr: a frame
// sealed with an AAD of only sid||ctr (no version) must not open.
func TestFrameAADIncludesVersionSidAndCounter(t *testing.T) {
	v := newVectorSet(t)
	key := v.keys.ClientToServer[:]
	prefix := cat([]byte{0x7e}, be32(0))
	nonce := cat(make([]byte, 8), be32(0))
	withoutVersion := cat(prefix, refSeal(key, nonce, v.frame5Plain, prefix))
	receiver, _ := NewSessionCipher(0x7e, v.keys.ServerToClient, v.keys.ClientToServer)
	if _, _, err := receiver.Open(withoutVersion); err == nil {
		t.Fatal("frame whose AAD lacks the version byte was accepted")
	}
	receiver, _ = NewSessionCipher(0x7e, v.keys.ServerToClient, v.keys.ClientToServer)
	withVersionAAD := cat(prefix, refSeal(key, nonce, v.frame5Plain, cat([]byte{ProtocolVersion}, prefix)))
	if _, _, err := receiver.Open(withVersionAAD); err != nil {
		t.Fatalf("frame with the documented AAD was rejected: %v", err)
	}
	// Re-labelling the sid or counter of a valid frame fails (they are in the AAD).
	receiver, _ = NewSessionCipher(0x7e, v.keys.ServerToClient, v.keys.ClientToServer)
	other := append([]byte(nil), v.frame5...)
	other[4] ^= 0x01
	if _, _, err := receiver.Open(other); err == nil {
		t.Fatal("frame with an altered counter was accepted")
	}
}

func TestInitTimestampWindowEdgesAndCredentialFailures(t *testing.T) {
	credential := vectorCredential()
	index, err := NewMemoryCredentialIndex([]Credential{credential})
	if err != nil {
		t.Fatal(err)
	}
	const timestamp = uint32(1_700_000_000)
	serverKey := vectorServerKey(t)
	message, err := BuildSessionInit(credential, serverKey.Public(), vectorParametersArray(), timestamp, vectorPrivateKey(t, 0x20))
	if err != nil {
		t.Fatal(err)
	}
	for _, delta := range []int64{-120, -1, 0, 1, 120} {
		if _, _, err := OpenSessionInit(message, serverKey, index, time.Unix(int64(timestamp)+delta, 0), nil); err != nil {
			t.Errorf("INIT %+d s from its timestamp must be accepted: %v", delta, err)
		}
	}
	for _, delta := range []int64{-121, 121, 3600, -3600} {
		if _, _, err := OpenSessionInit(message, serverKey, index, time.Unix(int64(timestamp)+delta, 0), nil); !errors.Is(err, ErrTimestamp) {
			t.Errorf("INIT %+d s from its timestamp must be refused with ErrTimestamp, got %v", delta, err)
		}
	}

	wrongKey := credential
	wrongKey.Key[0] ^= 0xff
	wrongKeyIndex, _ := NewMemoryCredentialIndex([]Credential{wrongKey})
	if _, _, err := OpenSessionInit(message, serverKey, wrongKeyIndex, time.Unix(int64(timestamp), 0), nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected wrong-key authentication rejection, got %v", err)
	}
	unknown := credential
	unknown.KID[0] ^= 0xff
	unknownIndex, _ := NewMemoryCredentialIndex([]Credential{unknown})
	if _, _, err := OpenSessionInit(message, serverKey, unknownIndex, time.Unix(int64(timestamp), 0), nil); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("expected unknown-kid rejection, got %v", err)
	}
	if _, _, err := OpenSessionInit(message, serverKey, nil, time.Unix(int64(timestamp), 0), nil); err == nil {
		t.Fatal("a nil credential index must refuse everything")
	}
	var empty AtomicCredentialIndex
	if _, _, err := OpenSessionInit(message, serverKey, &empty, time.Unix(int64(timestamp), 0), nil); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("an index that was never set must know no kid, got %v", err)
	}
	for _, version := range []byte{0, 1, 3} {
		versioned := append([]byte(nil), message...)
		versioned[0] = version
		if _, _, err := OpenSessionInit(versioned, serverKey, index, time.Unix(int64(timestamp), 0), nil); err == nil {
			t.Fatalf("protocol version %d was accepted", version)
		}
	}
	if _, _, err := OpenSessionInit(message, nil, index, time.Unix(int64(timestamp), 0), nil); err == nil {
		t.Fatal("a server without a static key accepted an INIT")
	}
	otherKey, _ := NewServerKey(seq(0x70, 32))
	if _, _, err := OpenSessionInit(message, otherKey, index, time.Unix(int64(timestamp), 0), nil); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("an INIT sealed under another server key must open as an unknown device, got %v", err)
	}
}

func TestAtomicCredentialIndexReplacesSetAtomically(t *testing.T) {
	credential := vectorCredential()
	first, _ := NewMemoryCredentialIndex([]Credential{credential})
	store := NewAtomicCredentialIndex(first)
	if _, ok := store.Lookup(credential.KID); !ok {
		t.Fatal("credential not found after Set")
	}
	store.Set(nil)
	if _, ok := store.Lookup(credential.KID); ok {
		t.Fatal("credential still found after the index was cleared")
	}
	other := credential
	other.KID[7] ^= 1
	second, _ := NewMemoryCredentialIndex([]Credential{other})
	store.Set(second)
	if _, ok := store.Lookup(credential.KID); ok {
		t.Fatal("old credential survived the swap")
	}
	if _, ok := store.Lookup(other.KID); !ok {
		t.Fatal("new credential missing after the swap")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				store.Lookup(credential.KID)
				store.Set(first)
				store.Set(second)
			}
		}()
	}
	wg.Wait()
}

func TestLowOrderKeysAreRefused(t *testing.T) {
	credential := vectorCredential()
	zero := make([]byte, 32)
	lowOrder, err := ecdh.X25519().NewPublicKey(zero)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vectorPrivateKey(t, 0x40).ECDH(lowOrder); err == nil {
		t.Skip("crypto/ecdh no longer rejects the all-zero shared secret")
	}

	// Client side: an INIT that carries a low-order e_c can only be built by
	// hand. The server cannot open its device id (the X25519 with the static key
	// has no usable result), and BuildSessionAccept would refuse it anyway.
	serverKey := vectorServerKey(t)
	header := cat([]byte{ProtocolVersion}, make([]byte, 8), be32(vectorTimestamp), zero)
	nonce := refHash12([]byte(labelInitNonce), header)
	badInit := cat(header, refSeal(credential.Key[:], nonce, vectorParameters, header))
	index, _ := NewMemoryCredentialIndex([]Credential{credential})
	if _, _, err := OpenSessionInit(badInit, serverKey, index, time.Unix(int64(vectorTimestamp), 0), nil); err == nil {
		t.Fatal("an INIT with a low-order client key was opened")
	}
	if _, _, err := BuildSessionAccept(credential, badInit, 1, vectorPolicy, vectorPrivateKey(t, 0x40)); err == nil {
		t.Fatal("ACCEPT was built for a low-order client key")
	}
	if _, err := ParseServerPublicKey(strings.Repeat("0", 64)); err == nil {
		t.Fatal("a low-order server public key was accepted")
	}

	// Server side: an ACCEPT carrying e_s = 0, correctly sealed under the PSK.
	v := newVectorSet(t)
	acceptNonce := refHash12([]byte(labelAcceptNonce), v.init, zero)
	aad := cat([]byte(labelAcceptAAD), v.init, zero)
	badAccept := cat(zero, refSeal(credential.Key[:], acceptNonce, cat([]byte{1}, vectorPolicy), aad))
	if _, _, err := v.clientHandshake.OpenAccept(badAccept); err == nil {
		t.Fatal("client accepted a low-order server key")
	}
}

func TestReplayedFrameIsRejectedAfterOneDelivery(t *testing.T) {
	var key [CredentialKeySize]byte
	copy(key[:], bytes.Repeat([]byte{0x42}, len(key)))
	sender, _ := NewSessionCipher(7, key, key)
	receiver, _ := NewSessionCipher(7, key, key)
	frame, err := sender.Seal([]byte("packet"))
	if err != nil {
		t.Fatal(err)
	}
	plain, counter, err := receiver.Open(frame)
	if err != nil || string(plain) != "packet" || counter != 0 {
		t.Fatalf("first frame was not delivered: plain=%q counter=%d err=%v", plain, counter, err)
	}
	if _, _, err := receiver.Open(frame); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay rejection, got %v", err)
	}
}

func TestReplayWindowEdgesAndCounterWrap(t *testing.T) {
	var window ReplayWindow
	if !window.Accept(5000) {
		t.Fatal("newest counter rejected")
	}
	for _, behind := range []uint32{2047, 2046, 1, 64, 63, 65} {
		if !window.Accept(5000 - behind) {
			t.Errorf("counter %d behind the newest was rejected, the window is 2048 wide", behind)
		}
	}
	for _, behind := range []uint32{2048, 2049, 4000} {
		if window.Accept(5000 - behind) {
			t.Errorf("counter %d behind the newest was accepted", behind)
		}
	}
	for _, behind := range []uint32{0, 2047, 64, 63, 65, 1} {
		if window.Accept(5000 - behind) {
			t.Errorf("duplicate of the counter %d behind the newest was accepted", behind)
		}
	}
	// The window slides with the newest counter: what was 2047 behind is now out.
	if !window.Accept(5001) {
		t.Fatal("next counter rejected")
	}
	if window.Accept(5000 - 2047) {
		t.Fatal("a counter that slid out of the window was accepted")
	}
	var sliding ReplayWindow
	sliding.Accept(10_000)
	sliding.Accept(10_001)
	if sliding.Accept(10_001-2048) || !sliding.Accept(10_001-2047) {
		t.Fatal("the window edge must be exactly 2047 behind the newest counter")
	}
	// A jump larger than the window clears everything older.
	if !window.Accept(1_000_000) || window.Accept(5001) || window.Accept(1_000_000-2048) {
		t.Fatal("a large forward jump must invalidate counters older than the window")
	}

	var wrapping ReplayWindow
	for _, counter := range []uint32{math.MaxUint32 - 1, math.MaxUint32, 0, 1} {
		if !wrapping.Accept(counter) {
			t.Fatalf("counter %d was rejected across uint32 wrap", counter)
		}
	}
	if wrapping.Accept(math.MaxUint32) || wrapping.Accept(0) {
		t.Fatal("wrapped replay window accepted a duplicate counter")
	}
	if !wrapping.Accept(math.MaxUint32 - 5) {
		t.Fatal("a fresh counter just before the wrap was rejected")
	}
}

func TestCounterExhaustionDoesNotReuseNonce(t *testing.T) {
	var key [CredentialKeySize]byte
	cipher, _ := NewSessionCipher(2, key, key)
	if cipher.NeedsRekey() {
		t.Fatal("a new session must not ask for a rekey")
	}
	cipher.txCounter = RekeyAfterFrames
	if !cipher.NeedsRekey() {
		t.Fatal("a session at the rekey threshold must ask for a new handshake")
	}
	cipher.txCounter = math.MaxUint32
	last, err := cipher.Seal([]byte{1})
	if err != nil {
		t.Fatalf("last counter should be usable: %v", err)
	}
	if !bytes.Equal(last[1:5], []byte{0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("last frame must carry counter 2^32-1, got %x", last[1:5])
	}
	for i := 0; i < 3; i++ {
		if _, err := cipher.Seal([]byte{1}); !errors.Is(err, ErrCounterExhausted) {
			t.Fatalf("expected exhausted counter error, got %v", err)
		}
	}
}

func TestConcurrentSealsUseDistinctCounters(t *testing.T) {
	var key [CredentialKeySize]byte
	sender, _ := NewSessionCipher(3, key, key)
	receiver, _ := NewSessionCipher(3, key, key)
	const workers, each = 8, 500
	frames := make(chan []byte, workers*each)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				frame, err := sender.Seal([]byte{1, 2, 3})
				if err != nil {
					t.Error(err)
					return
				}
				frames <- frame
			}
		}()
	}
	wg.Wait()
	close(frames)
	seen := make(map[uint32]bool)
	for frame := range frames {
		_, counter, err := receiver.Open(frame)
		if err != nil && !errors.Is(err, ErrReplay) {
			t.Fatal(err)
		}
		if seen[counter] {
			t.Fatalf("counter %d was used twice", counter)
		}
		seen[counter] = true
	}
	if len(seen) != workers*each {
		t.Fatalf("expected %d distinct counters, got %d", workers*each, len(seen))
	}
}

func TestProbeRoundTripFreshnessReplayAndBudget(t *testing.T) {
	credential := vectorCredential()
	index, _ := NewMemoryCredentialIndex([]Credential{credential})
	serverKey := vectorServerKey(t)
	serverPublic := serverKey.Public()
	now := time.Unix(1_700_000_000, 0)

	probe, err := SealProbe(credential, serverPublic, []byte("payload"), now, bytes.NewReader(seq(1, 8)))
	if err != nil {
		t.Fatal(err)
	}
	if len(probe) != ProbeHeaderSize+len("payload")+TagSize || ProbeHeaderSize != 54 {
		t.Fatalf("probe layout is 54 header bytes + payload + 16 tag, got header %d total %d", ProbeHeaderSize, len(probe))
	}
	gotCredential, opened, err := OpenProbe(probe, serverKey, index, nil)
	if err != nil || string(opened.Payload) != "payload" || gotCredential.ID != credential.ID || opened.Timestamp() != uint32(now.Unix()) {
		t.Fatalf("probe round trip failed: %+v %v", opened, err)
	}

	limiter := NewProbeLimiter()
	if !limiter.Allow(credential.KID, opened.Nonce, now) {
		t.Fatal("a fresh probe was refused")
	}
	// A captured probe cannot be replayed, not within the minute and not after it
	// (until its timestamp leaves the window it stays remembered).
	for _, later := range []time.Duration{0, 10 * time.Second, 61 * time.Second, 119 * time.Second, 120 * time.Second} {
		if limiter.Allow(credential.KID, opened.Nonce, now.Add(later)) {
			t.Errorf("replayed probe accepted %s later", later)
		}
	}
	// A stale or far-future probe is refused outright.
	stale, _ := SealProbe(credential, serverPublic, []byte("x"), now.Add(-121*time.Second), bytes.NewReader(seq(2, 8)))
	_, staleProbe, _ := OpenProbe(stale, serverKey, index, nil)
	if limiter.Allow(credential.KID, staleProbe.Nonce, now) {
		t.Fatal("a probe older than 120 s was accepted")
	}
	future, _ := SealProbe(credential, serverPublic, []byte("x"), now.Add(121*time.Second), bytes.NewReader(seq(3, 8)))
	_, futureProbe, _ := OpenProbe(future, serverKey, index, nil)
	if limiter.Allow(credential.KID, futureProbe.Nonce, now) {
		t.Fatal("a probe from more than 120 s in the future was accepted")
	}

	// 60 probes per minute per credential, the 61st is refused, the budget refills.
	other := NewProbeLimiter()
	for i := 0; i < ProbeBudgetPerMinute; i++ {
		p, _ := SealProbe(credential, serverPublic, []byte{1}, now, bytes.NewReader(seq(byte(10+i), 8)))
		_, m, _ := OpenProbe(p, serverKey, index, nil)
		if !other.Allow(credential.KID, m.Nonce, now) {
			t.Fatalf("probe %d of the budget was refused", i+1)
		}
	}
	p, _ := SealProbe(credential, serverPublic, []byte{1}, now, bytes.NewReader(seq(200, 8)))
	_, m, _ := OpenProbe(p, serverKey, index, nil)
	if other.Allow(credential.KID, m.Nonce, now) {
		t.Fatal("the 61st probe in a minute was accepted")
	}
	later := now.Add(time.Minute)
	p, _ = SealProbe(credential, serverPublic, []byte{1}, later, bytes.NewReader(seq(201, 8)))
	_, m, _ = OpenProbe(p, serverKey, index, nil)
	if !other.Allow(credential.KID, m.Nonce, later) {
		t.Fatal("the probe budget did not refill after a minute")
	}
	// Another credential has its own budget.
	second := credential
	second.KID[0] ^= 0x55
	if !other.Allow(second.KID, m.Nonce, later) {
		t.Fatal("budgets must be per credential")
	}
	secondIndex, _ := NewMemoryCredentialIndex([]Credential{second})
	if _, _, err := OpenProbe(probe, serverKey, secondIndex, nil); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("a probe of another device must open as unknown, got %v", err)
	}
	if _, err := OpenProbeAnswer(probe, credential); err == nil {
		t.Fatal("a probe request opened as a probe answer")
	}
	answer, err := SealProbeAnswer(credential, []byte("answer"), now, bytes.NewReader(seq(5, 8)))
	if err != nil {
		t.Fatal(err)
	}
	if len(answer) != ProbeAnswerHeaderSize+len("answer")+TagSize || ProbeAnswerHeaderSize != 14 {
		t.Fatalf("probe answer layout is 14 header bytes + payload + 16 tag, got %d", len(answer))
	}
	if plain, err := OpenProbeAnswer(answer, credential); err != nil || string(plain) != "answer" {
		t.Fatalf("probe answer round trip failed: %q %v", plain, err)
	}
	rekeyed := credential
	rekeyed.Key[0] ^= 1
	if _, err := OpenProbeAnswer(answer, rekeyed); err == nil {
		t.Fatal("a probe answer opened under another credential")
	}
	if _, _, err := OpenProbe(answer, serverKey, index, nil); err == nil {
		t.Fatal("a probe answer opened as a probe request")
	}
}

func FuzzFrameParser(f *testing.F) {
	v := newVectorSet(f)
	f.Add(v.frame0)
	f.Add(v.frame5)
	f.Add([]byte{})
	f.Add([]byte{0x7e})
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > MaxFrameSize {
			return
		}
		receiver, err := NewSessionCipher(0x7e, v.keys.ServerToClient, v.keys.ClientToServer)
		if err != nil {
			t.Fatal(err)
		}
		plain, _, err := receiver.Open(wire)
		if err == nil && !bytes.Equal(wire, v.frame0) && !bytes.Equal(wire, v.frame5) {
			t.Fatalf("a frame the fuzzer made up authenticated: %x -> %x", wire, plain)
		}
		if len(plain) > len(wire) {
			t.Fatalf("plaintext longer than the frame")
		}
	})
}

func FuzzSessionInit(f *testing.F) {
	v := newVectorSet(f)
	f.Add(v.init)
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{1}, SessionInitSize))
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > MaxHandshakeSize {
			return
		}
		_, init, err := OpenSessionInit(wire, v.serverKey, v.index, time.Unix(int64(vectorTimestamp), 0), nil)
		if err == nil && !bytes.Equal(wire, v.init) {
			t.Fatalf("an INIT the fuzzer made up authenticated: %x -> %+v", wire, init)
		}
	})
}

func FuzzSessionAccept(f *testing.F) {
	v := newVectorSet(f)
	f.Add(v.accept)
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0}, SessionAcceptHeadSize+1+chacha20poly1305.Overhead))
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > MaxHandshakeSize {
			return
		}
		accepted, _, err := v.clientHandshake.OpenAccept(wire)
		if err == nil && !bytes.Equal(wire, v.accept) {
			t.Fatalf("an ACCEPT the fuzzer made up authenticated: %x -> %+v", wire, accepted)
		}
	})
}

func FuzzProbe(f *testing.F) {
	credential := vectorCredential()
	serverKey := vectorServerKey(f)
	index, _ := NewMemoryCredentialIndex([]Credential{credential})
	seed, _ := sealProbeWithEphemeral(credential, serverKey.Public(), []byte("payload"), time.Unix(1_700_000_000, 0), bytes.NewReader(seq(1, 8)), vectorPrivateKey(f, 0x80))
	answerSeed, _ := SealProbeAnswer(credential, []byte("payload"), time.Unix(1_700_000_000, 0), bytes.NewReader(seq(1, 8)))
	f.Add(seed)
	f.Add(answerSeed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > MaxHandshakeSize*4 {
			return
		}
		_, probe, err := OpenProbe(wire, serverKey, index, nil)
		if err == nil && !bytes.Equal(wire, seed) {
			t.Fatalf("a probe the fuzzer made up authenticated: %x -> %+v", wire, probe)
		}
		plain, err := OpenProbeAnswer(wire, credential)
		if err == nil && !bytes.Equal(wire, answerSeed) {
			t.Fatalf("a probe answer the fuzzer made up authenticated: %x -> %x", wire, plain)
		}
	})
}

func TestParseCredentialAcceptsHexAndBase64URLKeys(t *testing.T) {
	const kid = "0001020304050607"
	hexKey := hex.EncodeToString(seq(0, 32))
	want := vectorCredential()
	for name, text := range map[string]string{
		"hex":          kid + "." + hexKey,
		"hex upper":    "0001020304050607." + strings.ToUpper(hexKey),
		"base64url":    kid + "." + base64.RawURLEncoding.EncodeToString(seq(0, 32)),
		"padded space": "  " + kid + "." + hexKey + "\n",
	} {
		got, err := ParseCredential(text)
		if err != nil || got.KID != want.KID || got.Key != want.Key || got.ID != want.ID {
			t.Errorf("%s: got %+v err=%v", name, got, err)
		}
	}
	// A key with the url-safe alphabet's two special characters round-trips.
	special := bytes.Repeat([]byte{0xfb, 0xff, 0xbe}, 11)[:32]
	got, err := ParseCredential(kid + "." + base64.RawURLEncoding.EncodeToString(special))
	if err != nil || !bytes.Equal(got.Key[:], special) {
		t.Errorf("base64url key with '-' and '_' not parsed: %v", err)
	}
	for name, text := range map[string]string{
		"empty": "", "no key": kid + ".", "no kid": "." + hexKey, "short hex": kid + "." + hexKey[:62],
		"padded base64": kid + "." + base64.URLEncoding.EncodeToString(seq(0, 32)),
		"std base64":    kid + "." + base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb, 0xff}, 16)),
		"three parts":   kid + "." + hexKey + ".x", "bad hex": kid + "." + strings.Repeat("g", 64),
		"short kid": "0001." + hexKey, "trailing bits": kid + "." + base64.RawURLEncoding.EncodeToString(seq(0, 32))[:42] + "B",
	} {
		if _, err := ParseCredential(text); err == nil {
			t.Errorf("%s: %q was accepted", name, text)
		}
	}
}

// The device id is on the wire only masked with a pad that is new for every
// message. A thousand INITs and a thousand probes of one device share no
// header byte string, and none of them carries the id.
func TestDeviceIDIsNeverOnTheWireAndChangesEveryTime(t *testing.T) {
	credential := vectorCredential()
	serverPublic := vectorServerKey(t).Public()
	now := time.Unix(1_700_000_000, 0)
	seen := make(map[string]bool)
	for i := 0; i < 1000; i++ {
		_, init, err := NewClientHandshake(credential, serverPublic, vectorParametersArray(), now, nil)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := SealProbe(credential, serverPublic, []byte("p"), now, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, masked := range map[string][]byte{"init": init[1:9], "probe": probe[2:10]} {
			if bytes.Equal(masked, credential.KID[:]) || bytes.Contains(init, credential.KID[:]) || bytes.Contains(probe, credential.KID[:]) {
				t.Fatalf("the device id is on the wire in a %s", name)
			}
			if seen[name+string(masked)] {
				t.Fatalf("the masked device id of a %s repeated after %d messages", name, i)
			}
			seen[name+string(masked)] = true
		}
	}
	// Two messages with the same ephemeral key still differ between an INIT and a
	// probe: the mask is labelled.
	ephemeral := vectorPrivateKey(t, 0x20)
	init, _ := BuildSessionInit(credential, serverPublic, vectorParametersArray(), uint32(now.Unix()), ephemeral)
	probe, _ := sealProbeWithEphemeral(credential, serverPublic, []byte("p"), now, nil, ephemeral)
	if bytes.Equal(init[1:9], probe[2:10]) {
		t.Fatal("INIT and probe use the same pad")
	}
}

// Only the holder of the server's static key recovers the device id, and a
// message for a device the server does not know costs the same key operations
// as one it does: the server admits it, opens the device id, and opens the AEAD
// under a decoy key.
func TestOnlyTheServerKeyOpensTheDeviceIDAndAdmitGatesIt(t *testing.T) {
	v := newVectorSet(t)
	now := time.Unix(int64(vectorTimestamp), 0)
	var admitted int
	admit := func() bool { admitted++; return true }

	if _, init, err := OpenSessionInit(v.init, v.serverKey, v.index, now, admit); err != nil || init.KID != v.credential.KID || admitted != 1 {
		t.Fatalf("known device: %v admitted=%d", err, admitted)
	}
	// An unknown device (a well-formed INIT of someone with the public key) is
	// admitted once, opens with the decoy key and is reported as unknown.
	stranger := v.credential
	stranger.KID[3] ^= 0xff
	stranger.Key[0] ^= 0xff
	message, err := BuildSessionInit(stranger, v.serverPublic, vectorParametersArray(), vectorTimestamp, vectorPrivateKey(t, 0x21))
	if err != nil {
		t.Fatal(err)
	}
	admitted = 0
	if _, _, err := OpenSessionInit(message, v.serverKey, v.index, now, admit); !errors.Is(err, ErrUnknownKid) || admitted != 1 {
		t.Fatalf("unknown device: %v admitted=%d", err, admitted)
	}
	// A known device with a wrong key fails the same way, with another error
	// that only the caller sees.
	wrong := v.credential
	wrong.Key[0] ^= 0xff
	message, _ = BuildSessionInit(wrong, v.serverPublic, vectorParametersArray(), vectorTimestamp, vectorPrivateKey(t, 0x22))
	admitted = 0
	if _, _, err := OpenSessionInit(message, v.serverKey, v.index, now, admit); !errors.Is(err, ErrAuthentication) || admitted != 1 {
		t.Fatalf("wrong key: %v admitted=%d", err, admitted)
	}
	// No key operation happens, and admit is not asked, for what is wrong
	// without it: length, version, clock.
	admitted = 0
	for name, bad := range map[string][]byte{
		"short":   v.init[:SessionInitSize-1],
		"long":    append(append([]byte(nil), v.init...), 0),
		"version": append([]byte{1}, v.init[1:]...),
	} {
		if _, _, err := OpenSessionInit(bad, v.serverKey, v.index, now, admit); err == nil {
			t.Errorf("%s INIT was accepted", name)
		}
	}
	if _, _, err := OpenSessionInit(v.init, v.serverKey, v.index, now.Add(time.Hour), admit); !errors.Is(err, ErrTimestamp) {
		t.Fatalf("stale INIT: %v", err)
	}
	if admitted != 0 {
		t.Fatalf("admit was asked %d times for messages that fail before any key operation", admitted)
	}
	// A refusal by admit ends the matter: no device lookup, no answer.
	if _, _, err := OpenSessionInit(v.init, v.serverKey, v.index, now, func() bool { return false }); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("refused by admit: %v", err)
	}
	probe, _ := SealProbe(v.credential, v.serverPublic, []byte("p"), now, nil)
	if _, _, err := OpenProbe(probe, v.serverKey, v.index, func() bool { return false }); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("probe refused by admit: %v", err)
	}
	admitted = 0
	if _, _, err := OpenProbe(probe, v.serverKey, v.index, admit); err != nil || admitted != 1 {
		t.Fatalf("probe: %v admitted=%d", err, admitted)
	}
	// Someone else's static key recovers a different id.
	other, _ := NewServerKey(seq(0x71, 32))
	if _, _, err := OpenProbe(probe, other, v.index, nil); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("a probe opened under the wrong server key: %v", err)
	}
	// The decoy key is a function of the server key and the id.
	_, _, a := v.serverKey.credentialKeyFor(v.index, [CredentialIDSize]byte{1})
	_, _, b := v.serverKey.credentialKeyFor(v.index, [CredentialIDSize]byte{2})
	_, _, c := other.credentialKeyFor(v.index, [CredentialIDSize]byte{1})
	if a == b || a == c {
		t.Fatal("decoy keys repeat across ids or server keys")
	}
}

func TestServerKeyParsing(t *testing.T) {
	key, err := GenerateServerKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public()
	for name, text := range map[string]string{
		"hex":       hex.EncodeToString(public[:]),
		"base64url": base64.RawURLEncoding.EncodeToString(public[:]),
	} {
		got, err := ParseServerPublicKey(text)
		if err != nil || got != public {
			t.Errorf("%s: %v", name, err)
		}
	}
	back, err := ParseServerKey(base64.RawURLEncoding.EncodeToString(key.PrivateBytes()))
	if err != nil || back.Public() != public {
		t.Fatalf("private key does not round trip: %v", err)
	}
	for _, text := range []string{"", "abc", strings.Repeat("0", 64), strings.Repeat("g", 64), base64.URLEncoding.EncodeToString(public[:])} {
		if _, err := ParseServerPublicKey(text); err == nil {
			t.Errorf("public key %q was accepted", text)
		}
	}
}

// The cost of a message from a sender that has not authenticated: one X25519
// operation, plus the same HKDF, HMAC and AEAD work for a known and an unknown
// device. Run with -bench OpenSessionInit.
func BenchmarkOpenSessionInit(b *testing.B) {
	v := newVectorSet(b)
	now := time.Unix(int64(vectorTimestamp), 0)
	stranger := v.credential
	stranger.KID[3] ^= 0xff
	unknown, _ := BuildSessionInit(stranger, v.serverPublic, vectorParametersArray(), vectorTimestamp, vectorPrivateKey(b, 0x21))
	wrong := v.credential
	wrong.Key[0] ^= 0xff
	wrongKey, _ := BuildSessionInit(wrong, v.serverPublic, vectorParametersArray(), vectorTimestamp, vectorPrivateKey(b, 0x22))
	for name, message := range map[string][]byte{"known": v.init, "known-wrong-key": wrongKey, "unknown": unknown} {
		b.Run(name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				OpenSessionInit(message, v.serverKey, v.index, now, nil)
			}
		})
	}
}

func probeNonce(ts uint32, id uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint32(nonce[:4], ts)
	binary.BigEndian.PutUint64(nonce[4:], id)
	return nonce
}

func deviceKID(i int) [CredentialIDSize]byte {
	var kid [CredentialIDSize]byte
	binary.BigEndian.PutUint64(kid[:], uint64(i)+1)
	return kid
}

// More than 4096 different devices probe over time, each once and then never
// again: the limiter must forget the idle ones, and must keep refusing a replay
// for as long as the replay is possible.
func TestProbeLimiterForgetsIdleDevices(t *testing.T) {
	limiter := NewProbeLimiter()
	base := time.Unix(1_700_000_000, 0)
	const devices = 3 * maxProbeCredentials
	for i := 0; i < devices; i++ {
		now := base.Add(time.Duration(i) * 130 * time.Second) // each device is alone in its window
		nonce := probeNonce(uint32(now.Unix()), uint64(i))
		if !limiter.Allow(deviceKID(i), nonce, now) {
			t.Fatalf("device %d of a rotation was refused; the limiter holds %d entries", i, limiter.Len())
		}
		if limiter.Allow(deviceKID(i), nonce, now.Add(time.Second)) {
			t.Fatalf("device %d: a replay inside the freshness window was admitted", i)
		}
		if limiter.Len() > 3 {
			t.Fatalf("after %d devices the limiter holds %d entries, idle ones are not dropped", i+1, limiter.Len())
		}
	}

	// Many devices at once: the table fills with devices that are all inside
	// their replay window, the next one waits, and is admitted when the window
	// of the others has passed. Nothing that is still remembered is dropped.
	limiter = NewProbeLimiter()
	for i := 0; i < maxProbeCredentials; i++ {
		if !limiter.Allow(deviceKID(i), probeNonce(uint32(base.Unix()), uint64(i)), base) {
			t.Fatalf("device %d of %d was refused", i, maxProbeCredentials)
		}
	}
	extra := deviceKID(maxProbeCredentials)
	if limiter.Allow(extra, probeNonce(uint32(base.Unix()), 999_999), base.Add(30*time.Second)) {
		t.Fatal("a device beyond the table was admitted while every entry is inside its replay window")
	}
	if limiter.Allow(deviceKID(0), probeNonce(uint32(base.Unix()), 0), base.Add(30*time.Second)) {
		t.Fatal("a replay was admitted by a full table")
	}
	// A probe stamped at base stays remembered until base+120 s; just after the
	// freshness window of all of them, the table is swept and the newcomer fits.
	later := base.Add(InitTimestampWindow + 2*time.Second)
	if !limiter.Allow(extra, probeNonce(uint32(later.Unix()), 999_999), later) {
		t.Fatal("a new device was refused after the replay window of every entry had passed")
	}
	if limiter.Len() != 1 {
		t.Fatalf("expected the idle entries to be gone, the limiter holds %d", limiter.Len())
	}
	// A device that still has a nonce to remember is not forgotten by a sweep.
	limiter = NewProbeLimiter()
	nonce := probeNonce(uint32(base.Unix()), 7)
	limiter.Allow(deviceKID(1), nonce, base)
	limiter.Allow(deviceKID(2), probeNonce(uint32(base.Add(110*time.Second).Unix()), 8), base.Add(110*time.Second))
	limiter.Allow(deviceKID(3), probeNonce(uint32(base.Add(200*time.Second).Unix()), 9), base.Add(200*time.Second))
	if limiter.Len() != 2 {
		t.Fatalf("device 1 (idle) should be gone and devices 2 and 3 kept, the limiter holds %d", limiter.Len())
	}
	if limiter.Allow(deviceKID(3), probeNonce(uint32(base.Add(200*time.Second).Unix()), 9), base.Add(201*time.Second)) {
		t.Fatal("the nonce of a remembered device was forgotten")
	}
}

func TestProbeLimiterRetainDropsRemovedCredentials(t *testing.T) {
	limiter := NewProbeLimiter()
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < 10; i++ {
		limiter.Allow(deviceKID(i), probeNonce(uint32(now.Unix()), uint64(i)), now)
	}
	limiter.Retain(func(kid [CredentialIDSize]byte) bool { return kid != deviceKID(3) && kid != deviceKID(4) })
	if limiter.Len() != 8 {
		t.Fatalf("expected 8 devices after removing two, got %d", limiter.Len())
	}
	// The removed device starts from nothing if it ever returns.
	if !limiter.Allow(deviceKID(3), probeNonce(uint32(now.Unix()), 3), now) {
		t.Fatal("a returning device was refused")
	}
	// A kept device keeps its replay memory.
	if limiter.Allow(deviceKID(5), probeNonce(uint32(now.Unix()), 5), now) {
		t.Fatal("a kept device lost its replay memory")
	}
	limiter.Retain(nil)
	if limiter.Len() != 0 {
		t.Fatalf("Retain(nil) must forget everything, %d left", limiter.Len())
	}
}
