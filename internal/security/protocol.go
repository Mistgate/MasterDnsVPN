package security

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	ProtocolVersion       = byte(2)
	CredentialIDSize      = 8
	CredentialKeySize     = 32
	ServerKeySize         = 32
	InitHeaderSize        = 1 + CredentialIDSize + 4 + 32
	InitParametersSize    = 9
	SessionInitSize       = InitHeaderSize + InitParametersSize + chacha20poly1305.Overhead
	SessionAcceptHeadSize = 32
	FramePrefixSize       = 1 + 4
	TagSize               = chacha20poly1305.Overhead
	ReplayWindowSize      = 2048
	ProbeKindMTU          = byte(0x50)
	ProbeKindAnswer       = byte(0x51)
	ProbeHeaderSize       = 1 + 1 + CredentialIDSize + 32 + chacha20poly1305.NonceSize
	ProbeAnswerHeaderSize = 1 + 1 + chacha20poly1305.NonceSize
	MaxHandshakeSize      = 1024
	MaxFramePlaintextSize = 65535
	MaxFrameSize          = FramePrefixSize + MaxFramePlaintextSize + chacha20poly1305.Overhead

	// MaxFrameCounter is the last counter value a direction may use. The 32-bit
	// counter is the AEAD nonce, so the cipher refuses to seal after it.
	MaxFrameCounter = math.MaxUint32
	// RekeyAfterFrames is where an endpoint should end the session and
	// handshake a new one, long before MaxFrameCounter is reachable.
	RekeyAfterFrames = 1 << 31

	// InitTimestampWindow is the accepted clock difference for INIT and probes.
	InitTimestampWindow = 120 * time.Second
)

var (
	ErrInvalidMessage   = errors.New("invalid protocol message")
	ErrUnknownKid       = errors.New("unknown credential id")
	ErrTimestamp        = errors.New("session init timestamp outside allowed window")
	ErrAuthentication   = errors.New("authentication failed")
	ErrReplay           = errors.New("replayed frame")
	ErrCounterExhausted = errors.New("frame counter exhausted; a new session is required")
	ErrRateLimited      = errors.New("handshake budget exhausted")
)

// Domain separation labels. Every string that feeds a hash, a nonce or a key
// derivation carries the protocol version.
const (
	labelInitNonce     = "masterdnsvpn-go/init/v2"
	labelAcceptNonce   = "masterdnsvpn-go/accept/v2"
	labelAcceptAAD     = "masterdnsvpn-go/accept-aad/v2"
	infoClientToServer = "masterdnsvpn-go v2 client-to-server"
	infoServerToClient = "masterdnsvpn-go v2 server-to-client"
	infoKidMaskInit    = "masterdnsvpn-go v2 kid-mask init"
	infoKidMaskProbe   = "masterdnsvpn-go v2 kid-mask probe"
	infoDecoy          = "masterdnsvpn-go v2 decoy"
)

type Credential struct {
	ID  string
	KID [CredentialIDSize]byte
	Key [CredentialKeySize]byte
}

// ParseCredential parses "<kid>.<key>": the kid is 16 hex characters and the key
// is either 64 hex characters (standalone configs) or 43 base64url characters
// without padding (the form the Mistgate panel issues). The two key forms cannot
// be confused: their lengths differ.
func ParseCredential(value string) (Credential, error) {
	var credential Credential
	parts := strings.Split(strings.TrimSpace(value), ".")
	if len(parts) != 2 || len(parts[0]) != 2*CredentialIDSize {
		return Credential{}, ErrInvalidMessage
	}
	if _, err := hex.Decode(credential.KID[:], []byte(parts[0])); err != nil {
		return Credential{}, ErrInvalidMessage
	}
	key, err := parseKey32(parts[1])
	if err != nil {
		return Credential{}, err
	}
	credential.Key = key
	credential.ID = strings.ToLower(parts[0])
	return credential, nil
}

// parseKey32 reads a 32-byte key written as 64 hex characters or as 43
// base64url characters without padding.
func parseKey32(text string) ([32]byte, error) {
	var key [32]byte
	switch len(text) {
	case 64:
		if _, err := hex.Decode(key[:], []byte(text)); err != nil {
			return key, ErrInvalidMessage
		}
	case base64.RawURLEncoding.EncodedLen(32):
		raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(raw) != 32 {
			return key, ErrInvalidMessage
		}
		copy(key[:], raw)
	default:
		return key, ErrInvalidMessage
	}
	return key, nil
}

// ServerKey is the static X25519 key of a server. Its public half reaches every
// device with the device credential (the Mistgate panel issues it); a client
// seals the device id of INIT and of every probe under it, so only the server
// can tell which device a message comes from.
type ServerKey struct {
	private *ecdh.PrivateKey
	public  [ServerKeySize]byte
	// decoy keys the AEAD opening of a device id the server does not know, so
	// that a known and an unknown id cost the same.
	decoy [32]byte
}

// NewServerKey wraps a 32-byte X25519 private key.
func NewServerKey(private []byte) (*ServerKey, error) {
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, ErrInvalidMessage
	}
	k := &ServerKey{private: key}
	copy(k.public[:], key.PublicKey().Bytes())
	mac := hmac.New(sha256.New, key.Bytes())
	mac.Write([]byte(infoDecoy))
	mac.Sum(k.decoy[:0])
	return k, nil
}

// GenerateServerKey makes a new server key from crypto/rand (random may be nil).
func GenerateServerKey(random io.Reader) (*ServerKey, error) {
	if random == nil {
		random = rand.Reader
	}
	private, err := ecdh.X25519().GenerateKey(random)
	if err != nil {
		return nil, err
	}
	return NewServerKey(private.Bytes())
}

// ParseServerKey reads the private key: 64 hex or 43 base64url characters.
func ParseServerKey(text string) (*ServerKey, error) {
	raw, err := parseKey32(strings.TrimSpace(text))
	if err != nil {
		return nil, err
	}
	return NewServerKey(raw[:])
}

// ParseServerPublicKey reads the public key a device is given: 64 hex or 43
// base64url characters. A key that cannot be used for a key agreement (a
// low-order point) is refused.
func ParseServerPublicKey(text string) ([ServerKeySize]byte, error) {
	key, err := parseKey32(strings.TrimSpace(text))
	if err != nil {
		return key, err
	}
	peer, err := ecdh.X25519().NewPublicKey(key[:])
	if err != nil {
		return [ServerKeySize]byte{}, ErrInvalidMessage
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return [ServerKeySize]byte{}, err
	}
	if _, err := probe.ECDH(peer); err != nil {
		return [ServerKeySize]byte{}, ErrInvalidMessage
	}
	return key, nil
}

func (k *ServerKey) Public() [ServerKeySize]byte { return k.public }

// PrivateBytes returns the private key, for tools that generate and store keys.
func (k *ServerKey) PrivateBytes() []byte { return k.private.Bytes() }

// openKID recovers the device id of a message from its masked form: the one
// X25519 operation the server spends on a message that has not authenticated.
// admit, when not nil, is called right before it and may refuse the message.
func (k *ServerKey) openKID(masked, clientPublic []byte, info string, admit func() bool) ([CredentialIDSize]byte, error) {
	var kid [CredentialIDSize]byte
	if k == nil || k.private == nil {
		return kid, ErrInvalidMessage
	}
	if admit != nil && !admit() {
		return kid, ErrRateLimited
	}
	peer, err := ecdh.X25519().NewPublicKey(clientPublic)
	if err != nil {
		return kid, ErrAuthentication
	}
	shared, err := k.private.ECDH(peer)
	if err != nil {
		return kid, ErrAuthentication
	}
	mask := kidMask(shared, clientPublic, k.public[:], info)
	for i := range kid {
		kid[i] = masked[i] ^ mask[i]
	}
	return kid, nil
}

// credentialKeyFor returns the key to open a message of kid with: the device's
// own, or a key no device has. The AEAD opening that follows then does the same
// work in both cases and fails only for the unknown one.
func (k *ServerKey) credentialKeyFor(index CredentialIndex, kid [CredentialIDSize]byte) (Credential, bool, [CredentialKeySize]byte) {
	mac := hmac.New(sha256.New, k.decoy[:])
	mac.Write(kid[:])
	var key [CredentialKeySize]byte
	mac.Sum(key[:0])
	credential, ok := index.Lookup(kid)
	if ok {
		key = credential.Key
	}
	return credential, ok, key
}

// kidMask is the pad that hides the device id: HKDF-SHA256 over the X25519
// result of the client's ephemeral key and the server's static key. It is new for
// every message because the ephemeral key is. It is not an authenticator: the
// device key's AEAD, whose AAD covers the masked id, authenticates the message.
func kidMask(shared, clientPublic, serverPublic []byte, info string) [CredentialIDSize]byte {
	salt := make([]byte, 0, len(clientPublic)+len(serverPublic))
	salt = append(salt, clientPublic...)
	salt = append(salt, serverPublic...)
	var mask [CredentialIDSize]byte
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte(info)), mask[:]); err != nil {
		panic("hkdf: " + err.Error())
	}
	return mask
}

// maskedKID is what a client puts on the wire in place of its device id.
func maskedKID(ephemeral *ecdh.PrivateKey, serverPublic [ServerKeySize]byte, kid [CredentialIDSize]byte, info string) ([CredentialIDSize]byte, error) {
	var masked [CredentialIDSize]byte
	peer, err := ecdh.X25519().NewPublicKey(serverPublic[:])
	if err != nil {
		return masked, ErrInvalidMessage
	}
	shared, err := ephemeral.ECDH(peer)
	if err != nil {
		return masked, ErrInvalidMessage
	}
	mask := kidMask(shared, ephemeral.PublicKey().Bytes(), serverPublic[:], info)
	for i := range masked {
		masked[i] = kid[i] ^ mask[i]
	}
	return masked, nil
}

func LoadCredential(path string) (Credential, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return Credential{}, err
	}
	credential, err := ParseCredential(string(contents))
	if err != nil {
		return Credential{}, fmt.Errorf("parse credential file %q: %w", path, err)
	}
	return credential, nil
}

// CredentialIndex resolves an eight-byte device identifier to its credential.
type CredentialIndex interface {
	Lookup(kid [CredentialIDSize]byte) (Credential, bool)
}

type MemoryCredentialIndex struct {
	credentials map[[CredentialIDSize]byte]Credential
}

func NewMemoryCredentialIndex(credentials []Credential) (*MemoryCredentialIndex, error) {
	idx := &MemoryCredentialIndex{credentials: make(map[[CredentialIDSize]byte]Credential, len(credentials))}
	for _, credential := range credentials {
		if credential.ID == "" {
			return nil, fmt.Errorf("credential id is required")
		}
		if _, exists := idx.credentials[credential.KID]; exists {
			return nil, fmt.Errorf("duplicate credential kid")
		}
		idx.credentials[credential.KID] = credential
	}
	return idx, nil
}

func (i *MemoryCredentialIndex) Lookup(kid [CredentialIDSize]byte) (Credential, bool) {
	if i == nil {
		return Credential{}, false
	}
	credential, ok := i.credentials[kid]
	return credential, ok
}

type credentialIndexHolder struct{ index CredentialIndex }

// AtomicCredentialIndex lets an embedding application replace credentials without
// racing packet handlers. Implementations installed with Set must be immutable.
type AtomicCredentialIndex struct {
	current atomic.Pointer[credentialIndexHolder]
}

func NewAtomicCredentialIndex(index CredentialIndex) *AtomicCredentialIndex {
	store := &AtomicCredentialIndex{}
	store.Set(index)
	return store
}

func (s *AtomicCredentialIndex) Set(index CredentialIndex) {
	if s == nil {
		return
	}
	if index == nil {
		s.current.Store(nil)
		return
	}
	s.current.Store(&credentialIndexHolder{index: index})
}

func (s *AtomicCredentialIndex) Lookup(kid [CredentialIDSize]byte) (Credential, bool) {
	if s == nil {
		return Credential{}, false
	}
	holder := s.current.Load()
	if holder == nil || holder.index == nil {
		return Credential{}, false
	}
	return holder.index.Lookup(kid)
}

type SessionInit struct {
	KID        [CredentialIDSize]byte
	Timestamp  uint32
	Ephemeral  [32]byte
	Parameters [InitParametersSize]byte
}

type ClientHandshake struct {
	credential Credential
	private    *ecdh.PrivateKey
	init       []byte
}

func NewClientHandshake(credential Credential, serverPublic [ServerKeySize]byte, parameters [InitParametersSize]byte, now time.Time, random io.Reader) (*ClientHandshake, []byte, error) {
	if random == nil {
		random = rand.Reader
	}
	private, err := ecdh.X25519().GenerateKey(random)
	if err != nil {
		return nil, nil, fmt.Errorf("generate X25519 client key: %w", err)
	}
	message, err := BuildSessionInit(credential, serverPublic, parameters, uint32(now.Unix()), private)
	if err != nil {
		return nil, nil, err
	}
	return &ClientHandshake{credential: credential, private: private, init: append([]byte(nil), message...)}, message, nil
}

// BuildSessionInit builds INIT: ver | masked kid 8 | ts 4 | e_c 32 | AEAD_psk(parameters).
// The masked kid is the device id XOR a pad derived from X25519(e_c, server
// static key), so it is different in every INIT and only the server can undo it.
func BuildSessionInit(credential Credential, serverPublic [ServerKeySize]byte, parameters [InitParametersSize]byte, timestamp uint32, ephemeral *ecdh.PrivateKey) ([]byte, error) {
	if ephemeral == nil || len(ephemeral.PublicKey().Bytes()) != 32 {
		return nil, ErrInvalidMessage
	}
	aead, err := chacha20poly1305.New(credential.Key[:])
	if err != nil {
		return nil, err
	}
	masked, err := maskedKID(ephemeral, serverPublic, credential.KID, infoKidMaskInit)
	if err != nil {
		return nil, err
	}
	message := make([]byte, SessionInitSize)
	message[0] = ProtocolVersion
	copy(message[1:1+CredentialIDSize], masked[:])
	binary.BigEndian.PutUint32(message[9:13], timestamp)
	copy(message[13:InitHeaderSize], ephemeral.PublicKey().Bytes())
	nonce := initNonce(message[:InitHeaderSize])
	aead.Seal(message[:InitHeaderSize], nonce[:], parameters[:], message[:InitHeaderSize])
	return message, nil
}

// OpenSessionInit authenticates an INIT. The order is what keeps an unknown
// sender cheap: length, version and clock first (no key operation); then one
// X25519 with the server key, which admit may refuse (it is the server's budget
// for work done on behalf of unauthenticated senders); then the lookup, and an
// AEAD opening that happens for an unknown device too, under a decoy key.
func OpenSessionInit(message []byte, key *ServerKey, index CredentialIndex, now time.Time, admit func() bool) (Credential, SessionInit, error) {
	if len(message) != SessionInitSize || message[0] != ProtocolVersion || index == nil || key == nil {
		return Credential{}, SessionInit{}, ErrInvalidMessage
	}
	timestamp := binary.BigEndian.Uint32(message[9:13])
	if !timestampInWindow(timestamp, now) {
		return Credential{}, SessionInit{}, ErrTimestamp
	}
	kid, err := key.openKID(message[1:9], message[13:InitHeaderSize], infoKidMaskInit, admit)
	if err != nil {
		return Credential{}, SessionInit{}, err
	}
	credential, known, pskKey := key.credentialKeyFor(index, kid)
	aead, err := chacha20poly1305.New(pskKey[:])
	if err != nil {
		return Credential{}, SessionInit{}, err
	}
	nonce := initNonce(message[:InitHeaderSize])
	parameters, openErr := aead.Open(nil, nonce[:], message[InitHeaderSize:], message[:InitHeaderSize])
	if !known {
		return Credential{}, SessionInit{}, ErrUnknownKid
	}
	if openErr != nil || len(parameters) != InitParametersSize {
		return Credential{}, SessionInit{}, ErrAuthentication
	}
	var init SessionInit
	init.KID = kid
	init.Timestamp = timestamp
	copy(init.Ephemeral[:], message[13:InitHeaderSize])
	copy(init.Parameters[:], parameters)
	return credential, init, nil
}

func timestampInWindow(timestamp uint32, now time.Time) bool {
	delta := now.Unix() - int64(timestamp)
	window := int64(InitTimestampWindow / time.Second)
	return delta >= -window && delta <= window
}

type SessionAccept struct {
	SessionID uint8
	Policy    []byte
	Ephemeral [32]byte
}

type DirectionalKeys struct {
	ClientToServer [CredentialKeySize]byte
	ServerToClient [CredentialKeySize]byte
}

func (h *ClientHandshake) OpenAccept(message []byte) (SessionAccept, DirectionalKeys, error) {
	if h == nil || h.private == nil || len(message) < SessionAcceptHeadSize+1+chacha20poly1305.Overhead || len(message) > MaxHandshakeSize {
		return SessionAccept{}, DirectionalKeys{}, ErrInvalidMessage
	}
	var serverPublic [32]byte
	copy(serverPublic[:], message[:SessionAcceptHeadSize])
	plain, err := openAcceptPSK(h.credential.Key, h.init, message)
	if err != nil || len(plain) < 1 {
		return SessionAccept{}, DirectionalKeys{}, ErrAuthentication
	}
	peer, err := ecdh.X25519().NewPublicKey(serverPublic[:])
	if err != nil {
		return SessionAccept{}, DirectionalKeys{}, ErrAuthentication
	}
	shared, err := h.private.ECDH(peer)
	if err != nil {
		return SessionAccept{}, DirectionalKeys{}, ErrAuthentication
	}
	keys, err := deriveDirectionalKeys(h.credential.Key, shared, h.init, message)
	if err != nil {
		return SessionAccept{}, DirectionalKeys{}, err
	}
	var accepted SessionAccept
	accepted.Ephemeral = serverPublic
	accepted.SessionID = plain[0]
	accepted.Policy = append([]byte(nil), plain[1:]...)
	return accepted, keys, nil
}

func BuildSessionAccept(credential Credential, initMessage []byte, sessionID uint8, policy []byte, ephemeral *ecdh.PrivateKey) ([]byte, DirectionalKeys, error) {
	if len(initMessage) != SessionInitSize || initMessage[0] != ProtocolVersion || ephemeral == nil || len(policy)+1+SessionAcceptHeadSize+chacha20poly1305.Overhead > MaxHandshakeSize {
		return nil, DirectionalKeys{}, ErrInvalidMessage
	}
	serverPublic := ephemeral.PublicKey().Bytes()
	message := make([]byte, SessionAcceptHeadSize)
	copy(message, serverPublic)
	plain := make([]byte, 1+len(policy))
	plain[0] = sessionID
	copy(plain[1:], policy)
	aead, err := chacha20poly1305.New(credential.Key[:])
	if err != nil {
		return nil, DirectionalKeys{}, err
	}
	nonce := acceptNonce(initMessage, serverPublic)
	message = aead.Seal(message, nonce[:], plain, acceptAAD(initMessage, serverPublic))
	clientPublic, err := ecdh.X25519().NewPublicKey(initMessage[13:InitHeaderSize])
	if err != nil {
		return nil, DirectionalKeys{}, err
	}
	shared, err := ephemeral.ECDH(clientPublic)
	if err != nil {
		return nil, DirectionalKeys{}, ErrAuthentication
	}
	keys, err := deriveDirectionalKeys(credential.Key, shared, initMessage, message)
	if err != nil {
		return nil, DirectionalKeys{}, err
	}
	return message, keys, nil
}

func openAcceptPSK(key [CredentialKeySize]byte, initMessage, message []byte) ([]byte, error) {
	if len(message) < SessionAcceptHeadSize+1+chacha20poly1305.Overhead || len(message) > MaxHandshakeSize || len(initMessage) != SessionInitSize {
		return nil, ErrInvalidMessage
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	public := message[:SessionAcceptHeadSize]
	nonce := acceptNonce(initMessage, public)
	plain, err := aead.Open(nil, nonce[:], message[SessionAcceptHeadSize:], acceptAAD(initMessage, public))
	if err != nil {
		return nil, ErrAuthentication
	}
	return plain, nil
}

// initNonce derives the INIT AEAD nonce from the whole INIT header (version,
// kid, timestamp, client ephemeral key). The ephemeral key is fresh for every
// INIT, so a (PSK, nonce) pair is never used for two different parameter sets.
func initNonce(header []byte) [chacha20poly1305.NonceSize]byte {
	h := sha256.New()
	h.Write([]byte(labelInitNonce))
	h.Write(header)
	sum := h.Sum(nil)
	var nonce [chacha20poly1305.NonceSize]byte
	copy(nonce[:], sum[:len(nonce)])
	return nonce
}

func acceptNonce(initMessage, serverPublic []byte) [chacha20poly1305.NonceSize]byte {
	h := sha256.New()
	h.Write([]byte(labelAcceptNonce))
	h.Write(initMessage)
	h.Write(serverPublic)
	sum := h.Sum(nil)
	var nonce [chacha20poly1305.NonceSize]byte
	copy(nonce[:], sum[:len(nonce)])
	return nonce
}

func acceptAAD(initMessage, serverPublic []byte) []byte {
	aad := make([]byte, 0, len(initMessage)+len(serverPublic)+24)
	aad = append(aad, []byte(labelAcceptAAD)...)
	aad = append(aad, initMessage...)
	aad = append(aad, serverPublic...)
	return aad
}

func deriveDirectionalKeys(psk [CredentialKeySize]byte, shared, initMessage, acceptMessage []byte) (DirectionalKeys, error) {
	ikm := make([]byte, 0, len(psk)+len(shared))
	ikm = append(ikm, psk[:]...)
	ikm = append(ikm, shared...)
	transcript := make([]byte, 0, len(initMessage)+len(acceptMessage))
	transcript = append(transcript, initMessage...)
	transcript = append(transcript, acceptMessage...)
	salt := sha256.Sum256(transcript)
	var keys DirectionalKeys
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt[:], []byte(infoClientToServer)), keys.ClientToServer[:]); err != nil {
		return DirectionalKeys{}, err
	}
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt[:], []byte(infoServerToClient)), keys.ServerToClient[:]); err != nil {
		return DirectionalKeys{}, err
	}
	return keys, nil
}

type ReplayWindow struct {
	mu      sync.Mutex
	started bool
	highest uint32
	bitmap  [ReplayWindowSize / 64]uint64
}

// Accept reports whether counter is new and within the 2048-frame replay window.
// Serial arithmetic permits the window to move across uint32 wraparound.
func (w *ReplayWindow) Accept(counter uint32) bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.started {
		w.started = true
		w.highest = counter
		w.bitmap[0] = 1
		return true
	}
	delta := int32(counter - w.highest)
	if delta > 0 {
		shift := uint32(delta)
		w.shift(shift)
		w.highest = counter
		w.bitmap[0] |= 1
		return true
	}
	behind := uint32(-int64(delta))
	if behind >= ReplayWindowSize {
		return false
	}
	word, bit := behind/64, behind%64
	mask := uint64(1) << bit
	if w.bitmap[word]&mask != 0 {
		return false
	}
	w.bitmap[word] |= mask
	return true
}

func (w *ReplayWindow) shift(amount uint32) {
	if amount >= ReplayWindowSize {
		clear(w.bitmap[:])
		return
	}
	words, bits := amount/64, amount%64
	var shifted [ReplayWindowSize / 64]uint64
	for dst := len(w.bitmap) - 1; dst >= 0; dst-- {
		src := dst - int(words)
		if src < 0 {
			continue
		}
		shifted[dst] |= w.bitmap[src] << bits
		if bits != 0 && src > 0 {
			shifted[dst] |= w.bitmap[src-1] >> (64 - bits)
		}
	}
	w.bitmap = shifted
}

type SessionCipher struct {
	sessionID uint8
	txAEAD    cipherAEAD
	rxAEAD    cipherAEAD
	txMu      sync.Mutex
	txCounter uint64
	rxWindow  ReplayWindow
}

type cipherAEAD interface {
	NonceSize() int
	Overhead() int
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

func NewSessionCipher(sessionID uint8, sendKey, receiveKey [CredentialKeySize]byte) (*SessionCipher, error) {
	send, err := chacha20poly1305.New(sendKey[:])
	if err != nil {
		return nil, err
	}
	receive, err := chacha20poly1305.New(receiveKey[:])
	if err != nil {
		return nil, err
	}
	return &SessionCipher{sessionID: sessionID, txAEAD: send, rxAEAD: receive}, nil
}

func (c *SessionCipher) Seal(plaintext []byte) ([]byte, error) {
	if c == nil || c.txAEAD == nil || c.txAEAD.NonceSize() != chacha20poly1305.NonceSize || len(plaintext) > MaxFramePlaintextSize {
		return nil, ErrInvalidMessage
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if c.txCounter > MaxFrameCounter {
		return nil, ErrCounterExhausted
	}
	counter := uint32(c.txCounter)
	c.txCounter++
	return sealSessionFrame(c.sessionID, counter, plaintext, c.txAEAD), nil
}

// NeedsRekey reports that this direction has used RekeyAfterFrames counters and
// the session should be replaced by a fresh handshake.
func (c *SessionCipher) NeedsRekey() bool {
	if c == nil {
		return false
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.txCounter >= RekeyAfterFrames
}

func sealSessionFrame(sessionID uint8, counter uint32, plaintext []byte, aead cipherAEAD) []byte {
	frame := make([]byte, FramePrefixSize, FramePrefixSize+len(plaintext)+aead.Overhead())
	frame[0] = sessionID
	binary.BigEndian.PutUint32(frame[1:FramePrefixSize], counter)
	nonce := frameNonce(counter)
	aad := frameAAD(frame[:FramePrefixSize])
	return aead.Seal(frame, nonce[:], plaintext, aad[:])
}

// frameAAD authenticates the clear sid and counter together with the protocol
// version, which is implicit in the frame (it is negotiated by INIT).
func frameAAD(prefix []byte) [1 + FramePrefixSize]byte {
	var aad [1 + FramePrefixSize]byte
	aad[0] = ProtocolVersion
	copy(aad[1:], prefix)
	return aad
}

func (c *SessionCipher) Open(frame []byte) ([]byte, uint32, error) {
	if c == nil || c.rxAEAD == nil || len(frame) < FramePrefixSize+c.rxAEAD.Overhead()+1 || len(frame) > MaxFrameSize {
		return nil, 0, ErrInvalidMessage
	}
	if frame[0] != c.sessionID {
		return nil, 0, ErrAuthentication
	}
	counter := binary.BigEndian.Uint32(frame[1:FramePrefixSize])
	nonce := frameNonce(counter)
	aad := frameAAD(frame[:FramePrefixSize])
	plain, err := c.rxAEAD.Open(nil, nonce[:], frame[FramePrefixSize:], aad[:])
	if err != nil {
		return nil, 0, ErrAuthentication
	}
	if !c.rxWindow.Accept(counter) {
		return nil, counter, ErrReplay
	}
	return plain, counter, nil
}

func frameNonce(counter uint32) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint32(nonce[len(nonce)-4:], counter)
	return nonce
}

// ConstantTimeCredentialKeyEqual is useful to embedding indexes that perform
// credential checks outside MemoryCredentialIndex.
func ConstantTimeCredentialKeyEqual(a, b [CredentialKeySize]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

type ProbeMessage struct {
	KID     [CredentialIDSize]byte
	Nonce   [chacha20poly1305.NonceSize]byte
	Payload []byte
}

// Timestamp is the sender clock carried in the first four nonce bytes. The
// remaining eight nonce bytes are random.
func (p ProbeMessage) Timestamp() uint32 { return binary.BigEndian.Uint32(p.Nonce[:4]) }

// SealProbe builds a pre-session probe, which a client sends:
// ver 1 | kind 0x50 | masked kid 8 | e_c 32 | nonce 12 (ts 4 + random 8) | AEAD_psk(payload), AAD = header.
// The masked kid is hidden the way INIT's is, under a fresh ephemeral key.
func SealProbe(credential Credential, serverPublic [ServerKeySize]byte, payload []byte, now time.Time, random io.Reader) ([]byte, error) {
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return sealProbeWithEphemeral(credential, serverPublic, payload, now, random, ephemeral)
}

func sealProbeWithEphemeral(credential Credential, serverPublic [ServerKeySize]byte, payload []byte, now time.Time, random io.Reader, ephemeral *ecdh.PrivateKey) ([]byte, error) {
	if random == nil {
		random = rand.Reader
	}
	if len(payload) > MaxHandshakeSize*4 {
		return nil, ErrInvalidMessage
	}
	aead, err := chacha20poly1305.New(credential.Key[:])
	if err != nil {
		return nil, err
	}
	masked, err := maskedKID(ephemeral, serverPublic, credential.KID, infoKidMaskProbe)
	if err != nil {
		return nil, err
	}
	message := make([]byte, ProbeHeaderSize)
	message[0] = ProtocolVersion
	message[1] = ProbeKindMTU
	copy(message[2:10], masked[:])
	copy(message[10:42], ephemeral.PublicKey().Bytes())
	nonce := message[42:ProbeHeaderSize]
	binary.BigEndian.PutUint32(nonce[:4], uint32(now.Unix()))
	if _, err := io.ReadFull(random, nonce[4:]); err != nil {
		return nil, err
	}
	return aead.Seal(message, nonce, payload, message[:ProbeHeaderSize]), nil
}

// OpenProbe authenticates a probe on the server. Like OpenSessionInit it does
// one X25519 (after admit) and one AEAD opening whether the device is known or
// not. It does not look at the clock: ProbeLimiter enforces freshness.
func OpenProbe(message []byte, key *ServerKey, index CredentialIndex, admit func() bool) (Credential, ProbeMessage, error) {
	if len(message) < ProbeHeaderSize+chacha20poly1305.Overhead+1 || len(message) > MaxHandshakeSize*4 || message[0] != ProtocolVersion || message[1] != ProbeKindMTU || index == nil || key == nil {
		return Credential{}, ProbeMessage{}, ErrInvalidMessage
	}
	kid, err := key.openKID(message[2:10], message[10:42], infoKidMaskProbe, admit)
	if err != nil {
		return Credential{}, ProbeMessage{}, err
	}
	credential, known, pskKey := key.credentialKeyFor(index, kid)
	aead, err := chacha20poly1305.New(pskKey[:])
	if err != nil {
		return Credential{}, ProbeMessage{}, err
	}
	plain, openErr := aead.Open(nil, message[42:ProbeHeaderSize], message[ProbeHeaderSize:], message[:ProbeHeaderSize])
	if !known {
		return Credential{}, ProbeMessage{}, ErrUnknownKid
	}
	if openErr != nil {
		return Credential{}, ProbeMessage{}, ErrAuthentication
	}
	probe := ProbeMessage{KID: kid, Payload: plain}
	copy(probe.Nonce[:], message[42:ProbeHeaderSize])
	return credential, probe, nil
}

// SealProbeAnswer builds the answer to a probe, which the server sends:
// ver 1 | kind 0x51 | nonce 12 (ts 4 + random 8) | AEAD_psk(payload), AAD = header.
// It carries no device id: the client knows whom it asked.
func SealProbeAnswer(credential Credential, payload []byte, now time.Time, random io.Reader) ([]byte, error) {
	if random == nil {
		random = rand.Reader
	}
	if len(payload) > MaxHandshakeSize*4 {
		return nil, ErrInvalidMessage
	}
	aead, err := chacha20poly1305.New(credential.Key[:])
	if err != nil {
		return nil, err
	}
	message := make([]byte, ProbeAnswerHeaderSize)
	message[0] = ProtocolVersion
	message[1] = ProbeKindAnswer
	nonce := message[2:ProbeAnswerHeaderSize]
	binary.BigEndian.PutUint32(nonce[:4], uint32(now.Unix()))
	if _, err := io.ReadFull(random, nonce[4:]); err != nil {
		return nil, err
	}
	return aead.Seal(message, nonce, payload, message[:ProbeAnswerHeaderSize]), nil
}

// OpenProbeAnswer authenticates the answer to a probe the client sent.
func OpenProbeAnswer(message []byte, credential Credential) ([]byte, error) {
	if len(message) < ProbeAnswerHeaderSize+chacha20poly1305.Overhead || len(message) > MaxHandshakeSize*4 || message[0] != ProtocolVersion || message[1] != ProbeKindAnswer {
		return nil, ErrInvalidMessage
	}
	aead, err := chacha20poly1305.New(credential.Key[:])
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, message[2:ProbeAnswerHeaderSize], message[ProbeAnswerHeaderSize:], message[:ProbeAnswerHeaderSize])
	if err != nil {
		return nil, ErrAuthentication
	}
	return plain, nil
}

const (
	// ProbeBudgetPerMinute is the number of pre-session probes one credential
	// may have answered per minute.
	ProbeBudgetPerMinute = 60
	maxProbeCredentials  = 4096
)

type probeBudget struct {
	windowStart time.Time
	count       int
	// seen holds the nonce of every accepted probe until its timestamp leaves
	// the freshness window, so a captured probe cannot be replayed.
	seen map[[chacha20poly1305.NonceSize]byte]int64
}

// ProbeLimiter admits each authenticated probe at most once, only while its
// timestamp is within InitTimestampWindow, and at most ProbeBudgetPerMinute
// times per minute per credential. It is keyed by the credential's kid as the
// server unmasked it, so a device has one entry although the id on the wire
// changes with every message, and only devices that authenticated get one.
//
// An entry holds the nonces of the probes it admitted until their timestamps
// leave the freshness window. Once it holds none and its minute is over it says
// nothing a new entry would not, and is dropped, so the table follows the
// devices that probed within the last few minutes rather than every device the
// server ever saw.
type ProbeLimiter struct {
	mu        sync.Mutex
	byKID     map[[CredentialIDSize]byte]*probeBudget
	nextSweep time.Time
}

// probeSweepInterval is how often Allow looks for idle entries. A sweep also
// runs whenever the table is full.
const probeSweepInterval = time.Minute

func NewProbeLimiter() *ProbeLimiter {
	return &ProbeLimiter{byKID: make(map[[CredentialIDSize]byte]*probeBudget)}
}

// Len is the number of devices the limiter currently remembers.
func (l *ProbeLimiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.byKID)
}

// Retain forgets every device for which keep returns false: the credentials the
// server no longer has. (A credential that comes back within the freshness
// window starts with no memory of its probes.)
func (l *ProbeLimiter) Retain(keep func(kid [CredentialIDSize]byte) bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for kid := range l.byKID {
		if keep == nil || !keep(kid) {
			delete(l.byKID, kid)
		}
	}
}

func (b *probeBudget) prune(nowUnix int64) {
	for old, expires := range b.seen {
		if nowUnix > expires {
			delete(b.seen, old)
		}
	}
}

// idle reports that the entry has no nonce to remember and no budget to keep.
func (b *probeBudget) idle(now time.Time) bool {
	return len(b.seen) == 0 && (now.Sub(b.windowStart) >= time.Minute || now.Before(b.windowStart))
}

func (l *ProbeLimiter) sweepLocked(now time.Time) {
	nowUnix := now.Unix()
	for kid, budget := range l.byKID {
		budget.prune(nowUnix)
		if budget.idle(now) {
			delete(l.byKID, kid)
		}
	}
	l.nextSweep = now.Add(probeSweepInterval)
}

func (l *ProbeLimiter) Allow(kid [CredentialIDSize]byte, nonce [chacha20poly1305.NonceSize]byte, now time.Time) bool {
	if l == nil {
		return false
	}
	timestamp := binary.BigEndian.Uint32(nonce[:4])
	if !timestampInWindow(timestamp, now) {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextSweep) || len(l.byKID) >= maxProbeCredentials {
		l.sweepLocked(now)
	}
	budget := l.byKID[kid]
	if budget == nil {
		if len(l.byKID) >= maxProbeCredentials {
			// 4096 devices probed within the last few minutes: not one of them
			// can be forgotten without letting a captured probe be replayed.
			return false
		}
		budget = &probeBudget{windowStart: now, seen: make(map[[chacha20poly1305.NonceSize]byte]int64)}
		l.byKID[kid] = budget
	}
	budget.prune(now.Unix())
	if now.Sub(budget.windowStart) >= time.Minute || now.Before(budget.windowStart) {
		budget.windowStart = now
		budget.count = 0
	}
	if _, replayed := budget.seen[nonce]; replayed || budget.count >= ProbeBudgetPerMinute {
		return false
	}
	budget.seen[nonce] = int64(timestamp) + int64(InitTimestampWindow/time.Second)
	budget.count++
	return true
}
