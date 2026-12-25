package client

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"masterdnsvpn-go/internal/arq"
	"masterdnsvpn-go/internal/config"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/logger"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func buildLibraryTestClient(control func(network, address string, rc syscall.RawConn) error) *Client {
	c := buildTestClientWithResolvers(config.ClientConfig{
		ProtocolType:                "SOCKS5",
		LibraryMode:                 true,
		RX_TX_Workers:               1,
		TunnelProcessWorkers:        1,
		ARQWindowSize:               64,
		ARQInitialRTOSeconds:        0.2,
		ARQMaxRTOSeconds:            1.0,
		ARQControlInitialRTOSeconds: 0.2,
		ARQControlMaxRTOSeconds:     1.0,
		Control:                     control,
	}, "resolver-a")
	c.syncedUploadMTU = 64
	c.syncedDownloadMTU = 400
	return c
}

// StartAsyncRuntime closes every stream before it starts its workers. Whoever
// waits for SessionReady must not be let in before that: the stream would be
// closed and its connect never answered.
func TestSessionIsAnnouncedOnlyWhenItsRuntimeRuns(t *testing.T) {
	var c *Client
	var early []error
	c = buildLibraryTestClient(func(string, string, syscall.RawConn) error { // called while the runtime opens its sockets
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := c.OpenStream(ctx, "example.com", 80)
		early = append(early, err)
		return nil
	})
	c.sessionReady = true // the server's ACCEPT has been applied

	if err := c.startSessionRuntime(context.Background()); err != nil {
		t.Fatalf("startSessionRuntime: %v", err)
	}
	defer c.StopAsyncRuntime()
	if len(early) == 0 {
		t.Fatal("the socket hook was not called: this test has checked nothing")
	}
	for _, err := range early {
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("OpenStream during the start = %v, want ErrNoSession", err)
		}
	}
	if !c.SessionReady() {
		t.Fatal("the session is not announced after its runtime has started")
	}
	if s, ok := c.getStream(0); !ok || s == nil {
		t.Fatal("the session is announced without its control stream")
	}

	c.StopAsyncRuntime()
	if c.SessionReady() {
		t.Fatal("the session is still announced after its runtime has stopped")
	}
}

func TestSessionIsNotAnnouncedWhenItsRuntimeFails(t *testing.T) {
	refused := errors.New("no socket")
	c := buildLibraryTestClient(func(string, string, syscall.RawConn) error { return refused })
	c.sessionReady = true
	if err := c.startSessionRuntime(context.Background()); !errors.Is(err, refused) {
		t.Fatalf("startSessionRuntime = %v, want the error of the socket", err)
	}
	if c.SessionReady() {
		t.Fatal("a session without a runtime is announced")
	}
}

// A stream that is closed while its connect waits for the server's answer
// fails the connect at once.
func TestOpenStreamFailsWhenItsStreamIsClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close func(c *Client)
		want  error
	}{
		{"the streams are closed", (*Client).CloseAllStreams, errStreamClosed},
		{"the runtime stops", (*Client).StopAsyncRuntime, ErrNoSession},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := buildLibraryTestClient(nil)
			c.sessionReadyFlag.Store(true)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			failed := make(chan error, 1)
			go func() {
				_, err := c.OpenStream(ctx, "example.com", 80)
				failed <- err
			}()
			for c.ActiveStreams() == 0 && ctx.Err() == nil {
				runtime.Gosched()
			}
			tc.close(c)
			if err := <-failed; !errors.Is(err, tc.want) {
				t.Fatalf("OpenStream = %v, want %v", err, tc.want)
			}
		})
	}
}

// The session goes down after OpenStream has seen it and before its stream is
// there for CloseAllStreams to close.
func TestOpenStreamSeesTheSessionGoBeforeItsStreamIsThere(t *testing.T) {
	c := buildLibraryTestClient(nil)
	c.sessionReadyFlag.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c.streamsMu.Lock() // OpenStream stops at get_new_stream_id, past its first look at the flag
	failed := make(chan error, 1)
	go func() {
		_, err := c.OpenStream(ctx, "example.com", 80)
		failed <- err
	}()
	stacks := make([]byte, 1<<20)
	for !strings.Contains(string(stacks[:runtime.Stack(stacks, true)]), "get_new_stream_id") {
		if ctx.Err() != nil {
			c.streamsMu.Unlock()
			t.Fatal("OpenStream did not reach get_new_stream_id")
		}
		runtime.Gosched()
	}
	c.sessionReadyFlag.Store(false)
	c.streamsMu.Unlock()

	if err := <-failed; !errors.Is(err, ErrNoSession) {
		t.Fatalf("OpenStream = %v, want ErrNoSession", err)
	}
	if n := c.ActiveStreams(); n != 0 {
		t.Fatalf("%d streams are left", n)
	}
}

type closeHookConn struct {
	net.Conn
	onClose func()
}

func (c closeHookConn) Close() error {
	c.onClose()
	return c.Conn.Close()
}

func TestStopWithdrawsTheSessionBeforeItClosesStreams(t *testing.T) {
	c := buildLibraryTestClient(nil)
	c.sessionReadyFlag.Store(true)
	local, remote := net.Pipe()
	defer remote.Close()
	closed, announced := false, false
	c.new_stream(1, closeHookConn{local, func() {
		closed = true
		announced = announced || c.SessionReady()
	}}, nil)

	c.StopAsyncRuntime()
	if !closed {
		t.Fatal("the stream was not closed: this test has checked nothing")
	}
	if announced {
		t.Fatal("streams are closed while the session is still announced: one opened now is lost")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// The server refuses and the stream is closed before OpenStream looks: the
// reason of the refusal is what the caller gets. Both channels are ready then
// and select takes either, hence the repeats.
func TestOpenStreamKeepsAnAnswerThatCameWithTheClose(t *testing.T) {
	for range 40 {
		c := buildLibraryTestClient(nil)
		c.sessionReadyFlag.Store(true)
		answered := false
		c.log = logger.NewWithWriter("t", "INFO", writerFunc(func(line []byte) (int, error) {
			if strings.Contains(string(line), "New TCP CONNECT") { // logged between the registration and the wait
				s, ok := c.getStream(1)
				answered = ok && c.writeSocksConnectResult(1, SOCKS5_REPLY_CONNECTION_REFUSED) == nil
				if ok {
					s.finalizeAfterARQClose()
				}
			}
			return len(line), nil
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := c.OpenStream(ctx, "example.com", 80)
		cancel()
		if !answered {
			t.Fatal("the answer was not given: this test has checked nothing")
		}
		var refused *DialError
		if !errors.As(err, &refused) || refused.Reply != SOCKS5_REPLY_CONNECTION_REFUSED {
			t.Fatalf("OpenStream = %v, want the server's refusal", err)
		}
	}
}

// A target that answers and closes at once: its data and its close overtake
// the packet that says the connect succeeded.
func TestConnectAnswerAfterTheRemoteCloseIsNotLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := buildLibraryTestClient(nil)
		c.sessionReadyFlag.Store(true)
		runtimeCtx, stop := context.WithCancel(t.Context())
		c.asyncWG.Add(1)
		go c.asyncStreamCleanupWorker(runtimeCtx)
		defer c.asyncWG.Wait()
		defer stop()
		defer c.CloseAllStreams()

		type opened struct {
			conn net.Conn
			err  error
		}
		done := make(chan opened, 1)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		go func() {
			conn, err := c.OpenStream(ctx, "example.com", 80)
			done <- opened{conn, err}
		}()
		synctest.Wait()

		s, ok := c.getStream(1)
		if !ok {
			t.Fatal("no stream")
		}
		s.Stream.(*arq.ARQ).ReceiveData(0, []byte("ok"))
		packet := VpnProto.Packet{PacketType: Enums.PACKET_STREAM_CLOSE_READ, StreamID: 1, HasStreamID: true, SequenceNum: 1, HasSequenceNum: true}
		if err := c.HandleStreamPacket(packet); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1500 * time.Millisecond) // the bubble's clock: one pass of the cleanup worker
		if err := c.HandleSocksConnected(VpnProto.Packet{PacketType: Enums.PACKET_SOCKS5_CONNECTED, StreamID: 1, HasStreamID: true}); err != nil {
			t.Fatal(err)
		}

		got := <-done
		if got.err != nil {
			t.Fatalf("OpenStream = %v, want the connection", got.err)
		}
		_ = got.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		data, err := io.ReadAll(got.conn)
		if string(data) != "ok" || err != nil {
			t.Fatalf("read %q, %v; want the data and then its end", data, err)
		}
		_ = got.conn.Close()
	})
}
