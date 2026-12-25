package client

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"testing"
	"time"

	"masterdnsvpn-go/internal/config"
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
		_, err := c.OpenStream(context.Background(), "example.com", 80)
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
