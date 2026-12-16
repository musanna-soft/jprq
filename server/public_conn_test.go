package main

import (
	"io"
	"net"
	"testing"
	"time"
)

func readAll(t *testing.T, send string) string {
	t.Helper()
	defer func(d time.Duration) { headerTimeout = d }(headerTimeout)
	headerTimeout = 50 * time.Millisecond

	client, srv := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() { defer close(done); _ = newTestJprq(&fakeAuth{}).servePublicConn(srv) }()
	if send != "" {
		if _, err := client.Write([]byte(send)); err != nil {
			t.Fatal(err)
		}
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("the connection should be closed: %v", err)
	}
	<-done
	return string(got)
}

// A browser's spare connection: a response nobody asked for would be taken as the
// answer to the next request sent on it.
func TestIdleConnectionIsClosedSilently(t *testing.T) {
	if got := readAll(t, ""); got != "" {
		t.Errorf("unsolicited response: %q", got)
	}
}

func TestRequestWithoutHostIsStillRefused(t *testing.T) {
	if got := readAll(t, "GET / HTTP/1.1\r\n\r\n"); len(got) < 12 || got[9:12] != "400" {
		t.Errorf("want 400, got %q", got)
	}
}
