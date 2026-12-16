package main

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/azimjohn/jprq/server/events"
)

type fakeDomains struct{ err error }

func (f fakeDomains) Prepare(string, string) (string, error) { return "app.example.com", f.err }

func openWithCname(t *testing.T, j *Jprq) *events.TunnelOpened {
	t.Helper()
	client, srv := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() { _ = j.serveEventConn(srv) }()

	framed := events.NewFramedConn(client)
	if err := framed.SendControl(events.MsgTunnelRequested, &events.TunnelRequested{
		Protocol: events.HTTP, Subdomain: "demo", CanonName: "APP.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	var reply events.Message
	if err := framed.Recv(&reply); err != nil {
		t.Fatal(err)
	}
	opened, err := events.DecodeTunnelOpened(&reply)
	if err != nil {
		t.Fatal(err)
	}
	return opened
}

func publicStatus(t *testing.T, j *Jprq, host string) int {
	t.Helper()
	client, srv := net.Pipe()
	defer client.Close()
	go func() { _ = j.servePublicConn(srv) }()
	if _, err := client.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		return 0 // no answer of our own: the request went into the tunnel
	}
	return resp.StatusCode
}

func TestCustomDomain_RoutesToTunnel(t *testing.T) {
	auth := &fakeAuth{}
	j := newTestJprq(auth)
	j.customDomains = fakeDomains{}
	opened := openWithCname(t, j)
	if opened.ErrorMessage != "" {
		t.Fatal(opened.ErrorMessage)
	}
	if opened.Hostname != "app.example.com" {
		t.Errorf("the CLI would show %q", opened.Hostname)
	}
	if got := publicStatus(t, j, "nobody.example.com"); got != 404 {
		t.Errorf("unknown host: want 404, got %d", got)
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	if j.cnameMap["app.example.com"] != "demo.test.local" {
		t.Errorf("cnameMap = %v", j.cnameMap)
	}
}

// A refused domain opens nothing and costs the owner nothing.
func TestCustomDomain_Refused(t *testing.T) {
	auth := &fakeAuth{}
	j := newTestJprq(auth)
	j.customDomains = fakeDomains{err: errors.New("not connected yet")}
	if opened := openWithCname(t, j); opened.ErrorMessage != "not connected yet" {
		t.Fatalf("got %q", opened.ErrorMessage)
	}
	if len(auth.reports) != 0 || len(j.httpTunnels) != 0 || len(j.cnameMap) != 0 {
		t.Errorf("usage=%v tunnels=%v cnames=%v", auth.reports, j.httpTunnels, j.cnameMap)
	}
}
