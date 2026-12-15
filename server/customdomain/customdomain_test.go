package customdomain

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
)

const owner = "User:1"

// newTestManager resolves from a fixed table: "TXT name" and "A name" keys.
func newTestManager(records map[string]string) *Manager {
	lookup := func(kind string) func(context.Context, string) ([]string, error) {
		return func(_ context.Context, name string) ([]string, error) {
			if v, ok := records[kind+" "+name]; ok {
				return []string{v}, nil
			}
			return nil, errors.New("no such host")
		}
	}
	m := New("tulki.uz", "")
	m.lookupTXT = lookup("TXT")
	m.lookupHost = lookup("A")
	return m
}

func TestPrepare(t *testing.T) {
	m := newTestManager(map[string]string{
		"A tulki.uz":                "1.1.1.1",
		"TXT _jprq.app.example.com": Token(owner),
		"A app.example.com":         "1.1.1.1",
		// TXT is right, but the domain points elsewhere.
		"TXT _jprq.away.example.com": Token(owner),
		"A away.example.com":         "9.9.9.9",
		// Points at us, but nobody proved they own it.
		"A victim.example.com": "1.1.1.1",
	})

	for _, in := range []string{"app.example.com", "APP.example.com", " app.example.com. "} {
		got, err := m.Prepare(in, owner)
		if err != nil || got != "app.example.com" {
			t.Errorf("Prepare(%q) = %q, %v", in, got, err)
		}
	}

	refused := []struct{ domain, owner, reason string }{
		{"app.example.com", "User:2", "not connected"}, // somebody else's domain
		{"victim.example.com", owner, "not connected"},
		{"away.example.com", owner, "not connected"},
		{"tulki.uz", owner, "not a custom domain"}, // the website itself
		{"TULKI.uz.", owner, "not a custom domain"},
		{"www.tulki.uz", owner, "not a custom domain"},
		{"birov.tulki.uz", owner, "not a custom domain"}, // somebody's subdomain
		{"localhost", owner, "invalid"},
		{"10.0.0.1", owner, "invalid"},
		{"https://example.com", owner, "invalid"},
		{"example.com:8080", owner, "invalid"},
		{"a%sb.com", owner, "invalid"},
	}
	for _, c := range refused {
		_, err := m.Prepare(c.domain, c.owner)
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("Prepare(%q, %s): want %q, got %v", c.domain, c.owner, c.reason, err)
		}
		if err != nil && strings.Contains(err.Error(), "%") {
			t.Errorf("error is printed as a format string by the CLI: %q", err)
		}
	}
}

// The refusal is the only place a user learns which records to add.
func TestPrepare_ErrorListsRecords(t *testing.T) {
	m := newTestManager(map[string]string{"A tulki.uz": "1.1.1.1"})
	_, err := m.Prepare("app.example.com", owner)
	for _, want := range []string{"_jprq.app.example.com", Token(owner), "tulki.uz", "1.1.1.1"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
}

// A visitor's handshake must never order a certificate, whatever SNI it sends.
func TestTLSConfig_UnknownNameGetsBaseCertificate(t *testing.T) {
	m := New("tulki.uz", t.TempDir())
	base := tls.Certificate{Certificate: [][]byte{{1}}}
	conf := m.TLSConfig(base)
	for _, sni := range []string{"", "tulki.uz", "x.tulki.uz", "random.example.com"} {
		cert, err := conf.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
		if err != nil || len(cert.Certificate) == 0 || cert.Certificate[0][0] != 1 {
			t.Errorf("SNI %q: got %v, %v", sni, cert, err)
		}
	}
}
