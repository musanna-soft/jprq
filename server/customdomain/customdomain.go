// Package customdomain lets an HTTP tunnel answer on a domain its owner brings
// (`jprq http 3000 --cname app.example.com`).
//
// A domain is accepted only when its DNS says two things:
//
//   - _jprq.<domain> TXT <Token(owner)> — WHO may use it. Pointing a domain at
//     us is not proof of ownership: subdomains are first come, first served, so
//     without this anybody could take over a customer's domain the moment their
//     tunnel goes offline.
//   - <domain> CNAME/A → us — otherwise neither visitors nor Let's Encrypt
//     could reach the tunnel.
//
// The certificate is then issued over TLS-ALPN-01 on the public TLS port, so
// nothing but that port is involved.
//
// FORK PATCH (musanna-soft): upstream takes --cname on trust and has no
// certificate for it.
package customdomain

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/idna"
)

const (
	dnsTimeout   = 10 * time.Second
	issueTimeout = 60 * time.Second
)

type Manager struct {
	baseDomain string
	issuer     *autocert.Manager // nil → no certificates (TLS is off or no cache dir)
	issuing    sync.Map          // domains Prepare is issuing for right now

	lookupTXT  func(ctx context.Context, name string) ([]string, error)
	lookupHost func(ctx context.Context, host string) ([]string, error)
}

// New returns a Manager for tunnels served under baseDomain. Certificates are
// kept in cacheDir; when it is empty custom domains still work, but HTTPS
// visitors get the base domain's certificate.
func New(baseDomain, cacheDir string) *Manager {
	m := &Manager{
		baseDomain: baseDomain,
		lookupTXT:  lookupTXT,
		lookupHost: net.DefaultResolver.LookupHost,
	}
	if cacheDir != "" {
		m.issuer = &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Cache:  autocert.DirCache(cacheDir),
			// Only Prepare may order a certificate. A visitor's handshake must
			// not: anyone can send any SNI and burn the Let's Encrypt limits.
			HostPolicy: func(_ context.Context, host string) error {
				if _, ok := m.issuing.Load(host); !ok {
					return fmt.Errorf("no certificate for %s", host)
				}
				return nil
			},
		}
	}
	return m
}

// Token is the TXT value that ties a domain to a key owner. It is a hash so the
// owner's platform id is not published in public DNS.
func Token(ownerID string) string {
	sum := sha256.Sum256([]byte("jprq-domain:" + ownerID))
	return hex.EncodeToString(sum[:16])
}

// Prepare checks that ownerID may serve domain and makes sure it has a
// certificate. It returns the normalized domain. Errors are shown to the CLI
// user; the CLI prints them as a format string, so they must not contain '%'.
func (m *Manager) Prepare(domain, ownerID string) (string, error) {
	domain, err := m.normalize(domain)
	if err != nil {
		return "", err
	}
	if err := m.verify(domain, ownerID); err != nil {
		return "", err
	}
	if err := m.issue(domain); err != nil {
		log.Printf("[custom-domain] %s: %s\n", domain, err)
		return "", fmt.Errorf("could not get an HTTPS certificate for %s, try again in a few minutes", domain)
	}
	return domain, nil
}

func (m *Manager) normalize(domain string) (string, error) {
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if err != nil || !strings.Contains(ascii, ".") || net.ParseIP(ascii) != nil {
		return "", errors.New("invalid custom domain, expected something like app.example.com")
	}
	// Our own names are handed out as subdomains. Accepting them here would let
	// a tunnel take over the website or somebody else's subdomain.
	if m.isOurs(ascii) {
		return "", fmt.Errorf("%s is not a custom domain, use -s to pick a subdomain", ascii)
	}
	return ascii, nil
}

func (m *Manager) isOurs(host string) bool {
	return host == m.baseDomain || strings.HasSuffix(host, "."+m.baseDomain)
}

func (m *Manager) verify(domain, ownerID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()

	ours, err := m.lookupHost(ctx, m.baseDomain)
	if err != nil {
		log.Printf("[custom-domain] lookup %s: %s\n", m.baseDomain, err)
		return errors.New("could not check the custom domain, try again in a few minutes")
	}

	// TXT first: looking the domain up before its records exist would make
	// resolvers remember the miss.
	token := Token(ownerID)
	txt, _ := m.lookupTXT(ctx, "_jprq."+domain)
	if slices.Contains(txt, token) {
		addrs, _ := m.lookupHost(ctx, domain)
		if slices.ContainsFunc(addrs, func(a string) bool { return slices.Contains(ours, a) }) {
			return nil
		}
	}
	return fmt.Errorf("%s is not connected yet. Add both DNS records, then run the command again:\n\n"+
		"\t_jprq.%s\tTXT\t%s\n"+
		"\t%s\tCNAME\t%s   (or A %s)\n\n"+
		"On Cloudflare set the second one to \"DNS only\".\n",
		domain, domain, token, domain, m.baseDomain, ours[0])
}

// issue orders a certificate unless a valid one is cached already.
func (m *Manager) issue(domain string) error {
	if m.issuer == nil {
		return nil
	}
	m.issuing.Store(domain, true)
	done := make(chan error, 1)
	go func() {
		defer m.issuing.Delete(domain)
		_, err := m.issuer.GetCertificate(ecdsaHello(domain))
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(issueTimeout):
		return errors.New("certificate is taking too long")
	}
}

// TLSConfig serves base to our own names and the issued certificates to custom
// domains.
func (m *Manager) TLSConfig(base tls.Certificate) *tls.Config {
	if m.issuer == nil {
		return &tls.Config{Certificates: []tls.Certificate{base}}
	}
	challenge := &tls.Config{
		GetCertificate: m.issuer.GetCertificate,
		NextProtos:     []string{acme.ALPNProto},
	}
	return &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Equal(hello.SupportedProtos, []string{acme.ALPNProto}) {
				return challenge, nil
			}
			return nil, nil
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := strings.ToLower(hello.ServerName)
			if host == "" || m.isOurs(host) {
				return &base, nil
			}
			cert, err := m.issuer.GetCertificate(ecdsaHello(host))
			if err != nil {
				return &base, nil
			}
			return cert, nil
		},
	}
}

// ecdsaHello asks autocert for the ECDSA certificate regardless of the visitor.
// Left to itself it keeps a second, RSA one for clients it takes for legacy —
// TLS 1.3-only ones included — and Prepare never orders that.
func ecdsaHello(domain string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:   domain,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
}

// lookupTXT asks the zone's own name servers. Users typically run the command,
// see which records are missing, add them and run it again — a recursive
// resolver would keep answering "no such record" from its cache for up to hours.
func lookupTXT(ctx context.Context, name string) ([]string, error) {
	server, err := nameServer(ctx, net.DefaultResolver, name)
	if err != nil {
		return nil, err
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
	}
	return resolver.LookupTXT(ctx, name+".")
}

type zoneResolver interface {
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// nameServer finds a name server of the zone that holds name. A name that is a
// CNAME is never a zone of its own, yet asking for its NS follows the alias — and
// the domain we are checking is normally a CNAME to us, so the answer would be
// OUR zone's servers, which know nothing about the customer's records.
func nameServer(ctx context.Context, r zoneResolver, name string) (string, error) {
	for zone := name; strings.Contains(zone, "."); _, zone, _ = strings.Cut(zone, ".") {
		servers, err := r.LookupNS(ctx, zone+".")
		if err != nil || len(servers) == 0 {
			continue
		}
		if target, err := r.LookupCNAME(ctx, zone+"."); err == nil && !strings.EqualFold(target, zone+".") {
			continue
		}
		return servers[0].Host, nil
	}
	return "", fmt.Errorf("no name servers for %s", name)
}
