package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/azimjohn/jprq/server/config"
	"github.com/azimjohn/jprq/server/customdomain"
	"github.com/azimjohn/jprq/server/events"
	"github.com/azimjohn/jprq/server/moderation"
	"github.com/azimjohn/jprq/server/musanna"
	"github.com/azimjohn/jprq/server/server"
	"github.com/azimjohn/jprq/server/tunnel"
)

const dateFormat = "2006/01/02 15:04:05"

// headerTimeout bounds how long a visitor's connection may take to send its
// first request. Browsers open spare connections and leave them idle for a while.
var headerTimeout = 30 * time.Second

// customDomains vets a --cname domain for its owner and returns it normalized.
type customDomains interface {
	Prepare(domain, ownerID string) (string, error)
}

type Jprq struct {
	config          config.Config
	eventServer     server.TCPServer
	publicServer    server.TCPServer
	publicServerTLS server.TCPServer
	authenticator   musanna.Authenticator
	moderation      moderation.Guard
	customDomains   customDomains
	mu              sync.RWMutex
	cnameMap        map[string]string
	tcpTunnels      map[uint16]tunnel.Tunnel
	httpTunnels     map[string]tunnel.Tunnel
	userTunnels     map[string]map[string]tunnel.Tunnel
}

func (j *Jprq) Init(conf config.Config, auth musanna.Authenticator, mod moderation.Guard) error {
	j.config = conf
	j.authenticator = auth
	j.moderation = mod
	j.cnameMap = make(map[string]string)
	j.tcpTunnels = make(map[uint16]tunnel.Tunnel)
	j.httpTunnels = make(map[string]tunnel.Tunnel)
	j.userTunnels = make(map[string]map[string]tunnel.Tunnel)

	if err := j.eventServer.Init(conf.EventServerPort, "jprq_event_server"); err != nil {
		return err
	}
	if err := j.publicServer.Init(conf.PublicServerPort, "jprq_public_server"); err != nil {
		return err
	}
	// FORK PATCH (musanna-soft): TLS port=0 bo'lsa, TLS server o'chiq
	// (ingress orqali terminate qilinadi).
	if conf.PublicServerTLSPort == 0 {
		j.customDomains = customdomain.New(conf.DomainName, "")
		return nil
	}
	cert, err := tls.LoadX509KeyPair(conf.TLSCertFile, conf.TLSKeyFile)
	if err != nil {
		return err
	}
	domains := customdomain.New(conf.DomainName, conf.CertCacheDir)
	j.customDomains = domains
	return j.publicServerTLS.InitTLS(conf.PublicServerTLSPort, "jprq_public_server_tls", domains.TLSConfig(cert))
}

func (j *Jprq) Start() {
	go j.eventServer.Start(j.serveEventConn)
	go j.publicServer.Start(j.servePublicConn)
	if j.config.PublicServerTLSPort != 0 {
		go j.publicServerTLS.Start(j.servePublicConn)
	}
}

func (j *Jprq) Stop() error {
	if err := j.eventServer.Stop(); err != nil {
		return err
	}
	if err := j.publicServer.Stop(); err != nil {
		return err
	}
	if j.config.PublicServerTLSPort != 0 {
		return j.publicServerTLS.Stop()
	}
	return nil
}

func (j *Jprq) servePublicConn(conn net.Conn) error {
	conn.SetReadDeadline(time.Now().Add(headerTimeout))
	host, buffer, err := parseHost(conn)
	// Nothing was asked, so nothing may be answered: a browser hands whatever is
	// waiting on a spare connection to the next request it sends there, and a 400
	// ended up being the "content" of a script or .wasm file.
	if err != nil && len(buffer) == 0 {
		return conn.Close()
	}
	if err != nil || host == "" {
		writeResponse(conn, 400, "Bad Request", "Bad Request")
		return nil
	}
	// FORK PATCH (musanna-soft): kubelet readinessProbe — `/healthz` chaqirig'i
	// Host'dan qat'iy nazar darrov 200 qaytaradi.
	if isHealthCheckRequest(buffer) {
		writeResponse(conn, 200, "OK", "ok")
		return nil
	}
	host = strings.ToLower(host)
	j.mu.RLock()
	if tunnelHost, ok := j.cnameMap[host]; ok && tunnelHost != "" {
		host = tunnelHost
	}
	j.mu.RUnlock()

	// FORK PATCH (musanna-soft): bazaviy domen → embedded website.
	if host == j.config.DomainName || host == "www."+j.config.DomainName {
		return j.proxyToWebsite(conn, buffer)
	}

	j.mu.RLock()
	t, found := j.httpTunnels[host]
	j.mu.RUnlock()
	if !found {
		writeResponse(conn, 404, "Not Found", fmt.Sprintf("tunnel not found. create one at https://%s/", j.config.DomainName))
		return fmt.Errorf("unknown host requested %s", host)
	}
	conn.SetReadDeadline(time.Time{})
	return t.PublicConnectionHandler(conn, buffer)
}

// proxyToWebsite — bazaviy domen so'rovini ichki website serverga uzatadi
// (TCP forward). Website server localhost:3300 da ishlaydi.
func (j *Jprq) proxyToWebsite(conn net.Conn, buffer []byte) error {
	defer conn.Close()
	port := os.Getenv("JPRQ_WEBSITE_PORT")
	if port == "" {
		port = "3300"
	}
	upstream, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 3*time.Second)
	if err != nil {
		writeResponse(conn, 502, "Bad Gateway", "website server unreachable")
		return err
	}
	defer upstream.Close()
	conn.SetReadDeadline(time.Time{})
	if _, err := upstream.Write(buffer); err != nil {
		return err
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, conn)
		_ = upstream.(*net.TCPConn).CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, upstream)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	return nil
}

// usageReference describes an opened tunnel for the platform's audit log: when,
// from which IP, and which address it took. It has to be unique per opening — the
// platform treats a repeated reference as a retry and does not count it. The
// custom domain goes last because it is the part that can be cut off.
func usageReference(at time.Time, conn net.Conn, req *events.TunnelRequested, hostname string) string {
	address := hostname
	if req.Protocol == events.TCP {
		address = fmt.Sprintf("port:%d", req.PublicPort) // 0: assigned later, see the tunnel-opened line
	}
	return strings.TrimSpace(fmt.Sprintf("%s %s %s %s %s",
		at.UTC().Format("2006-01-02T15:04:05.000000Z"), remoteIP(conn), req.Protocol, address, req.CanonName))
}

func remoteIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func (j *Jprq) serveEventConn(conn net.Conn) error {
	defer conn.Close()
	// Long-lived control channel — without TCP keepalive a stateful NAT
	// closes the conn after a few seconds of idleness, which the user sees
	// as `tunnel-closed` every 10–20 s.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	framed := events.NewFramedConn(conn)

	// Expect MsgTunnelRequested first.
	var first events.Message
	if err := framed.Recv(&first); err != nil {
		return err
	}
	req, err := events.DecodeTunnelRequested(&first)
	if err != nil {
		return err
	}

	if req.Protocol != events.HTTP && req.Protocol != events.TCP {
		return events.WriteError(framed, "invalid protocol %s", req.Protocol)
	}

	user, err := j.authenticator.Authenticate(req.AuthToken)
	if err != nil {
		return events.WriteError(framed, "authentication failed%s", "\n\tobtain auth token from https://console.musanna.uz/keys?app=jprq\n")
	}

	j.mu.Lock()
	if len(j.userTunnels[user.Login]) >= j.config.MaxTunnelsPerUser {
		j.mu.Unlock()
		return events.WriteError(framed, "tunnels limit reached for %s", user.Login)
	}
	j.mu.Unlock()

	if req.Subdomain == "" {
		req.Subdomain = user.Login
	}
	if err := validate(&req.Subdomain); err != nil {
		return events.WriteError(framed, "invalid subdomain %s: %s", req.Subdomain, err.Error())
	}
	if j.moderation.IsProfane(req.Subdomain) {
		return events.WriteError(framed, "subdomain not allowed: %s, choose another one", req.Subdomain)
	}
	// FORK PATCH (musanna-soft): custom domen egasi DNS orqali tekshiriladi va
	// sertifikat olinadi. Band-emasligini tekshirishdan OLDIN: bu bir daqiqagacha
	// cho'zilishi mumkin, tekshiruv bilan ro'yxatga yozish orasi esa qisqa qolsin.
	if req.Protocol == events.HTTP && req.CanonName != "" {
		domain, err := j.customDomains.Prepare(req.CanonName, user.ID)
		if err != nil {
			return events.WriteError(framed, "%s", err.Error())
		}
		req.CanonName = domain
	}
	hostname := fmt.Sprintf("%s.%s", req.Subdomain, j.config.DomainName)
	j.mu.Lock()
	if _, ok := j.httpTunnels[hostname]; ok {
		j.mu.Unlock()
		return events.WriteError(framed, "subdomain is busy: %s, try another one", req.Subdomain)
	}
	if _, ok := j.cnameMap[req.CanonName]; ok && req.CanonName != "" {
		j.mu.Unlock()
		return events.WriteError(framed, "cname is busy: %s, try another one", req.CanonName)
	}
	j.mu.Unlock()

	// Iste'mol AYNAN shu yerda yoziladi: hamma tekshiruv o'tgan, tunnel esa hali
	// ochilmagan. Oldinroq yozilsa band subdomen uchun ham hisob ketardi; keyinroq
	// yozilsa tarif chegarasi ishlamay qolardi — platforma 429 qaytarganda tunnelni
	// RAD ETISH kerak, yopish emas.
	//
	// Chaqiruv butunlay yo'q edi: funksiya yozilgan, lekin hech qayerdan
	// chaqirilmagan. Tunnel ochilar, console'dagi iste'mol esa nol bo'lib turardi va
	// tarif chegarasi umuman qo'llanmasdi.
	if err := j.authenticator.ReportUsage(req.AuthToken, usageReference(time.Now(), conn, req, hostname)); err != nil {
		return events.WriteError(framed, "%s", err.Error())
	}

	var t tunnel.Tunnel
	maxConsLimit := j.config.MaxConsPerTunnel

	switch req.Protocol {
	case events.HTTP:
		tn, err := tunnel.NewHTTP(hostname, framed, maxConsLimit)
		if err != nil {
			return events.WriteError(framed, "failed to create http tunnel: %s", err.Error())
		}
		j.mu.Lock()
		j.cnameMap[req.CanonName] = hostname
		j.httpTunnels[hostname] = tn
		j.mu.Unlock()
		defer func() {
			j.mu.Lock()
			delete(j.cnameMap, req.CanonName)
			delete(j.httpTunnels, hostname)
			j.mu.Unlock()
		}()
		t = tn
	case events.TCP:
		// Custom public port is only honoured inside the reserved range so
		// users can't squat on 22 / 80 / 443 / 4321 or anything outside what
		// the hostPort range exposes (33000-33099 by deploy config).
		requested := req.PublicPort
		if requested != 0 && (requested < 33000 || requested > 33009) {
			return events.WriteError(framed, "public port out of allowed range 33000-33009%s", "")
		}
		j.mu.Lock()
		if requested != 0 {
			if _, busy := j.tcpTunnels[requested]; busy {
				j.mu.Unlock()
				return events.WriteError(framed, "public port is busy, try another one%s", "")
			}
		}
		j.mu.Unlock()
		tn, err := tunnel.NewTCP(hostname, framed, maxConsLimit, requested)
		if err != nil {
			return events.WriteError(framed, "failed to create tcp tunnel: %s", err.Error())
		}
		j.mu.Lock()
		j.tcpTunnels[tn.PublicServerPort()] = tn
		j.mu.Unlock()
		defer func() {
			j.mu.Lock()
			delete(j.tcpTunnels, tn.PublicServerPort())
			j.mu.Unlock()
		}()
		t = tn
	}

	j.mu.Lock()
	if _, ok := j.userTunnels[user.ID]; !ok {
		j.userTunnels[user.ID] = make(map[string]tunnel.Tunnel)
	}
	tunnelId := fmt.Sprintf("%s:%d", t.Hostname(), t.PublicServerPort())
	j.userTunnels[user.ID][tunnelId] = t
	j.mu.Unlock()
	defer func() {
		j.mu.Lock()
		delete(j.userTunnels[user.ID], tunnelId)
		j.mu.Unlock()
	}()

	t.Open()
	defer t.Close()

	// The CLI prints this as the tunnel's address; on a custom domain that is the one
	// its owner is looking for.
	shown := t.Hostname()
	if req.Protocol == events.HTTP && req.CanonName != "" {
		shown = req.CanonName
	}
	if err := framed.SendControl(events.MsgTunnelOpened, &events.TunnelOpened{
		Hostname:     shown,
		Protocol:     t.Protocol(),
		PublicServer: t.PublicServerPort(),
	}); err != nil {
		return err
	}

	fmt.Printf("%s [tunnel-opened] %s: %s %s (%s from %s)\n", time.Now().Format(dateFormat), user.Login, tunnelId, req.CanonName, user.ID, remoteIP(conn))

	// App-level keepalive: in addition to SO_KEEPALIVE, push a Ping every
	// 10 s so even a NAT that ignores TCP keepalive packets still sees real
	// traffic and refuses to evict the conntrack entry.
	pingDone := make(chan struct{})
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-pingDone:
				return
			case <-t.C:
				if err := framed.Send(&events.Message{Type: events.MsgPing}); err != nil {
					return
				}
			}
		}
	}()
	defer close(pingDone)

	// Read multiplexed frames from CLI until the connection drops.
	for {
		var m events.Message
		if err := framed.Recv(&m); err != nil {
			break
		}
		switch m.Type {
		case events.MsgConnectionData:
			if err := t.DispatchData(m.StreamID, m.Payload); err != nil {
				// stream may have already closed — silently ignore
			}
		case events.MsgConnectionClose:
			t.DispatchClose(m.StreamID)
		case events.MsgPing:
			// no-op
		}
	}

	fmt.Printf("%s [tunnel-closed] %s: %s\n", time.Now().Format(dateFormat), user.Login, tunnelId)
	return nil
}
