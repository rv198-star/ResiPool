package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type LaneConfig struct {
	LaneID       string `json:"lane_id"`
	CredFile     string `json:"cred_file"`
	ControlProxy string `json:"control_proxy"`
}

type Config struct {
	Listen       string       `json:"listen"`
	UrnetBin     string       `json:"urnet_bin"`
	ApiBase      string       `json:"api_base"`
	PortMin      int          `json:"port_min"`
	PortMax      int          `json:"port_max"`
	Lanes        []LaneConfig `json:"lanes"`
	StartTimeout int          `json:"start_timeout_secs"`
}

type LaneState struct {
	cfg        LaneConfig
	apiKey     string
	httpClient *http.Client
}

type ManagedClient struct {
	clientID   string
	providerID string
	apiKey     string
	laneID     string
	socksPort  int
	httpPort   int
	authToken  string
	cmd        *exec.Cmd
	listener   net.Listener
	createdAt  time.Time
	done       chan struct{}
	closeOnce  sync.Once
}

type Manager struct {
	cfg      Config
	mu       sync.Mutex
	lanes    map[string]*LaneState // by apiKey
	clients  map[string]*ManagedClient
	usedPort map[int]bool
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newHTTPClient(proxyURL string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		MaxIdleConns:        64,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func extractBearer(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (m *Manager) getClientForKey(apiKey string) *http.Client {
	if ls, ok := m.lanes[apiKey]; ok {
		return ls.httpClient
	}
	return newHTTPClient("", 30*time.Second)
}

func (m *Manager) getLaneID(apiKey string) string {
	if ls, ok := m.lanes[apiKey]; ok {
		return ls.cfg.LaneID
	}
	return "unknown"
}

func (m *Manager) allocPortPairLocked() (int, int, error) {
	p1, p2 := 0, 0
	for p := m.cfg.PortMin; p <= m.cfg.PortMax; p++ {
		if !m.usedPort[p] {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err == nil {
				_ = ln.Close()
				if p1 == 0 {
					p1 = p
				} else {
					p2 = p
					break
				}
			}
		}
	}
	if p1 == 0 || p2 == 0 {
		return 0, 0, errors.New("no free local ports available")
	}
	m.usedPort[p1] = true
	m.usedPort[p2] = true
	return p1, p2, nil
}

func (m *Manager) freePortsLocked(p1, p2 int) {
	delete(m.usedPort, p1)
	delete(m.usedPort, p2)
}

func (m *Manager) cleanupRemoteClient(apiKey, clientID string) {
	if clientID == "" {
		return
	}
	body, _ := json.Marshal(map[string]string{"client_id": clientID})
	req, err := http.NewRequest("POST", strings.TrimRight(m.cfg.ApiBase, "/")+"/network/remove-client", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.getClientForKey(apiKey).Do(req)
	if err != nil {
		log.Printf("warn: remote remove-client failed id=%s err=%v", clientID, err)
		return
	}
	_ = resp.Body.Close()
}

func (m *Manager) cleanupStaleSocksClientsOnBoot() {
	for _, ls := range m.lanes {
		req, err := http.NewRequest("GET", strings.TrimRight(m.cfg.ApiBase, "/")+"/network/clients", nil)
		if err != nil {
			continue
		}
		req.Header.Set("Authorization", "Bearer "+ls.apiKey)
		resp, err := ls.httpClient.Do(req)
		if err != nil {
			log.Printf("warn: boot /network/clients failed lane=%s err=%v", ls.cfg.LaneID, err)
			continue
		}
		var out struct {
			Clients []struct {
				ClientID   string `json:"client_id"`
				DeviceSpec string `json:"device_spec"`
			} `json:"clients"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if err != nil {
			continue
		}
		for _, c := range out.Clients {
			if c.DeviceSpec == "socks5" {
				log.Printf("boot cleanup: removing stale socks5 client lane=%s id=%s", ls.cfg.LaneID, c.ClientID)
				m.cleanupRemoteClient(ls.apiKey, c.ClientID)
			}
		}
	}
}

func dialSocks5(socksAddr, targetHost string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", socksAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(conn, rep); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 greeting rejected: %v", rep)
	}
	var req []byte
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(targetHost) > 255 {
			_ = conn.Close()
			return nil, errors.New("domain too long")
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, targetPort)
	req = append(req, pb...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed rep=%d", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skip = int(l[0]) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unknown atyp=%d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func checkProxyAuth(headerVal, expectedToken string) bool {
	if len(headerVal) < 6 || !strings.EqualFold(headerVal[:6], "Basic ") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(headerVal[6:]))
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) < 1 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(parts[0]), []byte(expectedToken)) == 1
}

func serveHTTPConnect(ln net.Listener, socksAddr, authToken string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
			br := bufio.NewReader(c)
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[0] != "CONNECT" {
				_, _ = c.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
				return
			}
			target := fields[1]
			var authHdr string
			for {
				h, err := br.ReadString('\n')
				if err != nil {
					return
				}
				h = strings.TrimRight(h, "\r\n")
				if h == "" {
					break
				}
				if idx := strings.IndexByte(h, ':'); idx > 0 {
					k := strings.TrimSpace(h[:idx])
					v := strings.TrimSpace(h[idx+1:])
					if strings.EqualFold(k, "Proxy-Authorization") {
						authHdr = v
					}
				}
			}
			if !checkProxyAuth(authHdr, authToken) {
				_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"urnet\"\r\n\r\n"))
				return
			}
			host, portStr, err := net.SplitHostPort(target)
			if err != nil {
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				return
			}
			var port uint16
			_, err = fmt.Sscanf(portStr, "%d", &port)
			if err != nil || port == 0 {
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				return
			}
			up, err := dialSocks5(socksAddr, host, port, 20*time.Second)
			if err != nil {
				_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
				return
			}
			defer up.Close()
			_ = c.SetReadDeadline(time.Time{})
			if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
				return
			}
			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(up, br)
				if tc, ok := up.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(c, up)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				done <- struct{}{}
			}()
			<-done
		}(conn)
	}
}

func (m *Manager) stopManaged(mc *ManagedClient, remoteCleanup bool) {
	mc.closeOnce.Do(func() {
		if mc.listener != nil {
			_ = mc.listener.Close()
		}
		if mc.cmd != nil && mc.cmd.Process != nil {
			_ = mc.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-mc.done:
			case <-time.After(3 * time.Second):
				_ = mc.cmd.Process.Kill()
				<-mc.done
			}
		}
		m.mu.Lock()
		if cur, ok := m.clients[mc.clientID]; ok && cur == mc {
			delete(m.clients, mc.clientID)
		}
		m.freePortsLocked(mc.socksPort, mc.httpPort)
		m.mu.Unlock()
		if remoteCleanup {
			go m.cleanupRemoteClient(mc.apiKey, mc.clientID)
		}
	})
}

func (m *Manager) handleListProxies(w http.ResponseWriter, r *http.Request) {
	apiKey := extractBearer(r)
	m.mu.Lock()
	items := make([]map[string]string, 0)
	for _, mc := range m.clients {
		if apiKey == "" || mc.apiKey == apiKey {
			items = append(items, map[string]string{"client_id": mc.clientID})
		}
	}
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"clients": items})
}

func (m *Manager) handleAuthClient(w http.ResponseWriter, r *http.Request) {
	apiKey := extractBearer(r)
	if apiKey == "" {
		http.Error(w, `{"error":"missing bearer token"}`, http.StatusUnauthorized)
		return
	}
	var req struct {
		ProxyConfig struct {
			InitialDeviceState struct {
				Location struct {
					ConnectLocationID struct {
						ClientID string `json:"client_id"`
					} `json:"connect_location_id"`
				} `json:"location"`
			} `json:"initial_device_state"`
		} `json:"proxy_config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	providerID := strings.TrimSpace(req.ProxyConfig.InitialDeviceState.Location.ConnectLocationID.ClientID)
	if providerID == "" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "missing provider client_id"})
		return
	}

	m.mu.Lock()
	socksPort, httpPort, err := m.allocPortPairLocked()
	m.mu.Unlock()
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	socksAddr := fmt.Sprintf("127.0.0.1:%d", socksPort)
	httpAddr := fmt.Sprintf("127.0.0.1:%d", httpPort)
	authToken := randomHex(16)
	laneID := m.getLaneID(apiKey)

	cmd := exec.Command(m.cfg.UrnetBin)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=/root",
		"JWT=" + apiKey,
		"PROVIDER_ID=" + providerID,
		"ADDR=" + socksAddr,
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		m.mu.Lock()
		m.freePortsLocked(socksPort, httpPort)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		m.mu.Lock()
		m.freePortsLocked(socksPort, httpPort)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	done := make(chan struct{})
	clientIDCh := make(chan string, 1)
	readyCh := make(chan bool, 1)
	errLogCh := make(chan string, 1)

	go func() {
		defer close(done)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 512*1024)
		var lastErr string
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "my clientID:") {
				id := strings.TrimSpace(strings.TrimPrefix(line, "my clientID:"))
				select {
				case clientIDCh <- id:
				default:
				}
			} else if strings.Contains(line, "socks5 server is listening") {
				select {
				case readyCh <- true:
				default:
				}
			} else if strings.Contains(line, "failed") || strings.Contains(line, "error") || strings.Contains(line, "no match") {
				lastErr = line
			}
		}
		_ = cmd.Wait()
		if lastErr != "" {
			select {
			case errLogCh <- lastErr:
			default:
			}
		}
	}()

	timeout := time.Duration(m.cfg.StartTimeout) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	deadline := time.After(timeout)
	var clientID string
	var ready bool
waitLoop:
	for clientID == "" || !ready {
		select {
		case id := <-clientIDCh:
			clientID = id
		case <-readyCh:
			ready = true
		case <-done:
			break waitLoop
		case <-deadline:
			break waitLoop
		}
	}

	if clientID == "" || !ready {
		_ = cmd.Process.Kill()
		<-done
		m.mu.Lock()
		m.freePortsLocked(socksPort, httpPort)
		m.mu.Unlock()
		if clientID != "" {
			go m.cleanupRemoteClient(apiKey, clientID)
		}
		msg := "urnet-socks failed to become ready"
		select {
		case el := <-errLogCh:
			msg = msg + ": " + el
		default:
		}
		log.Printf("auth-client failed lane=%s provider=%s err=%s", laneID, providerID, msg)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
		return
	}

	ln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		_ = cmd.Process.Kill()
		<-done
		m.mu.Lock()
		m.freePortsLocked(socksPort, httpPort)
		m.mu.Unlock()
		go m.cleanupRemoteClient(apiKey, clientID)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	mc := &ManagedClient{
		clientID:   clientID,
		providerID: providerID,
		apiKey:     apiKey,
		laneID:     laneID,
		socksPort:  socksPort,
		httpPort:   httpPort,
		authToken:  authToken,
		cmd:        cmd,
		listener:   ln,
		createdAt:  time.Now(),
		done:       done,
	}
	m.mu.Lock()
	m.clients[clientID] = mc
	m.mu.Unlock()

	go serveHTTPConnect(ln, socksAddr, authToken)
	go func() {
		<-done
		m.stopManaged(mc, true)
	}()

	log.Printf("started urnet-socks lane=%s client=%s provider=%s socks=%s http=%s", laneID, clientID, providerID, socksAddr, httpAddr)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"client_id": clientID,
		"proxy_config_result": map[string]any{
			"auth_token":       authToken,
			"proxy_host":       "127.0.0.1",
			"http_proxy_port":  httpPort,
			"https_proxy_port": 0,
		},
	})
}

func (m *Manager) handleRemoveClient(w http.ResponseWriter, r *http.Request) {
	apiKey := extractBearer(r)
	var req struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.ClientID == "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
		return
	}
	m.mu.Lock()
	mc := m.clients[req.ClientID]
	m.mu.Unlock()
	if mc != nil {
		log.Printf("removing urnet-socks lane=%s client=%s provider=%s", mc.laneID, mc.clientID, mc.providerID)
		m.stopManaged(mc, true)
	} else if apiKey != "" {
		go m.cleanupRemoteClient(apiKey, req.ClientID)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func (m *Manager) handleProxyUpstream(w http.ResponseWriter, r *http.Request) {
	apiKey := extractBearer(r)
	target := strings.TrimRight(m.cfg.ApiBase, "/") + r.URL.RequestURI()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	resp, err := m.getClientForKey(apiKey).Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (m *Manager) handleHealthz(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	items := make([]map[string]any, 0, len(m.clients))
	for _, mc := range m.clients {
		items = append(items, map[string]any{
			"lane_id":     mc.laneID,
			"client_id":   mc.clientID,
			"provider_id": mc.providerID,
			"socks_port":  mc.socksPort,
			"http_port":   mc.httpPort,
			"uptime_secs": int(time.Since(mc.createdAt).Seconds()),
		})
	}
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":             true,
		"active_clients": len(items),
		"clients":        items,
	})
}

func main() {
	cfgPath := "/opt/urnet-manager/config.json"
	if len(os.Args) > 1 {
		cfgPath = os.Args[1]
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:18090"
	}
	if cfg.ApiBase == "" {
		cfg.ApiBase = "https://api.bringyour.com"
	}
	if cfg.PortMin == 0 {
		cfg.PortMin = 19001
	}
	if cfg.PortMax == 0 {
		cfg.PortMax = 19099
	}

	m := &Manager{
		cfg:      cfg,
		lanes:    make(map[string]*LaneState),
		clients:  make(map[string]*ManagedClient),
		usedPort: make(map[int]bool),
	}
	for _, lc := range cfg.Lanes {
		cb, err := os.ReadFile(lc.CredFile)
		if err != nil {
			log.Fatalf("read cred %s: %v", lc.CredFile, err)
		}
		var cred struct {
			APIKey string `json:"api_key"`
		}
		if err := json.Unmarshal(cb, &cred); err != nil || cred.APIKey == "" {
			log.Fatalf("invalid cred %s", lc.CredFile)
		}
		m.lanes[cred.APIKey] = &LaneState{
			cfg:        lc,
			apiKey:     cred.APIKey,
			httpClient: newHTTPClient(lc.ControlProxy, 35*time.Second),
		}
	}

	m.cleanupStaleSocksClientsOnBoot()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", m.handleHealthz)
	mux.HandleFunc("/network/proxies", m.handleListProxies)
	mux.HandleFunc("/network/auth-client", m.handleAuthClient)
	mux.HandleFunc("/network/remove-client", m.handleRemoveClient)
	mux.HandleFunc("/", m.handleProxyUpstream)

	srv := &http.Server{Addr: cfg.Listen, Handler: mux}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down urnet-manager...")
		m.mu.Lock()
		all := make([]*ManagedClient, 0, len(m.clients))
		for _, mc := range m.clients {
			all = append(all, mc)
		}
		m.mu.Unlock()
		for _, mc := range all {
			m.stopManaged(mc, true)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("urnet-manager listening on %s (%d lanes, ports %d-%d)", cfg.Listen, len(m.lanes), cfg.PortMin, cfg.PortMax)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("listen: %v", err)
	}
}
