package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

//go:embed ui/index.html ui/app.js ui/style.css
var assets embed.FS

const (
	sessionLife = 8 * time.Hour
	maxSessions = 32
	loginWindow = time.Minute
	maxSources  = 4096
)

type loginAttempt struct {
	failures int
	until    time.Time
}

type panel struct {
	origin   string
	hash     [32]byte
	client   *http.Client
	mu       sync.Mutex
	sessions map[string]time.Time
	attempts map[netip.Addr]loginAttempt
	sweepAt  time.Time
}

func newPanel(origin, socket string, hash [32]byte) *panel {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	httpTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		MaxConnsPerHost: 8, MaxIdleConnsPerHost: 4, IdleConnTimeout: 40 * time.Second,
	}
	client := &http.Client{Transport: httpTransport, Timeout: 12 * time.Second}
	return &panel{
		origin: origin, hash: hash, client: client, sessions: make(map[string]time.Time),
		attempts: make(map[netip.Addr]loginAttempt),
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func apiError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func newDecoder(w http.ResponseWriter, r *http.Request) (*json.Decoder, bool) {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		apiError(w, 415, "需要 JSON 请求")
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d, true
}

func readRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	d, ok := newDecoder(w, r)
	if !ok {
		return false
	}
	if err := d.Decode(target); err != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		apiError(w, 400, "请求内容无效")
		return false
	}
	return true
}

func sessionID(r *http.Request) string {
	id, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(id) != 64 {
		return ""
	}
	return id
}

func (p *panel) authorized(r *http.Request) bool {
	id := sessionID(r)
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.sessions[id])
}

func loginSource(r *http.Request) netip.Addr {
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	addr := peer.Addr().Unmap()
	// A local reverse proxy must overwrite this header at its public edge.
	if addr.IsLoopback() {
		if source, err := netip.ParseAddr(r.Header.Get("X-Peerstride-Client")); err == nil && source.Zone() == "" {
			addr = source.Unmap()
		}
	}
	if addr.Is6() {
		return netip.PrefixFrom(addr.WithZone(""), 64).Masked().Addr()
	}
	return addr
}

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if !readRequest(w, r, &req) {
		return
	}
	now := time.Now()
	source := loginSource(r)
	p.mu.Lock()
	defer p.mu.Unlock()
	if !now.Before(p.sweepAt) {
		for addr, a := range p.attempts {
			if !now.Before(a.until) {
				delete(p.attempts, addr)
			}
		}
		p.sweepAt = now.Add(loginWindow)
	}
	attempt := p.attempts[source]
	if !now.Before(attempt.until) {
		attempt = loginAttempt{until: now.Add(loginWindow)}
	}
	if attempt.failures >= 6 {
		w.Header().Set("Retry-After", "60")
		apiError(w, 429, "登录尝试过多，请一分钟后重试")
		return
	}
	got := sha256.Sum256([]byte(req.Token))
	if subtle.ConstantTimeCompare(got[:], p.hash[:]) != 1 {
		if _, known := p.attempts[source]; !known && len(p.attempts) >= maxSources {
			for addr := range p.attempts {
				delete(p.attempts, addr)
				break
			}
		}
		attempt.failures++
		p.attempts[source] = attempt
		apiError(w, 401, "管理令牌错误")
		return
	}
	for id, expiry := range p.sessions {
		if !now.Before(expiry) {
			delete(p.sessions, id)
		}
	}
	delete(p.sessions, sessionID(r))
	if len(p.sessions) >= maxSessions {
		apiError(w, 429, "会话数已满，请在其他浏览器退出")
		return
	}
	id, err := randomHex(32)
	if err != nil {
		apiError(w, 503, "暂时无法登录")
		return
	}
	delete(p.attempts, source)
	p.sessions[id] = now.Add(sessionLife)
	writeJSON(w, 200, map[string]string{"session": id})
}

func (p *panel) logout(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	delete(p.sessions, sessionID(r))
	p.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"authenticated": false})
}

func (p *panel) forward(w http.ResponseWriter, r *http.Request, path string) {
	var body []byte
	if r.Method == http.MethodPost {
		var d json.RawMessage
		if !readRequest(w, r, &d) {
			return
		}
		body = d
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://worker"+path, bytes.NewReader(body))
	if err != nil {
		apiError(w, 500, "请求无效")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		apiError(w, 503, "设备服务暂不可用")
		return
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if err != nil || len(data) > 2<<20 || !json.Valid(data) {
		apiError(w, 503, "设备服务返回异常")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(data)
}

func (p *panel) handler() http.Handler {
	m := http.NewServeMux()
	for path, name := range map[string]string{"/": "index.html", "/style.css": "style.css", "/app.js": "app.js"} {
		b, err := assets.ReadFile("ui/" + name)
		if err != nil {
			panic(err)
		}
		kind := map[string]string{"/": "text/html", "/style.css": "text/css", "/app.js": "application/javascript"}[path]
		pattern := "GET " + path
		if path == "/" {
			pattern = "GET /{$}"
		}
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind+"; charset=utf-8")
			_, _ = w.Write(b)
		})
	}
	m.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]bool{"authenticated": p.authorized(r)})
	})
	m.HandleFunc("POST /api/login", p.login)
	m.HandleFunc("POST /api/logout", p.logout)
	m.HandleFunc("GET /api/overview", func(w http.ResponseWriter, r *http.Request) { p.forward(w, r, "/api/overview") })
	m.HandleFunc("POST /api/devices", func(w http.ResponseWriter, r *http.Request) { p.forward(w, r, "/api/devices") })
	for _, action := range []string{"export", "revoke"} {
		m.HandleFunc("POST /api/devices/{id}/"+action, func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			if !idPattern.MatchString(id) {
				apiError(w, 404, "设备不存在")
				return
			}
			p.forward(w, r, "/api/devices/"+id+"/"+action)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if r.Host != strings.TrimPrefix(p.origin, "http://") {
			apiError(w, 403, "请使用本地管理地址")
			return
		}
		if len(r.URL.RawQuery) != 0 {
			apiError(w, 400, "请求参数无效")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != p.origin {
			apiError(w, 403, "请求来源无效")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/login" && r.URL.Path != "/api/session" && !p.authorized(r) {
			apiError(w, 401, "会话已结束，请登录")
			return
		}
		m.ServeHTTP(w, r)
	})
}
