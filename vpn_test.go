package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeWire struct {
	generation              string
	peers                   map[string]rawStats
	unavailable, applyError bool
}

func (f *fakeWire) read() (string, map[string]rawStats, error) {
	if f.unavailable {
		return "", nil, errors.New("test interface unavailable")
	}
	copy := make(map[string]rawStats, len(f.peers))
	for k, v := range f.peers {
		copy[k] = v
	}
	return f.generation, copy, nil
}

func (f *fakeWire) apply(add []kernelPeer, remove []string) error {
	if f.applyError && len(add)+len(remove) > 0 {
		return errors.New("test netlink failure")
	}
	for _, k := range remove {
		delete(f.peers, k)
	}
	for _, p := range add {
		f.peers[p.key] = rawStats{}
	}
	return nil
}

type blockedWire struct {
	fakeWire
	entered, resume chan struct{}
}

func (f *blockedWire) read() (string, map[string]rawStats, error) {
	if f.entered != nil {
		close(f.entered)
		<-f.resume
	}
	return f.fakeWire.read()
}

func TestOverviewDuringBlockedSample(t *testing.T) {
	f := &blockedWire{fakeWire: fakeWire{generation: "test", peers: make(map[string]rawStats)}}
	c := settings{Endpoint: "vpn.example.net", Port: 51820, MTU: 1420, prefix: netip.MustParsePrefix("10.2.0.0/24")}
	w, err := newWorker(c, filepath.Join(t.TempDir(), "devices.json"), make([]byte, 32), f)
	if err != nil {
		t.Fatal(err)
	}
	_, status, err := w.create("phone", "010203040506070809abcdef")
	if err != nil || status != 201 {
		t.Fatalf("create failed: %d %v", status, err)
	}
	now := time.Now()
	key := w.state.Devices[0].Public
	f.peers[key] = rawStats{RX: 12, TX: 25, Handshake: now.Unix() - 178}
	w.tick(now)

	f.entered, f.resume = make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.tick(now.Add(statsInterval))
	}()
	<-f.entered
	defer func() { close(f.resume); <-done }()
	readDone := make(chan overview, 1)
	go func() { readDone <- w.data(now) }()
	select {
	case view := <-readDone:
		if view.Online == nil || *view.Online != 1 || view.Up != 12 || view.Down != 25 {
			t.Fatalf("transient view lost last sample: %+v", view)
		}
	case <-time.After(time.Second):
		t.Fatal("overview blocked behind kernel sampler")
	}
	if view := w.data(now.Add(4 * time.Second)); view.Online == nil || *view.Online != 0 || view.Devices[0].State != "inactive" {
		t.Fatalf("handshake window did not expire: %+v", view)
	}
	if view := w.data(now.Add(3 * statsInterval)); view.Online != nil || view.Status != "unavailable" || view.Devices[0].State != "pending" {
		t.Fatalf("stale snapshot looked healthy: %+v", view)
	}
	if view := w.data(now); view.Devices[0].State != "online" {
		t.Fatal("derived stale views modified the published snapshot")
	}
}

func TestCountersExportRetryAndRevocation(t *testing.T) {
	_, server, _ := generatePeerKeys()
	c := settings{Endpoint: "2001:db8::5", Port: 51820, DNS: "1.1.1.1", MTU: 1420, ServerKey: server, prefix: netip.MustParsePrefix("10.2.0.0/24")}
	path := filepath.Join(t.TempDir(), "devices.json")
	master := []byte("0123456789abcdef0123456789abcdef")
	f := &fakeWire{generation: "one", peers: make(map[string]rawStats)}
	w, err := newWorker(c, path, master, f)
	if err != nil {
		t.Fatal(err)
	}
	id, code, err := w.create("测试 #设备", "010203040506070809abcdef")
	if err != nil || code != 201 {
		t.Fatalf("create failed: %d %v", code, err)
	}
	if _, code, err := w.create("测试 #设备", id); err != nil || code != 200 || len(w.state.Devices) != 1 {
		t.Fatal("mutation retry duplicated device")
	}

	b, found, err := w.export(id)
	if err != nil || !found {
		t.Fatal("export failed")
	}
	link, err := url.Parse(b.Link)
	if err != nil || link.Host != "[2001:db8::5]:51820" || link.Scheme != "wireguard" ||
		link.Query().Get("publickey") != server || link.Query().Get("address") != "10.2.0.2/32" ||
		link.Fragment != "测试 #设备" || !validKey(link.User.Username()) {
		t.Fatal("invalid export URI")
	}
	if !strings.Contains(b.Config, "PrivateKey = "+link.User.Username()) {
		t.Fatal("exports disagree")
	}
	onDisk, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(onDisk), link.User.Username()) {
		t.Fatal("plaintext secret in state")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("incorrect file mode")
	}
	if _, err := newWorker(c, path, make([]byte, 32), f); err == nil {
		t.Fatal("wrong key should reject state")
	}
	key := w.state.Devices[0].Public

	now := time.Now().Add(time.Minute)
	f.peers[key] = rawStats{RX: 500, TX: 100, Handshake: now.Unix() - 15}
	w.tick(now)
	w, err = newWorker(c, path, master, f)
	if err != nil {
		t.Fatal(err)
	}
	w.tick(now.Add(time.Second))
	d := w.data(now.Add(time.Second))
	if d.Up != 500 || d.Down != 100 || d.Online == nil || *d.Online != 1 {
		t.Fatal("reused counter baseline is incorrect")
	}

	f.generation = "two"
	f.peers[key] = rawStats{RX: 700, TX: 400, Handshake: now.Unix() + 1}
	w.tick(now.Add(2 * time.Second))
	d = w.data(now.Add(2 * time.Second))
	if d.Up != 1200 || d.Down != 500 {
		t.Fatal("interface recreation dropped traffic")
	}
	f.unavailable = true
	w.tick(now.Add(3 * time.Second))
	if v := w.data(now.Add(3 * time.Second)); v.Online != nil || v.Status != "unavailable" {
		t.Fatal("unavailable state appears online")
	}
	f.unavailable, f.applyError = false, true
	if found, done, err := w.revoke(id); !found || done || err != nil {
		t.Fatal("revoke must persist and report pending")
	}
	if _, found, _ := w.export(id); found {
		t.Fatal("revoked key still exportable")
	}
	if v := w.data(time.Now()); v.Status != "pending" || v.Devices[0].State != "revoking" {
		t.Fatal("pending state hidden")
	}
	f.applyError = false
	w.tick(time.Now())
	if len(f.peers) != 0 || w.data(time.Now()).Devices[0].State != "revoked" {
		t.Fatal("reconciliation did not remove revoked peer")
	}
}

func TestWireStatsMalformed(t *testing.T) {
	_, pub, _ := generatePeerKeys()
	x, err := parseWireStats(pub+"\t100\t500\n", pub+"\t1234\n")
	if err != nil || x[pub] != (rawStats{RX: 100, TX: 500, Handshake: 1234}) {
		t.Fatal("wrong counters")
	}
	for _, h := range []string{"", pub + "\t-1\n", pub + "\t1\n" + pub + "\t1\n"} {
		if _, err := parseWireStats(pub+"\t1\t2\n", h); err == nil {
			t.Fatal("malformed snapshot accepted")
		}
	}
}

func TestPanelAuthorization(t *testing.T) {
	const origin = "http://127.0.0.1:18888"
	p := newPanel(origin, filepath.Join(t.TempDir(), "unused.sock"), sha256.Sum256([]byte("only-for-test")))
	h := p.handler()
	request := func(method, target, from, body, session string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Origin", from)
		r.Header.Set("Content-Type", "application/json")
		if session != "" {
			r.Header.Set("Authorization", "Bearer "+session)
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		return out
	}
	if request("GET", origin+"/api/overview", "", "", "").Code != http.StatusUnauthorized {
		t.Fatal("overview unauthorized")
	}
	if request("GET", "http://evil.example/", "", "", "").Code != http.StatusForbidden {
		t.Fatal("Host accepted")
	}
	if request("POST", origin+"/api/login", "https://evil.example", `{"token":"only-for-test"}`, "").Code != http.StatusForbidden {
		t.Fatal("cross-origin login accepted")
	}
	if request("POST", origin+"/api/login", origin, `{"token":"only-for-test"}{}`, "").Code != http.StatusBadRequest {
		t.Fatal("trailing JSON accepted")
	}

	ok := request("POST", origin+"/api/login", origin, `{"token":"only-for-test"}`, "")
	var result map[string]string
	if ok.Code != 200 || json.Unmarshal(ok.Body.Bytes(), &result) != nil || len(result["session"]) != 64 ||
		ok.Header().Get("Cache-Control") != "no-store" || ok.Header().Get("Set-Cookie") != "" {
		t.Fatal("login response invalid")
	}
	s := result["session"]
	if request("POST", origin+"/api/logout", "https://evil.example", "{}", s).Code != http.StatusForbidden {
		t.Fatal("cross-origin mutation accepted")
	}
	if request("GET", origin+"/api/overview", "", "", s).Code != http.StatusServiceUnavailable {
		t.Fatal("valid login did not reach worker")
	}
	if request("POST", origin+"/api/logout", origin, "{}", s).Code != 200 || request("GET", origin+"/api/overview", "", "", s).Code != 401 {
		t.Fatal("logout session remained usable")
	}
	for i := 0; i < 6; i++ {
		if request("POST", origin+"/api/login", origin, `{"token":"wrong"}`, "").Code != 401 {
			t.Fatal("unexpected throttling")
		}
	}
	if request("POST", origin+"/api/login", origin, `{"token":"wrong"}`, "").Code != 429 {
		t.Fatal("throttling missing")
	}
}

func TestLoginThrottlingByTrustedSource(t *testing.T) {
	const origin = "http://127.0.0.1:18888"
	p := newPanel(origin, filepath.Join(t.TempDir(), "unused.sock"), sha256.Sum256([]byte("only-for-test")))
	h := p.handler()
	login := func(peer, reported, token string) int {
		r := httptest.NewRequest("POST", origin+"/api/login", strings.NewReader(`{"token":"`+token+`"}`))
		r.RemoteAddr = peer
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Peerstride-Client", reported)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		return out.Code
	}
	for i := 0; i < 6; i++ {
		if login("127.0.0.1:45000", "198.51.100.5", "wrong") != 401 {
			t.Fatal("unexpected throttling")
		}
	}
	if login("127.0.0.1:45000", "198.51.100.5", "only-for-test") != 429 ||
		login("127.0.0.1:45000", "198.51.100.6", "only-for-test") != 200 {
		t.Fatal("one failed source blocked a different admin")
	}
	for i := 0; i < 6; i++ {
		if login("198.51.100.9:45000", "198.51.100.6", "wrong") != 401 {
			t.Fatal("unexpected throttling")
		}
	}
	if login("198.51.100.9:45000", "198.51.100.7", "only-for-test") != 429 {
		t.Fatal("untrusted header evaded throttling")
	}
}
