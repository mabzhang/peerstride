package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type device struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	IP      string `json:"ip"`
	Public  string `json:"public"`
	Sealed  []byte `json:"sealed"`
	Created int64  `json:"created"`
	Revoked int64  `json:"revoked"`
	Down    uint64 `json:"down"`
	Up      uint64 `json:"up"`
	LastTX  uint64 `json:"last_tx"`
	LastRX  uint64 `json:"last_rx"`
}

type diskState struct {
	Version    int      `json:"version"`
	Generation string   `json:"generation"`
	Devices    []device `json:"devices"`
}

type deviceView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Created   int64  `json:"created"`
	State     string `json:"state"`
	Handshake int64  `json:"handshake"`
	Down      uint64 `json:"down"`
	Up        uint64 `json:"up"`
}

type point struct {
	Time int64    `json:"time"`
	Down *float64 `json:"down"`
	Up   *float64 `json:"up"`
}

type overview struct {
	Endpoint     string       `json:"endpoint"`
	MTU          int          `json:"mtu"`
	Interface    string       `json:"interface"`
	OnlineWindow int64        `json:"online_window"`
	Online       *int         `json:"online"`
	Enabled      int          `json:"enabled"`
	Sampled      int64        `json:"sampled"`
	Status       string       `json:"status"`
	StorageOK    bool         `json:"storage_ok"`
	Down         uint64       `json:"down"`
	Up           uint64       `json:"up"`
	PeerLimit    int          `json:"peer_limit"`
	Host         hostStats    `json:"host"`
	History      []point      `json:"history"`
	Devices      []deviceView `json:"devices"`
}

type overviewSnapshot struct {
	value        overview
	sampled      time.Time
	renderedAt   time.Time
	nextChangeAt int64
}

type worker struct {
	mu                                 sync.Mutex
	snapshot                           atomic.Pointer[overviewSnapshot]
	config                             settings
	path                               string
	box                                cipher.AEAD
	kernel                             kernel
	state                              diskState
	raw                                map[string]rawStats
	history                            []point
	host                               hostStats
	cpu                                cpuTick
	rateAt                             time.Time
	rateDown, rateUp                   uint64
	tunnelOK, syncOK, storageOK, dirty bool
	sampled, lastSave                  time.Time
}

func newWorker(c settings, path string, master []byte, k kernel) (*worker, error) {
	if len(master) != 32 {
		return nil, errors.New("invalid storage credential")
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	w := &worker{config: c, path: path, box: box, kernel: k, storageOK: true, state: diskState{Version: 1}}
	if b, err := os.ReadFile(path); err == nil {
		if len(b) > 2<<20 || json.Unmarshal(b, &w.state) != nil || w.validate() != nil {
			return nil, errors.New("device database is invalid or storage credential does not match")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	w.publish(time.Now())
	return w, nil
}

func (w *worker) capacity() int { return min(peerLimit, (1<<(32-w.config.prefix.Bits()))-3) }

func (w *worker) validate() error {
	if w.state.Version != 1 || len(w.state.Devices) > w.capacity() {
		return errors.New("invalid state version or size")
	}
	ids, addresses, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range w.state.Devices {
		ip, err := netip.ParseAddr(p.IP)
		name, nErr := cleanName(p.Name)
		if err != nil || !w.config.prefix.Contains(ip) || ip == w.config.prefix.Addr() || ip == w.config.prefix.Addr().Next() ||
			!w.config.prefix.Contains(ip.Next()) || !idPattern.MatchString(p.ID) || !validKey(p.Public) || nErr != nil ||
			name != p.Name || p.Public == w.config.ServerKey || ids[p.ID] || addresses[p.IP] || keys[p.Public] ||
			p.Created <= 0 || (p.Revoked != 0 && (p.Revoked < p.Created || len(p.Sealed) != 0)) {
			return errors.New("invalid peer record")
		}
		if p.Revoked == 0 {
			raw, err := w.box.Open(nil, nil, p.Sealed, []byte(p.ID))
			if err != nil {
				return err
			}
			key, err := ecdh.X25519().NewPrivateKey(raw)
			clear(raw)
			if err != nil || base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()) != p.Public {
				return errors.New("stored key pair mismatch")
			}
		}
		ids[p.ID], addresses[p.IP], keys[p.Public] = true, true, true
	}
	return nil
}

// An error before rename leaves the previous snapshot intact. A directory sync
// failure after rename is reported separately because the replacement is visible.
func writeState(path string, s diskState) (durable bool, err error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return false, err
	}
	defer dir.Close()
	tmp, err := os.CreateTemp(dir.Name(), ".state-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	if err := json.NewEncoder(tmp).Encode(s); err != nil {
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	return dir.Sync() == nil, nil
}

func (w *worker) save(s diskState, now time.Time) error {
	durable, err := writeState(w.path, s)
	wasOK := w.storageOK
	w.storageOK = err == nil && durable
	if wasOK && !w.storageOK {
		log.Print("device database write or sync failed")
	}
	if err != nil {
		return err
	}
	w.state, w.lastSave, w.dirty = s, now, !durable
	return nil
}

func counterDelta(current, previous uint64) uint64 {
	if current < previous {
		return current
	}
	return current - previous
}

func (w *worker) refresh(now time.Time) {
	generation, raw, err := w.kernel.read()
	if err != nil {
		if w.tunnelOK {
			log.Print("WireGuard sample unavailable")
		}
		w.tunnelOK, w.syncOK, w.raw = false, false, nil
		return
	}
	w.tunnelOK, w.syncOK, w.sampled = true, true, now
	if w.state.Generation != generation {
		for i := range w.state.Devices {
			w.state.Devices[i].LastRX, w.state.Devices[i].LastTX = 0, 0
		}
		w.state.Generation, w.dirty = generation, true
	}
	desired := make(map[string]bool, len(w.state.Devices))
	var additions []kernelPeer
	var removals []string
	for i := range w.state.Devices {
		p := &w.state.Devices[i]
		r, exists := raw[p.Public]
		if r.RX != p.LastRX || r.TX != p.LastTX {
			p.Up += counterDelta(r.RX, p.LastRX)
			p.Down += counterDelta(r.TX, p.LastTX)
			p.LastRX, p.LastTX = r.RX, r.TX
			w.dirty = true
		}
		if p.Revoked != 0 {
			continue
		}
		desired[p.Public] = true
		if !exists {
			additions = append(additions, kernelPeer{p.Public, p.IP})
		}
	}
	for key := range raw {
		if !desired[key] {
			removals = append(removals, key)
		}
	}
	if err := w.kernel.apply(additions, removals); err != nil {
		w.syncOK = false
	} else {
		for _, key := range removals {
			delete(raw, key)
		}
		for _, p := range additions {
			raw[p.key] = rawStats{}
		}
	}
	w.raw = raw
}

func (w *worker) totals() (down, up uint64) {
	for _, p := range w.state.Devices {
		down += p.Down
		up += p.Up
	}
	return down, up
}

func (w *worker) tick(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.refresh(now)
	w.host = readHost(filepath.Dir(w.path), &w.cpu)
	p := point{Time: now.Unix()}
	down, up := w.totals()
	if w.tunnelOK {
		if elapsed := now.Sub(w.rateAt).Seconds(); !w.rateAt.IsZero() && elapsed > 0 {
			d, u := float64(down-w.rateDown)*8/elapsed, float64(up-w.rateUp)*8/elapsed
			p.Down, p.Up = &d, &u
		}
		w.rateAt, w.rateDown, w.rateUp = now, down, up
	} else {
		w.rateAt = time.Time{}
	}
	if len(w.history) == historySize {
		copy(w.history, w.history[1:])
		w.history = w.history[:historySize-1]
	}
	w.history = append(w.history, p)
	if w.dirty && now.Sub(w.lastSave) >= saveInterval {
		_ = w.save(w.state, now)
	}
	w.publish(now)
}

func (w *worker) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.state.Devices) == 0 {
		return
	}
	now := time.Now()
	w.refresh(now)
	if w.dirty {
		_ = w.save(w.state, now)
	}
}

func (w *worker) data(now time.Time) overview {
	snapshot := w.snapshot.Load()
	v := snapshot.value
	if v.Online == nil {
		return v
	}
	// A stalled sampler must never leave a healthy dashboard frozen in time.
	if now.Sub(snapshot.sampled) >= 3*statsInterval {
		v.Online, v.Status = nil, "unavailable"
		v.Devices = append([]deviceView{}, v.Devices...)
		for i := range v.Devices {
			d := &v.Devices[i]
			d.Handshake = 0
			if d.State == "revoked" || d.State == "revoking" {
				d.State = "revoking"
			} else {
				d.State = "pending"
			}
		}
		return v
	}
	if now.Unix() < snapshot.renderedAt.Unix() ||
		(snapshot.nextChangeAt != 0 && now.Unix() >= snapshot.nextChangeAt) {
		count := 0
		v.Devices = append([]deviceView{}, v.Devices...)
		for i := range v.Devices {
			d := &v.Devices[i]
			if d.State == "online" || d.State == "inactive" {
				d.State, _ = handshakeState(d.Handshake, now.Unix(), v.OnlineWindow)
			}
			if d.State == "online" {
				count++
			}
		}
		v.Online = &count
	}
	return v
}

// handshakeState returns the display state and when the same sample can next
// change its classification, in whole Unix seconds.
func handshakeState(handshake, now, window int64) (string, int64) {
	switch {
	case handshake <= 0 || now > handshake+window:
		return "inactive", 0
	case now < handshake-5:
		return "inactive", handshake - 5
	default:
		return "online", handshake + window + 1
	}
}

// publish runs under the write lock once the worker has started. The view owns
// its slices and stays immutable after publication.
func (w *worker) publish(now time.Time) {
	v := overview{
		Endpoint: w.config.endpoint(), MTU: w.config.MTU, Interface: iface, OnlineWindow: int64(onlineWindow.Seconds()),
		Status: "unavailable", StorageOK: w.storageOK, PeerLimit: w.capacity(), Host: w.host,
		History: append([]point{}, w.history...), Devices: make([]deviceView, 0, len(w.state.Devices)),
	}
	v.Down, v.Up = w.totals()
	if !w.sampled.IsZero() {
		v.Sampled = w.sampled.Unix()
	}
	fresh := w.tunnelOK && now.Sub(w.sampled) < 3*statsInterval
	if fresh {
		n := 0
		v.Online, v.Status = &n, "ready"
		if !w.syncOK {
			v.Status = "pending"
		}
	}
	var nextChangeAt int64
	for i := len(w.state.Devices) - 1; i >= 0; i-- {
		p := &w.state.Devices[i]
		r, exists := w.raw[p.Public]
		d := deviceView{ID: p.ID, Name: p.Name, IP: p.IP, Created: p.Created, State: "pending", Down: p.Down, Up: p.Up}
		if p.Revoked != 0 {
			d.State = "revoked"
			if !fresh || exists {
				d.State = "revoking"
			}
		} else {
			v.Enabled++
			if fresh && exists {
				d.Handshake = r.Handshake
				var transition int64
				d.State, transition = handshakeState(r.Handshake, now.Unix(), v.OnlineWindow)
				if transition != 0 && (nextChangeAt == 0 || transition < nextChangeAt) {
					nextChangeAt = transition
				}
				if d.State == "online" {
					(*v.Online)++
				}
			}
		}
		v.Devices = append(v.Devices, d)
	}
	w.snapshot.Store(&overviewSnapshot{v, w.sampled, now, nextChangeAt})
}

func (w *worker) create(name, id string) (string, int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	name, err := cleanName(name)
	if err != nil {
		return "", 400, err
	}
	if !idPattern.MatchString(id) {
		return "", 400, errors.New("新建设备请求标识无效")
	}
	for _, p := range w.state.Devices {
		if p.ID != id {
			continue
		}
		if p.Name == name && p.Revoked == 0 {
			return id, 200, nil
		}
		return "", 409, errors.New("新建请求已使用，请重新打开新增链接")
	}
	if len(w.state.Devices) >= w.capacity() {
		return "", 409, errors.New("已达到设备记录容量")
	}
	private, public, err := generatePeerKeys()
	if err != nil {
		return "", 500, err
	}
	ip := w.config.prefix.Addr().Next().Next()
	used := make(map[string]bool, len(w.state.Devices))
	for _, p := range w.state.Devices {
		used[p.IP] = true
	}
	for used[ip.String()] {
		ip = ip.Next()
	}
	secret, err := base64.StdEncoding.DecodeString(private)
	if err != nil {
		return "", 500, err
	}
	sealed := w.box.Seal(nil, nil, secret, []byte(id))
	clear(secret)
	now := time.Now()
	defer w.publish(now)
	s := w.state
	s.Devices = append(append([]device{}, s.Devices...), device{ID: id, Name: name, IP: ip.String(), Public: public, Sealed: sealed, Created: now.Unix()})
	if err := w.save(s, now); err != nil {
		return "", 503, errors.New("设备未保存，请检查服务端存储")
	}
	w.refresh(now)
	log.Printf("device created id=%s", id)
	return id, 201, nil
}

func (w *worker) revoke(id string) (bool, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i, p := range w.state.Devices {
		if p.ID != id {
			continue
		}
		now := time.Now()
		defer w.publish(now)
		w.refresh(now)
		if p.Revoked == 0 {
			s := w.state
			s.Devices = append([]device{}, s.Devices...)
			s.Devices[i].Revoked, s.Devices[i].Sealed = max(now.Unix(), p.Created), nil
			if err := w.save(s, now); err != nil {
				return true, false, err
			}
			w.refresh(now)
			log.Printf("device revoked id=%s", id)
		}
		_, exists := w.raw[p.Public]
		return true, w.tunnelOK && !exists, nil
	}
	return false, false, nil
}

func (w *worker) export(id string) (exportBundle, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, p := range w.state.Devices {
		if p.ID != id || p.Revoked != 0 {
			continue
		}
		b, err := w.box.Open(nil, nil, p.Sealed, []byte(id))
		if err != nil {
			return exportBundle{}, true, err
		}
		defer clear(b)
		return w.config.export(&p, base64.StdEncoding.EncodeToString(b)), true, nil
	}
	return exportBundle{}, false, nil
}

func (w *worker) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/overview", func(rw http.ResponseWriter, r *http.Request) { writeJSON(rw, 200, w.data(time.Now())) })
	m.HandleFunc("POST /api/devices", func(rw http.ResponseWriter, r *http.Request) {
		var req struct {
			Name      string `json:"name"`
			RequestID string `json:"request_id"`
		}
		if !readRequest(rw, r, &req) {
			return
		}
		id, code, err := w.create(req.Name, req.RequestID)
		if err != nil {
			if code >= 500 {
				apiError(rw, code, "创建失败，请查看服务状态")
			} else {
				apiError(rw, code, err.Error())
			}
			return
		}
		writeJSON(rw, code, map[string]string{"id": id})
	})
	m.HandleFunc("POST /api/devices/{id}/revoke", func(rw http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !idPattern.MatchString(id) {
			apiError(rw, 404, "设备不存在")
			return
		}
		found, done, err := w.revoke(id)
		if err != nil {
			apiError(rw, 503, "撤销未保存，请检查服务端存储")
			return
		}
		if !found {
			apiError(rw, 404, "设备不存在")
			return
		}
		writeJSON(rw, 200, map[string]bool{"applied": done})
	})
	m.HandleFunc("POST /api/devices/{id}/export", func(rw http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !idPattern.MatchString(id) {
			apiError(rw, 404, "配置不可导出")
			return
		}
		b, found, err := w.export(id)
		if err != nil {
			apiError(rw, 503, "导出失败，请查看服务状态")
			return
		}
		if !found {
			apiError(rw, 404, "配置不可导出")
			return
		}
		writeJSON(rw, 200, b)
	})
	return m
}
