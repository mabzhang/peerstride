package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	iface         = "zxwg0"
	statsInterval = 10 * time.Second
	saveInterval  = 30 * time.Second
	onlineWindow  = 180 * time.Second
	historySize   = 61
	peerLimit     = 1024
	maxBody       = 4096
)

var (
	idPattern   = regexp.MustCompile(`^[a-f0-9]{24}$`)
	hostPattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

type settings struct {
	Endpoint  string `json:"endpoint"`
	Port      int    `json:"port"`
	Pool      string `json:"pool"`
	DNS       string `json:"dns"`
	MTU       int    `json:"mtu"`
	ServerKey string `json:"server_key"`
	prefix    netip.Prefix
}

func readSettings(path string) (settings, error) {
	var c settings
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, errors.New("invalid settings JSON")
	}
	pool, err := netip.ParsePrefix(c.Pool)
	dns, dnsErr := netip.ParseAddr(c.DNS)
	if err != nil || !pool.Addr().Is4() || !pool.Addr().IsPrivate() || pool != pool.Masked() || pool.Bits() < 16 || pool.Bits() > 28 ||
		dnsErr != nil || !dns.Is4() || dns.IsUnspecified() || dns.IsMulticast() || c.Port < 1 || c.Port > 65535 ||
		c.MTU < 1280 || c.MTU > 1420 || !validKey(c.ServerKey) || !validHost(c.Endpoint) {
		return c, errors.New("invalid VPN endpoint, pool, DNS, MTU, port or server key")
	}
	c.prefix = pool
	return c, nil
}

func validHost(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !hostPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func validKey(s string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	return len(s) == 44 && err == nil && len(raw) == 32 && base64.StdEncoding.EncodeToString(raw) == s && [32]byte(raw) != [32]byte{}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}

func generatePeerKeys() (string, string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] = (b[31] & 127) | 64
	key, err := ecdh.X25519().NewPrivateKey(b[:])
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func cleanName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 48 {
		return "", errors.New("设备名称需要 1–48 个字符")
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", errors.New("设备名称包含不可见控制字符")
		}
	}
	return s, nil
}

func (c settings) endpoint() string { return net.JoinHostPort(c.Endpoint, strconv.Itoa(c.Port)) }

type exportBundle struct {
	Link     string `json:"link"`
	Config   string `json:"config"`
	Filename string `json:"filename"`
}

func (c settings) export(p *device, private string) exportBundle {
	addr := p.IP + "/32"
	q := url.Values{
		"publickey": {c.ServerKey}, "address": {addr}, "ip": {addr},
		"dns": {c.DNS}, "mtu": {strconv.Itoa(c.MTU)}, "keepalive": {"25"},
		"allowedips": {"0.0.0.0/0"},
	}
	fragment := strings.ReplaceAll(url.QueryEscape(p.Name), "+", "%20")
	link := "wireguard://" + url.QueryEscape(private) + "@" + c.endpoint() + "?" + q.Encode() + "#" + fragment
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\nMTU = %d\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
		private, addr, c.DNS, c.MTU, c.ServerKey, c.endpoint())
	return exportBundle{Link: link, Config: conf, Filename: "zx-" + p.ID[:10] + ".conf"}
}
