package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type rawStats struct {
	RX        uint64
	TX        uint64
	Handshake int64
}

type kernel interface {
	read() (string, map[string]rawStats, error)
	apply([]kernelPeer, []string) error
}

type linuxKernel struct{ path string }

func (k linuxKernel) wg(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, k.path, args...).Output()
	if err != nil {
		return nil, errors.New("WireGuard command failed")
	}
	return out, nil
}

func interfaceGeneration() (string, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	index, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "ifindex"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(boot)) + "/" + strings.TrimSpace(string(index)), nil
}

func (k linuxKernel) read() (string, map[string]rawStats, error) {
	gen, err := interfaceGeneration()
	if err != nil {
		return "", nil, err
	}
	transfer, err := k.wg("show", iface, "transfer")
	if err != nil {
		return "", nil, err
	}
	handshakes, err := k.wg("show", iface, "latest-handshakes")
	if err != nil {
		return "", nil, err
	}
	after, err := interfaceGeneration()
	if err != nil || after != gen {
		return "", nil, errors.New("interface changed during sample")
	}
	records, err := parseWireStats(string(transfer), string(handshakes))
	return gen, records, err
}

type kernelPeer struct{ key, ip string }

func (k linuxKernel) apply(additions []kernelPeer, removals []string) error {
	if len(additions)+len(removals) == 0 {
		return nil
	}
	args := []string{"set", iface}
	for _, key := range removals {
		args = append(args, "peer", key, "remove")
	}
	for _, p := range additions {
		args = append(args, "peer", p.key, "allowed-ips", p.ip+"/32")
	}
	_, err := k.wg(args...)
	return err
}

func parseWireStats(transfer, handshakes string) (map[string]rawStats, error) {
	stats := make(map[string]rawStats)
	for _, line := range strings.Split(strings.TrimSpace(transfer), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 || !validKey(f[0]) {
			return nil, errors.New("invalid transfer record")
		}
		rx, e1 := strconv.ParseUint(f[1], 10, 64)
		tx, e2 := strconv.ParseUint(f[2], 10, 64)
		if e1 != nil || e2 != nil {
			return nil, errors.New("invalid transfer counters")
		}
		if _, exists := stats[f[0]]; exists {
			return nil, errors.New("duplicate transfer record")
		}
		stats[f[0]] = rawStats{RX: rx, TX: tx}
	}
	seen := make(map[string]bool, len(stats))
	for _, line := range strings.Split(strings.TrimSpace(handshakes), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, errors.New("invalid handshake record")
		}
		s, ok := stats[f[0]]
		stamp, err := strconv.ParseInt(f[1], 10, 64)
		if !ok || seen[f[0]] || err != nil || stamp < 0 {
			return nil, errors.New("invalid handshake time")
		}
		seen[f[0]] = true
		s.Handshake = stamp
		stats[f[0]] = s
	}
	if len(seen) != len(stats) {
		return nil, errors.New("peer list changed during sample")
	}
	return stats, nil
}

type hostStats struct {
	CPU       *float64 `json:"cpu"`
	MemTotal  uint64   `json:"memory_total"`
	MemUsed   uint64   `json:"memory_used"`
	DiskTotal uint64   `json:"disk_total"`
	DiskUsed  uint64   `json:"disk_used"`
	Load      string   `json:"load"`
	Uptime    int64    `json:"uptime"`
}

type cpuTick struct{ total, idle uint64 }

func readHost(path string, previous *cpuTick) hostStats {
	var h hostStats
	if p, err := os.ReadFile("/proc/stat"); err == nil {
		f := strings.Fields(strings.SplitN(string(p), "\n", 2)[0])
		if len(f) >= 9 && f[0] == "cpu" {
			var current cpuTick
			valid := true
			for i := 1; i <= 8; i++ {
				n, err := strconv.ParseUint(f[i], 10, 64)
				if err != nil {
					valid = false
					break
				}
				current.total += n
				if i == 4 || i == 5 {
					current.idle += n
				}
			}
			if valid {
				deltaTotal := current.total - previous.total
				deltaIdle := current.idle - previous.idle
				if previous.total > 0 && current.total > previous.total && current.idle >= previous.idle && deltaIdle <= deltaTotal {
					c := 100 * (1 - float64(deltaIdle)/float64(deltaTotal))
					h.CPU = &c
				}
				*previous = current
			}
		}
	}
	if file, err := os.Open("/proc/meminfo"); err == nil {
		defer file.Close()
		var available uint64
		var hasAvailable bool
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			f := strings.Fields(scanner.Text())
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "MemTotal:":
				h.MemTotal, _ = strconv.ParseUint(f[1], 10, 64)
				h.MemTotal *= 1024
			case "MemAvailable:":
				n, err := strconv.ParseUint(f[1], 10, 64)
				if err == nil {
					available, hasAvailable = n*1024, true
				}
			}
		}
		if hasAvailable && available <= h.MemTotal {
			h.MemUsed = h.MemTotal - available
		} else {
			h.MemTotal = 0
		}
	}
	if p, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(p))
		if len(f) >= 3 {
			h.Load = strings.Join(f[:3], " / ")
		}
	}
	if p, err := os.ReadFile("/proc/uptime"); err == nil {
		var uptime float64
		if _, err := fmt.Sscan(string(p), &uptime); err == nil {
			h.Uptime = int64(uptime)
		}
	}
	var disk syscall.Statfs_t
	if syscall.Statfs(path, &disk) == nil && disk.Blocks >= disk.Bfree {
		h.DiskTotal = uint64(disk.Bsize) * disk.Blocks
		h.DiskUsed = uint64(disk.Bsize) * (disk.Blocks - disk.Bfree)
	}
	return h
}
