package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func credential(name string, encodedLen int) ([]byte, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return nil, errors.New("systemd credentials directory missing")
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	v := strings.TrimSpace(string(b))
	if len(v) != encodedLen {
		return nil, errors.New("invalid credential size")
	}
	return hex.DecodeString(v)
}

func start(ctx context.Context, l net.Listener, h http.Handler) error {
	s := &http.Server{
		Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 18 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(l) }()
	select {
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 14*time.Second)
		defer cancel()
		if err := s.Shutdown(stop); err != nil {
			_ = s.Close()
			return err
		}
		return nil
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func listenUnix(path string) (net.Listener, error) {
	if s, err := os.Lstat(path); err == nil {
		if s.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("unexpected socket path")
		}
		if c, err := net.DialTimeout("unix", path, 300*time.Millisecond); err == nil {
			_ = c.Close()
			return nil, errors.New("device service already running")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

func run(ctx context.Context, args []string) error {
	if len(args) == 5 && args[0] == "worker" {
		c, err := readSettings(args[1])
		if err != nil {
			return err
		}
		key, err := credential("store", 64)
		if err != nil {
			return err
		}
		w, err := newWorker(c, args[2], key, linuxKernel{path: args[4]})
		clear(key)
		if err != nil {
			return err
		}
		l, err := listenUnix(args[3])
		if err != nil {
			return err
		}
		defer l.Close()
		samplingDone := make(chan struct{})
		sampling, stopSampling := context.WithCancel(ctx)
		go func() {
			defer close(samplingDone)
			ticker := time.NewTicker(statsInterval)
			defer ticker.Stop()
			w.tick(time.Now())
			for {
				select {
				case <-sampling.Done():
					return
				case <-ticker.C:
					w.tick(time.Now())
				}
			}
		}()
		log.Printf("device service started on %s", iface)
		err = start(ctx, l, w.handler())
		stopSampling()
		<-samplingDone
		w.close()
		return err
	}
	if len(args) == 3 && args[0] == "panel" {
		address := "127.0.0.1:" + args[2]
		hash, err := credential("admin", 64)
		if err != nil {
			return err
		}
		l, err := net.Listen("tcp4", address)
		if err != nil {
			return err
		}
		defer l.Close()
		p := newPanel("http://"+address, args[1], [32]byte(hash))
		log.Printf("panel listening on %s", address)
		return start(ctx, l, p.handler())
	}
	return fmt.Errorf("usage: zxvpn worker SETTINGS STATE SOCKET WG | zxvpn panel SOCKET PORT")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
