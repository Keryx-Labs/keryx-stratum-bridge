package gostratum

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestConnectionsAreCappedPerAddress(t *testing.T) {
	cfg := DefaultConfig(testLogger())
	cfg.MaxConnectionsPerIP = 2
	l := NewListener(cfg)
	at := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1} }
	if !l.acquireIP(at("192.0.2.1")) || !l.acquireIP(at("192.0.2.1")) || l.acquireIP(at("::ffff:192.0.2.1")) {
		t.Fatal("wrong IPv4 cap")
	}
	if !l.acquireIP(at("192.0.2.2")) {
		t.Fatal("another address was capped")
	}
	if !l.acquireIP(at("2001:db8::1")) || !l.acquireIP(at("2001:db8::2")) || l.acquireIP(at("2001:db8::3")) || !l.acquireIP(at("2001:db8:0:1::1")) {
		t.Fatal("wrong IPv6 cap")
	}
	for range 5 {
		if !l.acquireIP(at("127.0.0.1")) || !l.acquireIP(at("::1")) {
			t.Fatal("loopback was capped")
		}
	}
	l.releaseIP(at("192.0.2.1"))
	if !l.acquireIP(at("192.0.2.1")) {
		t.Fatal("a closed connection still counts")
	}
	l.releaseIP(at("192.0.2.2"))
	if _, kept := l.perIP["192.0.2.2"]; kept {
		t.Fatal("idle address kept")
	}
}

func TestLineLimitGrowsWithAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name       string
		authorized bool
	}{{"before authorization", false}, {"after authorization", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ours, theirs := net.Pipe()
			defer theirs.Close()
			seen := make(chan struct{}, 1)
			cfg := DefaultConfig(testLogger())
			cfg.HandlerMap = StratumHandlerMap{"big": func(*StratumContext, JsonRpcEvent) error { seen <- struct{}{}; return nil }}
			l := NewListener(cfg)
			ctx := &StratumContext{parentContext: context.Background(), Logger: testLogger(), connection: ours, onDisconnect: make(DisconnectChannel, 1), done: make(chan struct{})}
			if tc.authorized {
				ctx.MarkAuthorized()
			}
			ended := make(chan error, 1)
			go func() { ended <- spawnClientListener(ctx, ours, l) }()
			go theirs.Write([]byte(`{"id":1,"method":"big","params":["` + strings.Repeat("x", 100*1024) + "\"]}\n")) //nolint:errcheck
			select {
			case <-seen:
				if !tc.authorized {
					t.Fatal("a large line was handled before authorization")
				}
			case err := <-ended:
				if tc.authorized || err == nil || !strings.Contains(err.Error(), "exceeds") {
					t.Fatalf("unexpected end: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no outcome")
			}
		})
	}
}
