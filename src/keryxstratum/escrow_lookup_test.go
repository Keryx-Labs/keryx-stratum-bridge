package keryxstratum

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc"
	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
	"google.golang.org/grpc"
)

const testScript = "03c0150cb120aa"

func hash64(c string) string { return strings.Repeat(c, 64) }

// blockNode serves getBlock from `blocks`.
func blockNode(t *testing.T, blocks map[string]*w.RpcBlock) *keryxrpc.Client {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	server.RegisterService(&grpc.ServiceDesc{ServiceName: "protowire.RPC", HandlerType: (*obligationNode)(nil),
		Streams: []grpc.StreamDesc{{StreamName: "MessageStream", ClientStreams: true, ServerStreams: true,
			Handler: func(_ any, stream grpc.ServerStream) error {
				for {
					var m w.KaspadMessage
					if err := stream.RecvMsg(&m); err != nil {
						return err
					}
					r := &w.GetBlockResponseMessage{Block: blocks[m.GetGetBlockRequest().GetHash()]}
					if r.Block == nil {
						r.Error = &w.RPCError{Message: "block not found"}
					}
					if err := stream.SendMsg(&w.KaspadMessage{Payload: &w.KaspadMessage_GetBlockResponse{GetBlockResponse: r}}); err != nil {
						return err
					}
				}
			}}}}, struct{}{})
	go server.Serve(listener) //nolint:errcheck
	t.Cleanup(server.Stop)
	client := keryxrpc.NewClient(listener.Addr().String())
	t.Cleanup(client.Close)
	return client
}

func lookupRelay(t *testing.T, blocks map[string]*w.RpcBlock) *serviceRelay {
	s := escrowTestRelay()
	s.rpc = blockNode(t, blocks)
	s.path = t.TempDir() + "/state.json"
	s.lookup = &escrowLookup{wanted: true}
	return s
}

func chainBlock(hash string, daa uint64, parent string, scripts ...string) *w.RpcBlock {
	b := coinbaseBlock(hash, daa, scripts...)
	b.VerboseData.IsChainBlock = true
	b.VerboseData.SelectedParentHash = parent
	return b
}

func TestEscrowListingIsParsed(t *testing.T) {
	got, err := parseEscrowBlocks([]byte(`[{"block_hash":"` + hash64("a") + `"},{"block_hash":"` + hash64("b") + `"},{"block_hash":"` + hash64("a") + `"}]`))
	if err != nil || len(got) != 2 || got[0] != hash64("a") || got[1] != hash64("b") {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{`{"error":"x"}`, `[{"block_hash":"zz"}]`, `[{}]`, `<html>`} {
		if _, err := parseEscrowBlocks([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestLookupReadsOutputsFromTheNode(t *testing.T) {
	a, b, c := hash64("a"), hash64("b"), hash64("c")
	red := coinbaseBlock(c, 30, testScript)
	s := lookupRelay(t, map[string]*w.RpcBlock{
		a: chainBlock(a, 10, "", "2001ac", testScript),
		b: chainBlock(b, 20, "", "2001ac"), // listed, but holds none of our outputs
		c: red,
	})
	s.state.EscrowGap = 5
	s.lookup.accept([]string{a, b, c})
	s.readLookupLocked()
	if e := s.state.Escrows[a+"cb:1"]; len(s.state.Escrows) != 1 || e == nil || e.DAA != 10 || e.Amount != 100_000_000 {
		t.Fatalf("unexpected escrows %+v", s.state.Escrows)
	}
	if s.state.EscrowGap != 0 || s.lookup.failed || s.lookup.pending != nil {
		t.Fatal("a complete lookup did not close the gap")
	}
}

func TestMissingBlockFallsBackToTheWalk(t *testing.T) {
	a, x := hash64("a"), hash64("f")
	s := lookupRelay(t, map[string]*w.RpcBlock{a: chainBlock(a, 10, "", testScript)})
	s.state.EscrowGap = 5
	s.lookup.accept([]string{x, a})
	for range lookupBlockTries {
		s.readLookupLocked()
	}
	if len(s.state.Escrows) != 1 || !s.lookup.failed || s.lookup.missing != 1 || s.state.EscrowGap != 5 {
		t.Fatalf("lookup %+v, gap %d", s.lookup, s.state.EscrowGap)
	}
}

func TestLookupFailureIsReportedAfterRetries(t *testing.T) {
	calls, up := 0, false
	api := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		calls++
		if !up {
			http.Error(rw, "down", http.StatusBadGateway)
			return
		}
		rw.Write([]byte("[]")) //nolint:errcheck
	}))
	defer api.Close()
	s := escrowTestRelay()
	s.lookup = &escrowLookup{url: api.URL, wanted: true}
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		s.lookupEscrows(ctx, time.Millisecond)
	}
	run()
	if calls != lookupAttempts || !s.lookup.failed || s.lookup.wanted {
		t.Fatalf("%d calls, %+v", calls, s.lookup)
	}
	// Skipped blocks ask again, and an empty listing is an answer.
	up = true
	s.skippedChainLocked(7)
	run()
	if calls != lookupAttempts+1 || s.lookup.failed || s.lookup.wanted || s.lookup.pending == nil {
		t.Fatalf("%d calls, %+v", calls, s.lookup)
	}
}

func TestSkippedBlocksAreWalkedWithoutTheLookup(t *testing.T) {
	a, b, c, d := hash64("a"), hash64("b"), hash64("c"), hash64("d")
	blocks := map[string]*w.RpcBlock{
		d: chainBlock(d, 40, c, testScript), c: chainBlock(c, 30, b, testScript),
		b: chainBlock(b, 20, a, testScript), a: chainBlock(a, 10, "", testScript),
	}
	s := lookupRelay(t, blocks)
	s.state.Cursor = d
	s.skippedChainLocked(20)
	s.backfillEscrowsLocked()
	if s.state.Backfill != nil {
		t.Fatal("walked while the lookup is under way")
	}
	s.lookup = nil
	s.backfillEscrowsLocked()
	if b := s.state.Backfill; b == nil || !b.Done || len(s.state.Escrows) != 3 || s.state.EscrowGap != 0 {
		t.Fatalf("backfill %+v, %d outputs", b, len(s.state.Escrows))
	}
	// A configured depth still runs once, and only once.
	s.backfillDAA = 5
	s.backfillEscrowsLocked()
	if b := s.state.Backfill; len(s.state.Escrows) != 4 || !b.Done || b.StopDAA != 5 {
		t.Fatalf("backfill %+v, %d outputs", b, len(s.state.Escrows))
	}
	done := s.state.Backfill
	s.backfillEscrowsLocked()
	if s.state.Backfill != done {
		t.Fatal("a finished walk was started again")
	}
	// A gap opened during an unfinished walk keeps the deeper end of both.
	s.state.Backfill = &escrowBackfill{Next: b, StopDAA: 5}
	s.state.EscrowGap = 35
	s.startGapWalkLocked()
	if b := s.state.Backfill; b.StopDAA != 5 || b.Next != d || b.configured() != 5 {
		t.Fatalf("merged walk %+v", b)
	}
}
