package keryxstratum

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keryx-labs/keryx-stratum-bridge/src/gostratum"
	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
	"go.uber.org/zap"
)

// fakeVerifier runs a script answering `init` with the pubkey in `id`, and dying on `crash` while
// the file `crash` exists.
func fakeVerifier(t *testing.T) (*protocolVerifier, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script helper")
	}
	dir := t.TempDir()
	script := `#!/bin/sh
cd "` + dir + `"
while read -r line; do
  case "$line" in
    *'"init"'*) echo "{\"ok\":true,\"pubkey\":\"$(cat id)\"}" ;;
    *'"crash"'*) if [ -e crash ]; then rm crash; exit 1; fi; echo '{"ok":true}' ;;
    *) echo '{"ok":true}' ;;
  esac
done
`
	path := filepath.Join(dir, "helper")
	for name, data := range map[string]string{"helper": script, "id": "aa"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	v, err := newProtocolVerifier(BridgeConfig{VerifierBinary: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v, dir
}

func touch(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierIsRestartedAfterAFailure(t *testing.T) {
	v, dir := fakeVerifier(t)
	touch(t, dir, "crash", "")
	if _, err := v.call(map[string]any{"op": "crash"}); err != nil || v.restartCount() != 1 {
		t.Fatalf("not restarted: %v, %d restarts", err, v.restartCount())
	}
	// A second failure waits for the backoff delay.
	touch(t, dir, "crash", "")
	if _, err := v.call(map[string]any{"op": "crash"}); err == nil || v.healthy() || v.ensure() == nil {
		t.Fatal("restarted without delay")
	}
	v.nextStart = time.Time{}
	if err := v.ensure(); err != nil || !v.healthy() {
		t.Fatalf("not restarted after the delay: %v", err)
	}
}

func TestVerifierWithAnotherIdentityStaysClosed(t *testing.T) {
	v, dir := fakeVerifier(t)
	touch(t, dir, "id", "bb")
	touch(t, dir, "crash", "")
	if _, err := v.call(map[string]any{"op": "crash"}); err == nil || v.healthy() {
		t.Fatal("another identity was accepted")
	}
	v.nextStart = time.Time{}
	touch(t, dir, "id", "aa")
	if v.ensure() == nil {
		t.Fatal("a refused verifier was started again")
	}
}

func TestClosedVerifierIsNotRestarted(t *testing.T) {
	v, _ := fakeVerifier(t)
	v.Close()
	if v.ensure() == nil || v.healthy() {
		t.Fatal("restarted after Close")
	}
}

func TestRequestsAreReadFromTheWholeMergeSet(t *testing.T) {
	got := mergedHashes(&w.RpcBlockVerboseData{MergeSetBluesHashes: []string{"a", "b"}, MergeSetRedsHashes: []string{"c"}})
	if !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("merge set %v", got)
	}
}

func TestHolderRewardReadsLikeTheMiner(t *testing.T) {
	for body, want := range map[string]string{
		`{"is_miner":true,"ratio":0.1234,"bracket_bps":3000,"ratio_probation":false,"next_bracket":{"bps":4000,"need_sompi":12345000000}}`: "Holder reward: 30% of the miner cut (balance / production ratio 0.123); hold 123.45 KRX more for 40%",
		`{"is_miner":true,"ratio":9.0,"bracket_bps":10000,"next_bracket":null}`:                                                            "Holder reward: 100% of the miner cut (balance / production ratio 9.000)",
		`{"is_miner":false}`: "Holder reward: no block in the window yet",
	} {
		r, err := parseHolderReward([]byte(body))
		if err != nil || r.String() != want {
			t.Fatalf("%v, %v", r, err)
		}
	}
	for _, body := range []string{"not json", "{}", `{"is_miner":true}`} {
		if _, err := parseHolderReward([]byte(body)); err == nil {
			t.Fatalf("%q was accepted", body)
		}
	}
}

func TestStrikesReadLikeTheMiner(t *testing.T) {
	clear := escrowStanding{VirtualDAA: 10, BurnedSompi: "0", LifetimeStrikes: 3}
	if clear.bar() != "0 active · 3 total" || clear.status() != "clear" {
		t.Fatalf("%s / %s", clear.bar(), clear.status())
	}
	struck := escrowStanding{VirtualDAA: 10, ConsecutiveMisses: 2, LifetimeStrikes: 5, PendingBurns: 1, BurnedClaims: 4, BurnedSompi: "250000000",
		Tiers: []tierStanding{{Tier: 3, ConsecutiveMisses: 2, LastStrikeDAA: 7}}}
	if struck.bar() != "2 active · 1 pending · 5 total" || struck.status() != "strike 2 on tier 3 (last at daa 7); 4 escrow claims / 2.50 KRX burning at finality" {
		t.Fatalf("%s / %s", struck.bar(), struck.status())
	}
	struck.Tiers[0].SuspendedUntilDAA = 99
	if struck.bar() != "SUSPENDED on tier 3 · 5 total" || !strings.HasSuffix(struck.status(), "production suspended on tier 3 until daa 99") {
		t.Fatalf("%s / %s", struck.bar(), struck.status())
	}
}

func testWorker(t *testing.T, name, model string, id int32) (*gostratum.StratumContext, *gostratum.MockConnection) {
	ctx, conn := gostratum.NewMockContext(context.Background(), zap.NewNop(), MiningStateGenerator())
	t.Cleanup(func() { conn.Close() })
	ctx.WalletAddr, ctx.WorkerName, ctx.Id = "keryxtest:q", name, id
	ctx.MarkAuthorized()
	state := GetMiningState(ctx)
	state.capabilitiesReady, state.declaredModels = true, []string{model}
	return ctx, conn
}

func traceRecord(id, model string) []byte {
	b := append([]byte("KRXREC01"), make([]byte, 40)...)
	for _, h := range []string{model, "02", id, strings.Repeat("ee", 500)} {
		raw, _ := hex.DecodeString(h)
		b = append(b, raw...)
	}
	return b
}

func TestAnotherWorkerOpensAnAuditFromTheKeptRecord(t *testing.T) {
	id, model, response := strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("12", 32)
	store, err := newTraceStore(filepath.Join(t.TempDir(), "traces"), "")
	if err != nil {
		t.Fatal(err)
	}
	backup, conn := testWorker(t, "rig02", model, 2)
	clients := map[int32]*gostratum.StratumContext{2: backup}
	task := &relayTask{ID: id, Model: model, Owner: "rig01", ResponseID: response, Draw: &w.AwaitedOpeningMessage{ResponseTxid: response, Seed: "s", DeadlineDaa: 100, AcceptedDaa: 77, Pieces: 15}}
	relay := &serviceRelay{api: &KeryxApi{logger: zap.NewNop().Sugar()}, verifier: &protocolVerifier{}, traces: store, clients: &clientListener{clients: clients},
		lastSent: map[string]time.Time{}, drawSeen: map[string]drawSighting{response: {key: openingKey(task.Draw), polls: stableDrawPolls}},
		state: relayState{Tasks: map[string]*relayTask{id: task}, Pending: map[string]*relayTX{}}}
	relay.closed = map[string]bool{id: true}
	server := httptest.NewServer(http.HandlerFunc(relay.traceHandler))
	defer server.Close()
	store.url = server.URL + "/prefix"

	post := func(url string, body []byte) int {
		resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	record := traceRecord(id, model)
	if relay.openingWorkerLocked(task) != nil {
		t.Fatal("asked another worker without a record")
	}
	for name, got := range map[string]int{
		"another worker":  post(store.recordURL("rig02", id), record),
		"wrong token":     post(server.URL+"/rig01/"+strings.Repeat("0", 64)+"/"+id, record),
		"path traversal":  post(store.uploadURL("rig01", id)+"/..%2f..%2fx", record),
		"another request": post(store.recordURL("rig01", id), traceRecord(strings.Repeat("ff", 32), model)),
		"another model":   post(store.recordURL("rig01", id), traceRecord(id, id)),
	} {
		if got != http.StatusForbidden && got != http.StatusBadRequest {
			t.Fatalf("%s: HTTP %d", name, got)
		}
	}
	if store.has(id) {
		t.Fatal("a refused record was kept")
	}
	if got := post(store.uploadURL("rig01", id)+"/"+id, record); got != http.StatusCreated || !store.has(id) {
		t.Fatalf("record not kept: HTTP %d", got)
	}
	if runtime.GOOS != "windows" { // no Unix permission bits there
		if info, err := os.Stat(store.path(id)); err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("record is readable by others: %v, %v", info, err)
		}
	}
	if resp, _ := http.Get(store.recordURL("rig02", id)); resp.StatusCode != http.StatusForbidden {
		t.Fatal("a worker read a record it was not asked to open")
	}

	sent := make(chan string, 1)
	conn.AsyncReadTestDataFromBuffer(func(b []byte) { sent <- string(b) })
	if err := relay.dispatchLocked(); err != nil {
		t.Fatal(err)
	}
	var line string
	select {
	case line = <-sent:
	case <-time.After(time.Second):
		t.Fatal("no opening asked")
	}
	url := store.recordURL("rig02", id)
	if !strings.Contains(line, "mining.ai_opening") || !strings.Contains(line, url+`",77]`) {
		t.Fatalf("unexpected line %s", line)
	}
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got, _ := io.ReadAll(resp.Body); !bytes.Equal(got, record) {
		t.Fatal("the record changed")
	}

	// A worker that cannot open it is passed over; the owner is preferred once back.
	conn.AsyncReadTestDataFromBuffer(func(b []byte) { sent <- string(b) })
	refusal := gostratum.NewEvent("1", "mining.ai_opening_result", []any{workerLogin(backup), id, response, []uint64{}, "", "no kept trace for this request"})
	if err := relay.HandleOpening(backup, refusal); err != nil {
		t.Fatal(err)
	}
	<-sent
	if relay.openingWorkerLocked(task) != nil || relay.err != "" {
		t.Fatal("a failed helper was asked again or stopped the service")
	}
	owner, _ := testWorker(t, "rig01", model, 1)
	clients[1] = owner
	if relay.openingWorkerLocked(task) != owner {
		t.Fatal("the owner was not asked")
	}

	delete(relay.state.Tasks, id)
	store.prune(func(id string) bool { return relay.state.Tasks[id] != nil })
	if store.has(id) {
		t.Fatal("the record outlived its request")
	}
}

func TestTraceStoreIsNotServedInTheClear(t *testing.T) {
	for _, tc := range []struct {
		listen, url, cert string
		ok                bool
	}{
		{"", "", "", true},
		{"127.0.0.1:5556", "http://127.0.0.1:5556", "", true},
		{"127.0.0.1:5556", "https://bridge.example.net/traces", "", true},
		{"0.0.0.0:5556", "https://bridge.example.net:5556", "cert", true},
		{"0.0.0.0:5556", "https://bridge.example.net:5556", "", false},
		{"0.0.0.0:5556", "http://127.0.0.1:5556", "cert", false},
		{"127.0.0.1:5556", "http://bridge.example.net", "", false},
		{"127.0.0.1:5556", "", "", false},
	} {
		if err := (BridgeConfig{TraceListen: tc.listen, TraceURL: tc.url, TLSCertFile: tc.cert}).validateTraces(); (err == nil) != tc.ok {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestOnlyALapsedCheckpointIsForgotten(t *testing.T) {
	relay := &serviceRelay{state: relayState{Cursor: "b", Chain: []chainPoint{{"a", 90}, {"b", 100}}}}
	relay.forgetLapsedCursorLocked(100 + serviceRetentionDAA)
	if relay.state.Cursor != "b" || len(relay.state.Chain) != 2 {
		t.Fatal("a checkpoint still covering obligations was dropped")
	}
	relay.forgetLapsedCursorLocked(101 + serviceRetentionDAA)
	if relay.state.Cursor != "" || relay.state.Chain != nil {
		t.Fatal("a lapsed checkpoint blocks the scan")
	}
}
