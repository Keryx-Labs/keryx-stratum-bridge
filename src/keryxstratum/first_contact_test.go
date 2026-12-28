package keryxstratum

import (
	"bytes"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc"
	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
	"google.golang.org/grpc"
)

const testGate = 1000

func firstContactIdentity() verifierResult {
	v := verifierResult{FirstContactDAA: testGate, StrikeKeys: []string{"key0", "key1", "key2"}}
	add := func(tier uint32, model, lineup string) {
		v.Models = append(v.Models, struct {
			Tier   uint32 `json:"tier"`
			Model  string `json:"model"`
			Lineup string `json:"lineup"`
		}{tier, model, lineup})
	}
	add(0, "kept", "h18")
	add(1, "old", "h18")
	add(0, "kept", "h19")
	add(1, "new", "h19")
	add(2, "newer", "h19")
	return v
}

func TestStrikesAreReadPerTierFromFirstContact(t *testing.T) {
	r := &w.GetServiceStrikesResponseMessage{
		VirtualDaaScore: testGate - 1,
		Strikes: []*w.ServiceStrikeMessage{
			{Miner: "identity", ConsecutiveMisses: 2, LastStrikeDaaScore: 900},
			{Miner: "KEY1", ConsecutiveMisses: 1, LastStrikeDaaScore: 1100},
			{Miner: "other", ConsecutiveMisses: 9},
		},
		LifetimeStrikes: []*w.ServiceStrikeTotalMessage{{Miner: "identity", Strikes: 7}, {Miner: "key1", Strikes: 3}},
		Suspended:       []*w.ServiceSuspensionMessage{{Miner: "key2", UntilDaaScore: 5000}},
	}
	keys := strikeKeys{keys: firstContactIdentity().StrikeKeys, from: testGate}
	before := projectStanding(r, "escrow", "identity", keys, time.Now().UTC())
	if before.ConsecutiveMisses != 2 || before.LifetimeStrikes != 7 || before.Tiers != nil || before.tierSuspended(2) {
		t.Fatalf("standing changed before First Contact: %+v", before)
	}
	r.VirtualDaaScore = 1200
	v := projectStanding(r, "escrow", "identity", keys, time.Now().UTC())
	if len(v.Tiers) != 3 || v.Tiers[1].ConsecutiveMisses != 1 || v.Tiers[1].LifetimeStrikes != 3 || v.Tiers[0].ConsecutiveMisses != 0 {
		t.Fatalf("wrong tier standing: %+v", v.Tiers)
	}
	if v.ConsecutiveMisses != 1 || v.LastStrikeDAA != 1100 || v.LifetimeStrikes != 10 {
		t.Fatalf("wrong totals: %+v", v)
	}
	if v.suspended() || !slices.Equal(v.suspendedTiers(), []uint32{2}) || v.tierSuspended(1) {
		t.Fatal("a tier suspension must stay on its tier")
	}
	if line := (&strikeMonitor{value: v}).String(); !strings.Contains(line, "tier 2 suspended until DAA 5000") {
		t.Fatalf("suspended tier missing from status: %s", line)
	}
	r.Suspended = append(r.Suspended, &w.ServiceSuspensionMessage{Miner: "identity", UntilDaaScore: 4000})
	v = projectStanding(r, "escrow", "identity", keys, time.Now().UTC())
	if !v.suspended() || !v.tierSuspended(0) {
		t.Fatal("an identity suspension covers every tier")
	}
}

func TestOnlyWorkersOfASuspendedTierStopMining(t *testing.T) {
	sh := &shareHandler{verifier: &protocolVerifier{}, service: &serviceRelay{lastGood: time.Now()}, strikes: &strikeMonitor{value: escrowStanding{
		Available: true, ObservedUTC: time.Now(), VirtualDAA: 1200,
		Tiers: []tierStanding{{Tier: 0}, {Tier: 1, SuspendedUntilDAA: 5000}, {Tier: 2}}}}}
	sh.registerModels(firstContactIdentity())
	for _, c := range []struct {
		models []string
		want   bool
	}{{[]string{"new"}, false}, {[]string{"old"}, false}, {[]string{"newer"}, true}, {[]string{"kept", "new"}, true}} {
		if sh.canMineAny(c.models) != c.want {
			t.Fatalf("models %v: want %v", c.models, c.want)
		}
	}
	sh.strikes.value.SuspendedUntilDAA = 5000
	if sh.canMineAny([]string{"newer"}) {
		t.Fatal("identity suspension ignored")
	}
}

func TestModelsMayBeRedeclaredForFirstContact(t *testing.T) {
	sh := &shareHandler{verifier: &protocolVerifier{identity: firstContactIdentity()}, strikes: &strikeMonitor{}}
	sh.registerModels(sh.verifier.identity)
	sh.strikes.value.VirtualDAA = testGate - 1
	if !sh.mayRedeclare([]string{"old"}, []string{"new", "old"}) {
		t.Fatal("a model of the next lineup must be declarable in advance")
	}
	if sh.mayRedeclare([]string{"old"}, []string{"kept"}) || sh.mayRedeclare([]string{"old"}, []string{"new"}) {
		t.Fatal("the current lineup must stay immutable before First Contact")
	}
	sh.strikes.value.VirtualDAA = testGate
	if !sh.mayRedeclare([]string{"old"}, []string{"new"}) {
		t.Fatal("the lineup change must be declarable")
	}
}

func TestOnlyDrawnRequestsAreServedFromFirstContact(t *testing.T) {
	s := &serviceRelay{verifier: &protocolVerifier{identity: firstContactIdentity()}, daa: 1200}
	s.awaitLedger = newAwaitLedger(&w.GetAwaitedOpeningsResponseMessage{
		AwaitedRequests: []*w.AwaitedRequestMessage{{RequestHash: "drawn", WindowEndDaa: 1300}, {RequestHash: "over", WindowEndDaa: 1100}},
		UndrawnRequests: []string{"undrawn"}, ClosedRequests: []string{"closed"},
	})
	for id, want := range map[string]bool{"drawn": true, "over": false, "undrawn": false, "closed": false, "unknown": false} {
		if s.servableLocked(&relayTask{ID: id, DAA: 1050}, s.awaitLedger, s.daa) != want {
			t.Fatalf("%s: want %v", id, want)
		}
	}
	if !s.servableLocked(&relayTask{ID: "unknown", DAA: 999}, s.awaitLedger, s.daa) {
		t.Fatal("a request not yet on chain stays servable before First Contact")
	}
}

func TestUnservedRequestsAreForgotten(t *testing.T) {
	s := &serviceRelay{verifier: &protocolVerifier{identity: firstContactIdentity()}, daa: 1200}
	s.closed = map[string]bool{"closed": true, "sent": true, "answered": true, "before": true}
	s.undrawn = map[string]bool{"undrawn": true}
	s.state.Tasks = map[string]*relayTask{}
	for _, id := range []string{"closed", "sent", "answered", "undrawn", "fresh", "before"} {
		s.state.Tasks[id] = &relayTask{ID: id, DAA: 1100}
	}
	s.state.Tasks["before"].DAA = 900
	s.state.Tasks["sent"].Sent = []string{"rig"}
	s.state.Tasks["answered"].ResponseID = "tx"
	s.prompts = map[string]string{"closed": "00", "answered": "00", "undrawn": "00"}
	s.dropUnsentLocked()
	if s.state.Tasks["closed"] != nil || len(s.state.Tasks) != 5 {
		t.Fatalf("wrong retained requests: %v", s.state.Tasks)
	}
	if len(s.prompts) != 1 || s.prompts["undrawn"] == "" {
		t.Fatalf("wrong retained prompts: %v", s.prompts)
	}
	s.daa = 1100 + pendingRequestHorizonDAA + 1
	s.dropUnsentLocked()
	if s.state.Tasks["fresh"] != nil || s.state.Tasks["undrawn"] == nil {
		t.Fatal("only requests the node no longer knows may lapse")
	}
}

func TestRequestIDComesFromTheNodeForNewTransactionVersions(t *testing.T) {
	block := &w.RpcBlock{Header: &w.RpcBlockHeader{}, Transactions: []*w.RpcTransaction{{Version: 1, SubnetworkId: subnetworkAiRequest}}}
	if id, err := requestID(block, 0); err != nil || id != "" {
		t.Fatalf("template transaction: %q, %v", id, err)
	}
	block.VerboseData = &w.RpcBlockVerboseData{TransactionIds: []string{"node-id"}}
	if id, err := requestID(block, 0); err != nil || id != "node-id" {
		t.Fatalf("chain transaction: %q, %v", id, err)
	}
}

func TestSealedPromptIsFetchedOnceComplete(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	calls := 0
	server := grpc.NewServer()
	server.RegisterService(&grpc.ServiceDesc{ServiceName: "protowire.RPC", HandlerType: (*obligationNode)(nil),
		Streams: []grpc.StreamDesc{{StreamName: "MessageStream", ClientStreams: true, ServerStreams: true,
			Handler: func(_ any, stream grpc.ServerStream) error {
				var m w.KaspadMessage
				if err := stream.RecvMsg(&m); err != nil {
					return err
				}
				calls++
				if m.GetGetRequestPromptRequest().GetRequestHash() != "request" {
					t.Error("wrong request hash")
				}
				return stream.SendMsg(&w.KaspadMessage{Payload: &w.KaspadMessage_GetRequestPromptResponse{
					GetRequestPromptResponse: &w.GetRequestPromptResponseMessage{PartsTotal: 2, SealedPrompt: sealed}}})
			}}}}, struct{}{})
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	s := &serviceRelay{rpc: keryxrpc.NewClient(listener.Addr().String())}
	t.Cleanup(s.rpc.Close)
	if got, err := s.sealedPromptLocked("request"); err != nil || got != "" {
		t.Fatalf("incomplete prompt: %q, %v", got, err)
	}
	sealed = bytes.Repeat([]byte{7}, 131_072)
	for range 2 {
		if got, err := s.sealedPromptLocked("request"); err != nil || got != hex.EncodeToString(sealed) {
			t.Fatalf("complete prompt not returned: %v", err)
		}
	}
	if calls != 2 {
		t.Fatalf("prompt fetched %d times", calls)
	}
}

// Runs the built verifier when KERYX_TEST_VERIFIER, KERYX_TEST_PAYOUT, KERYX_TEST_CERT and
// KERYX_TEST_ESCROW_KEY_FILE are set.
func TestVerifierAnnouncesFirstContact(t *testing.T) {
	binary := os.Getenv("KERYX_TEST_VERIFIER")
	if binary == "" {
		t.Skip("no verifier binary")
	}
	path, _ := filepath.Abs(binary)
	v, err := newProtocolVerifier(BridgeConfig{VerifierBinary: path, Network: "testnet", PayoutAddress: os.Getenv("KERYX_TEST_PAYOUT"),
		EscrowCert: os.Getenv("KERYX_TEST_CERT"), EscrowKeyFile: os.Getenv("KERYX_TEST_ESCROW_KEY_FILE")})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	sh := &shareHandler{}
	sh.registerModels(v.identity)
	if v.identity.FirstContactDAA != 3000 || len(v.identity.StrikeKeys) != 9 || len(sh.firstContactTiers) != 9 {
		t.Fatalf("incomplete identity: %d, %d keys, %d tiers", v.identity.FirstContactDAA, len(v.identity.StrikeKeys), len(sh.firstContactTiers))
	}
	if len(sh.firstContactOnly) != 9 || countTrue(sh.firstContactOnly) != 5 {
		t.Fatalf("wrong new models: %v", sh.firstContactOnly)
	}
}

func countTrue(m map[string]bool) int {
	n := 0
	for _, v := range m {
		if v {
			n++
		}
	}
	return n
}
