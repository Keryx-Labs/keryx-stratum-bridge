package keryxstratum

import (
	"errors"
	"testing"

	"github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc"
	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
	"go.uber.org/zap"
)

func escrowTestRelay() *serviceRelay {
	v := &protocolVerifier{}
	v.identity.EscrowScript = "03c0150cb120aa"
	v.identity.EscrowCsv = 100
	return &serviceRelay{verifier: v, state: relayState{Tasks: map[string]*relayTask{}, Pending: map[string]*relayTX{}}}
}

func coinbaseBlock(hash string, daa uint64, scripts ...string) *w.RpcBlock {
	tx := &w.RpcTransaction{SubnetworkId: coinbaseSubnetwork}
	for _, s := range scripts {
		tx.Outputs = append(tx.Outputs, &w.RpcTransactionOutput{Amount: 100_000_000, ScriptPublicKey: &w.RpcScriptPublicKey{ScriptPublicKey: s}})
	}
	return &w.RpcBlock{Header: &w.RpcBlockHeader{DaaScore: daa}, Transactions: []*w.RpcTransaction{tx},
		VerboseData: &w.RpcBlockVerboseData{Hash: hash, TransactionIds: []string{hash + "cb"}}}
}

func TestEscrowOutputsAreTrackedFromCoinbases(t *testing.T) {
	s := escrowTestRelay()
	s.recordEscrowLocked(coinbaseBlock("b1", 10, "2001ac", "03c0150cb120aa", "03c0150cb120aa"))
	s.recordEscrowLocked(coinbaseBlock("b1", 10, "2001ac", "03c0150cb120aa", "03c0150cb120aa"))
	s.recordEscrowLocked(coinbaseBlock("b2", 50, "2002ac"))
	if len(s.state.Escrows) != 2 {
		t.Fatalf("tracked %d escrow outputs, want 2", len(s.state.Escrows))
	}
	if e := s.state.Escrows["b1cb:1"]; e == nil || e.Amount != 100_000_000 || e.DAA != 10 || e.Block != "b1" {
		t.Fatalf("unexpected escrow entry %+v", e)
	}
}

func TestEscrowViewCountsMatureOutputs(t *testing.T) {
	s := escrowTestRelay()
	s.recordEscrowLocked(coinbaseBlock("b1", 10, "03c0150cb120aa"))
	s.recordEscrowLocked(coinbaseBlock("b2", 500, "03c0150cb120aa"))
	s.daa = 10 + 100 + claimMaturityMargin
	v := s.escrowViewLocked()
	if v.tracked != 2 || v.mature != 1 || v.lockedSompi != 200_000_000 {
		t.Fatalf("unexpected escrow view %+v", v)
	}
	s.state.Escrows["b1cb:0"].Done = true
	if v = s.escrowViewLocked(); v.tracked != 1 || v.claimedSompi != 100_000_000 {
		t.Fatalf("unexpected escrow view after claim %+v", v)
	}
}

func TestNonCoinbaseTransactionsAreIgnored(t *testing.T) {
	s := escrowTestRelay()
	b := coinbaseBlock("b1", 10, "03c0150cb120aa")
	b.Transactions[0].SubnetworkId = "0000000000000000000000000000000000000000"
	s.recordEscrowLocked(b)
	if len(s.state.Escrows) != 0 {
		t.Fatal("a non-coinbase transaction was tracked as escrow")
	}
}

func TestClaimAnswersOnlySettleWhatTheNodeSettled(t *testing.T) {
	refused := func(reason string) error { return &keryxrpc.RejectedError{Reason: reason} }
	for _, c := range []struct {
		name         string
		resend       bool
		err          error
		done, dead   bool
		stillClaimed bool
	}{
		{"node unreachable, first claim", false, errors.New("failed receiving node response"), false, false, false},
		{"node unreachable, sent claim", true, errors.New("failed receiving node response"), false, false, true},
		{"mempool full", false, refused("the mempool because it's full"), false, false, false},
		{"already in the mempool", true, refused("transaction aa is already in the mempool"), false, false, true},
		{"spent in the mempool", true, refused("output aa already spent by transaction bb in the mempool"), false, false, true},
		{"accepted", true, refused("transaction aa was already accepted by the consensus"), true, false, true},
		{"mined earlier", true, refused("transaction aa is an orphan where orphan is disallowed"), true, false, true},
		{"refused again", true, refused("transaction aa is not standard"), false, false, true},
		{"unknown output", false, refused("transaction aa is an orphan where orphan is disallowed"), false, true, false},
	} {
		s := escrowTestRelay()
		s.path = t.TempDir() + "/state.json"
		s.api = &KeryxApi{logger: zap.NewNop().Sugar()}
		e := &escrowOutput{Txid: "aa", Amount: 100_000_000}
		if c.resend {
			e.Claim = "cc"
		}
		s.settleClaimLocked([]*escrowOutput{e}, "cc", 1, c.resend, c.err)
		if e.Done != c.done || (e.Dead != "") != c.dead || (e.Claim != "") != c.stillClaimed {
			t.Errorf("%s: %+v", c.name, e)
		}
	}
}
