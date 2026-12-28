package keryxstratum

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc"
	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
)

const coinbaseSubnetwork = "0100000000000000000000000000000000000000"

const (
	// maxClaimInputs mirrors the verifier's batch bound.
	maxClaimInputs = 87
	// claimMaturityMargin is added to the CSV window before an output is spent.
	claimMaturityMargin = 10
	// claimPartialAfterDAA releases a partial batch once its oldest output has been mature this long.
	claimPartialAfterDAA = 864_000
	// claimResubmitDAA is how long a submitted claim waits before it is rebuilt and resent.
	// It stays under the node's memory of accepted transactions (1,200 DAA).
	claimResubmitDAA = 600
	// claimRetryDelay spaces claim attempts after a refusal.
	claimRetryDelay = time.Minute
)

// claimFeeSompi mirrors the verifier's claim fee.
func claimFeeSompi(inputs int) uint64 {
	return max(300_000, 100*(100+1_120*uint64(inputs)+420))
}

// escrowOutput is a coinbase output locked to the bridge's escrow key.
type escrowOutput struct {
	Txid     string `json:"txid"`
	Index    uint32 `json:"index"`
	Amount   uint64 `json:"amount"`
	DAA      uint64 `json:"daa"`
	Block    string `json:"block"`
	Claim    string `json:"claim,omitempty"`
	ClaimDAA uint64 `json:"claim_daa,omitempty"`
	Done     bool   `json:"done,omitempty"`
	Dead     string `json:"dead,omitempty"`
}

func (e *escrowOutput) key() string { return fmt.Sprintf("%s:%d", e.Txid, e.Index) }

// escrowView summarises the escrow outputs for the dashboard.
type escrowView struct {
	tracked, mature, inFlight int
	lockedSompi, claimedSompi uint64
}

// recordEscrowLocked tracks the outputs of a selected-chain block's coinbase that pay the
// bridge's escrow script.
func (s *serviceRelay) recordEscrowLocked(block *w.RpcBlock) {
	if s.verifier == nil {
		return
	}
	script := s.verifier.identity.EscrowScript
	if script == "" || block == nil || block.Header == nil || block.VerboseData == nil ||
		len(block.Transactions) == 0 || len(block.VerboseData.TransactionIds) == 0 {
		return
	}
	coinbase := block.Transactions[0]
	if coinbase.SubnetworkId != coinbaseSubnetwork {
		return
	}
	txid := block.VerboseData.TransactionIds[0]
	if s.state.Escrows == nil {
		s.state.Escrows = make(map[string]*escrowOutput)
	}
	for i, out := range coinbase.Outputs {
		if out.ScriptPublicKey == nil || out.ScriptPublicKey.Version != 0 || out.ScriptPublicKey.ScriptPublicKey != script {
			continue
		}
		e := &escrowOutput{Txid: txid, Index: uint32(i), Amount: out.Amount, DAA: block.Header.DaaScore, Block: block.VerboseData.Hash}
		if _, known := s.state.Escrows[e.key()]; !known {
			s.state.Escrows[e.key()] = e
		}
	}
}

func (s *serviceRelay) escrowViewLocked() escrowView {
	var v escrowView
	if s.verifier == nil {
		return v
	}
	csv := s.verifier.identity.EscrowCsv
	for _, e := range s.state.Escrows {
		switch {
		case e.Done:
			v.claimedSompi += e.Amount
		case e.Dead != "":
		case e.Claim != "":
			v.inFlight++
		default:
			v.tracked++
			v.lockedSompi += e.Amount
			if e.DAA+csv+claimMaturityMargin <= s.daa {
				v.mature++
			}
		}
	}
	return v
}

// claimLocked resends unconfirmed claims and spends mature escrow outputs to the payout address.
func (s *serviceRelay) claimLocked() {
	if s.verifier == nil || s.verifier.identity.EscrowScript == "" || len(s.state.Escrows) == 0 || time.Since(s.lastClaim) < claimRetryDelay {
		return
	}
	s.lastClaim = time.Now()
	s.resendClaimsLocked()
	csv := s.verifier.identity.EscrowCsv
	var mature []*escrowOutput
	for _, e := range s.state.Escrows {
		if !e.Done && e.Dead == "" && e.Claim == "" && e.DAA+csv+claimMaturityMargin <= s.daa {
			mature = append(mature, e)
		}
	}
	if len(mature) == 0 {
		return
	}
	sortEscrows(mature)
	if len(mature) < maxClaimInputs && s.daa < mature[0].DAA+csv+claimPartialAfterDAA {
		return
	}
	batch := mature[:min(len(mature), s.claimBatchLimit())]
	live := batch[:0]
	for _, e := range batch {
		block, err := s.rpc.GetBlock(e.Block, false)
		if err != nil {
			return
		}
		if block.VerboseData == nil || !block.VerboseData.IsChainBlock {
			e.Dead = "source block left the selected chain"
			continue
		}
		live = append(live, e)
	}
	if len(live) == 0 {
		s.saveLocked() //nolint:errcheck
		return
	}
	s.submitClaimLocked(live, false)
}

// sortEscrows orders outputs oldest first, always the same way, so a rebuilt claim keeps its ID.
func sortEscrows(outputs []*escrowOutput) {
	slices.SortFunc(outputs, func(a, b *escrowOutput) int {
		return cmp.Or(cmp.Compare(a.DAA, b.DAA), cmp.Compare(a.Txid, b.Txid), cmp.Compare(a.Index, b.Index))
	})
}

// claimBatchLimit shrinks after a refused batch so a single bad output is isolated.
func (s *serviceRelay) claimBatchLimit() int {
	if s.claimLimit <= 0 || s.claimLimit > maxClaimInputs {
		return maxClaimInputs
	}
	return s.claimLimit
}

// submitClaimLocked builds, signs and submits one claim; `resend` marks a rebuilt in-flight claim.
func (s *serviceRelay) submitClaimLocked(batch []*escrowOutput, resend bool) {
	var total uint64
	inputs := make([]map[string]any, 0, len(batch))
	for _, e := range batch {
		total += e.Amount
		inputs = append(inputs, map[string]any{"txid": e.Txid, "index": e.Index, "amount": e.Amount, "daa": e.DAA})
	}
	fee := claimFeeSompi(len(batch))
	if total <= fee {
		return
	}
	v, err := s.verifier.call(map[string]any{"op": "claim", "inputs": inputs, "csv": s.verifier.identity.EscrowCsv})
	if err != nil {
		s.warnOnce("claim-build", "escrow claim could not be built", "error", err)
		return
	}
	tx := &w.RpcTransaction{Version: 0, SubnetworkId: "0000000000000000000000000000000000000000"}
	for _, in := range v.ClaimInputs {
		tx.Inputs = append(tx.Inputs, &w.RpcTransactionInput{PreviousOutpoint: &w.RpcOutpoint{TransactionId: in.Txid, Index: in.Index},
			SignatureScript: in.SignatureScript, Sequence: in.Sequence, SigOpCount: in.SigOpCount})
	}
	for _, out := range v.ClaimOutputs {
		tx.Outputs = append(tx.Outputs, &w.RpcTransactionOutput{Amount: out.Amount, ScriptPublicKey: &w.RpcScriptPublicKey{Version: out.Version, ScriptPublicKey: out.Script}})
	}
	_, err = s.rpc.SubmitTransaction(tx)
	s.settleClaimLocked(batch, v.Txid, total-fee, resend, err)
}

// settleClaimLocked applies the node's answer to the claim `txid` of `batch`.
func (s *serviceRelay) settleClaimLocked(batch []*escrowOutput, txid string, amount uint64, resend bool, err error) {
	var refusal *keryxrpc.RejectedError
	refused := errors.As(err, &refusal)
	has := func(text string) bool { return refused && strings.Contains(refusal.Reason, text) }
	switch {
	case err == nil:
		for _, e := range batch {
			e.Claim, e.ClaimDAA = txid, s.daa
		}
		s.claimLimit = 0
		s.info("escrow claim submitted", "txid", txid, "outputs", len(batch), "amount_krx", float64(amount)/1e8, "resend", resend)
	case has("already accepted"):
		for _, e := range batch {
			e.Done = true
		}
		s.info("escrow claim confirmed", "txid", txid, "outputs", len(batch))
	case !refused || has("in the mempool") || has("mempool because it's full"):
		// Nothing is settled: the claim is tried again.
		s.warnOnce("claim-wait:"+txid, "escrow claim still pending", "txid", txid, "error", err)
	case resend && (has("orphan") || has("UTXO entry")):
		// The outputs are gone: the claim was mined, or they were burned.
		for _, e := range batch {
			e.Done = true
		}
		s.info("escrow claim settled, its outputs are spent", "txid", txid, "outputs", len(batch))
	case resend:
		s.warnOnce("claim-refused:"+txid, "escrow claim refused, it will be sent again", "txid", txid, "error", err)
	case len(batch) == 1:
		batch[0].Dead = err.Error()
		s.api.logger.Warnw("escrow output cannot be claimed", "outpoint", batch[0].key(), "error", err)
	default:
		s.claimLimit = max(1, len(batch)/2)
		s.warnOnce("claim-split", "escrow claim refused, retrying with smaller batches", "error", err)
	}
	s.saveLocked() //nolint:errcheck
}

// resendClaimsLocked rebuilds the claims still unconfirmed after claimResubmitDAA; a claim is
// deterministic, so the node either reports it already accepted or takes it again.
func (s *serviceRelay) resendClaimsLocked() {
	groups := make(map[string][]*escrowOutput)
	for _, e := range s.state.Escrows {
		if e.Claim != "" && !e.Done && e.ClaimDAA+claimResubmitDAA <= s.daa {
			groups[e.Claim] = append(groups[e.Claim], e)
		}
	}
	for _, batch := range groups {
		sortEscrows(batch)
		s.submitClaimLocked(batch, true)
	}
}

// pruneEscrowsLocked forgets settled outputs once they are well past their CSV window.
func (s *serviceRelay) pruneEscrowsLocked() {
	if s.verifier == nil {
		return
	}
	csv := s.verifier.identity.EscrowCsv
	for k, e := range s.state.Escrows {
		if (e.Done || e.Dead != "") && e.DAA+2*csv+claimPartialAfterDAA < s.daa {
			delete(s.state.Escrows, k)
		}
	}
}

// escrowBackfill walks the selected chain backwards to find escrow outputs minted before tracking.
type escrowBackfill struct {
	Next    string `json:"next"`
	StopDAA uint64 `json:"stop_daa"`
	Done    bool   `json:"done,omitempty"`
	// Gap marks a walk started for skipped blocks; Config is the configured depth it also covers.
	Gap    bool   `json:"gap,omitempty"`
	Config uint64 `json:"config,omitempty"`
}

func (b *escrowBackfill) configured() uint64 {
	if b.Gap {
		return b.Config
	}
	return b.StopDAA
}

// startGapWalkLocked walks the skipped blocks when the lookup is off or failed.
func (s *serviceRelay) startGapWalkLocked() {
	if s.state.EscrowGap == 0 || (s.lookup != nil && !s.lookup.failed) {
		return
	}
	next := &escrowBackfill{Next: s.state.Cursor, StopDAA: s.state.EscrowGap, Gap: true, Config: s.backfillDAA}
	b := s.state.Backfill
	if b != nil && !b.Done {
		next.StopDAA = min(next.StopDAA, b.StopDAA)
	}
	if s.backfillDAA != 0 && (b == nil || b.configured() != s.backfillDAA) {
		next.StopDAA = min(next.StopDAA, s.backfillDAA)
	}
	s.state.Backfill, s.state.EscrowGap = next, 0
	s.info("escrow backfill started", "stop_daa", next.StopDAA)
}

// backfillSteps bounds the chain blocks read per poll.
const backfillSteps = 200

func (s *serviceRelay) backfillEscrowsLocked() {
	if s.verifier == nil || s.verifier.identity.EscrowScript == "" || s.state.Cursor == "" {
		return
	}
	s.startGapWalkLocked()
	b := s.state.Backfill
	if s.backfillDAA == 0 && (b == nil || !b.Gap) {
		return
	}
	if b == nil || (b.Done && s.backfillDAA != 0 && b.configured() != s.backfillDAA) {
		b = &escrowBackfill{Next: s.state.Cursor, StopDAA: s.backfillDAA}
		s.state.Backfill = b
		s.info("escrow backfill started", "stop_daa", b.StopDAA)
	}
	if b.Done {
		return
	}
	for i := 0; i < backfillSteps && b.Next != ""; i++ {
		block, err := s.rpc.GetBlock(b.Next, true)
		if err != nil || block.Header == nil || block.VerboseData == nil {
			return
		}
		if block.Header.DaaScore < b.StopDAA {
			b.Next = ""
			break
		}
		s.recordEscrowLocked(block)
		b.Next = block.VerboseData.SelectedParentHash
	}
	if b.Next == "" {
		b.Done = true
		v := s.escrowViewLocked()
		s.info("escrow backfill finished", "stop_daa", b.StopDAA, "outputs", v.tracked, "locked_krx", float64(v.lockedSompi)/1e8)
	}
	s.saveLocked() //nolint:errcheck
}
