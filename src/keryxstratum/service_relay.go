package keryxstratum

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go.uber.org/zap"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kaspanet/kaspad/app/appmessage"
	"github.com/kaspanet/kaspad/domain/consensus/utils/consensushashing"
	"github.com/keryx-labs/keryx-stratum-bridge/src/gostratum"
	"github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc"
	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
	"golang.org/x/crypto/blake2b"
	"google.golang.org/protobuf/proto"
)

const maxServiceTasks = 1024

// Request horizon + audit span + maximum H16 opening backlog, from the pinned node.
const serviceRetentionDAA = 72_000 + 270_000 + 36_000

type drawSighting struct {
	key   string
	polls int
}

// stableDrawPolls is how many consecutive polls must list a draw before its opening is asked:
// a fresh seed block can still be reorged out.
const stableDrawPolls = 2

// openingRetry is how long a worker gets to return an audit opening before it is asked again.
const openingRetry = 3 * time.Minute

// pendingRequestHorizonDAA mirrors the node's SERVICE_LEDGER_HORIZON_DAA.
const pendingRequestHorizonDAA = 72_000

// requestServable reports whether a worker may answer a request: awaited by the node, or not
// yet accepted on chain and not closed for this identity.
func requestServable(window uint64, present, closed bool, daa uint64) bool {
	return requestOpen(window, present, daa) || (!present && !closed)
}

// requestOpen reports whether a node await status admits an answer; a zero window end means
// the request is pending and its audit is not armed yet.
func requestOpen(window uint64, present bool, daa uint64) bool {
	return present && (window == 0 || window > daa)
}

// servableLocked applies requestServable to a retained request. From First Contact only the
// miners drawn for a request may answer it, so it must be listed as awaited.
func (s *serviceRelay) servableLocked(t *relayTask, ledger awaitLedger, daa uint64) bool {
	window, present := ledger.active[t.ID]
	if ledger.undrawn[t.ID] || s.firstContact(t.DAA) {
		return requestOpen(window, present, daa)
	}
	return requestServable(window, present, ledger.closed[t.ID], daa)
}

func (s *serviceRelay) firstContact(daa uint64) bool {
	return s.verifier != nil && s.verifier.identity.firstContact(daa)
}

// awaitLedger is the node's status of each request it knows.
type awaitLedger struct {
	active  map[string]uint64
	closed  map[string]bool
	undrawn map[string]bool
}

func newAwaitLedger(r *w.GetAwaitedOpeningsResponseMessage) awaitLedger {
	l := awaitLedger{active: make(map[string]uint64), closed: make(map[string]bool), undrawn: make(map[string]bool)}
	for _, a := range r.AwaitedRequests {
		l.active[a.RequestHash] = a.WindowEndDaa
	}
	for _, h := range r.ClosedRequests {
		l.closed[h] = true
	}
	for _, h := range r.UndrawnRequests {
		l.undrawn[h] = true
	}
	return l
}

type relayTask struct {
	ID              string                   `json:"id"`
	Payload         string                   `json:"payload"` // encrypted on-chain request, never the plaintext prompt
	DAA             uint64                   `json:"daa"`
	Owner           string                   `json:"owner,omitempty"` // authenticated worker identity, stable across reconnects
	Sent            []string                 `json:"sent,omitempty"`  // workers the request was sent to
	ResponseID      string                   `json:"response_id,omitempty"`
	AnswerDigest    string                   `json:"answer_digest,omitempty"`
	Model           string                   `json:"model,omitempty"`
	Split           bool                     `json:"split,omitempty"` // the prompt was sent in parts
	ResponsePayload string                   `json:"response_payload,omitempty"`
	PhaseRoots      map[string]string        `json:"phase_roots,omitempty"`
	DrawBlock       string                   `json:"draw_block,omitempty"`
	Draw            *w.AwaitedOpeningMessage `json:"draw,omitempty"`
}
type relayTX struct {
	TX       *appmessage.RPCTransaction `json:"tx"`
	Task     string                     `json:"task"`
	Deadline uint64                     `json:"deadline"`
	Kind     string                     `json:"kind"`
	Digest   string                     `json:"digest"`
}
type chainPoint struct {
	Hash string `json:"hash"`
	DAA  uint64 `json:"daa"`
}
type relayState struct {
	Version  int                      `json:"version"`
	Escrow   string                   `json:"escrow"`
	Identity string                   `json:"identity"`
	Cursor   string                   `json:"cursor"`
	Tasks    map[string]*relayTask    `json:"tasks"`
	Pending  map[string]*relayTX      `json:"pending"`
	Chain    []chainPoint             `json:"chain"`
	Escrows  map[string]*escrowOutput `json:"escrows,omitempty"`
	Backfill *escrowBackfill          `json:"backfill,omitempty"`
	// EscrowGap is the DAA from which chain blocks were skipped and their escrow outputs not looked up yet.
	EscrowGap uint64 `json:"escrow_gap,omitempty"`
}

type serviceRelay struct {
	mu       sync.Mutex
	api      *KeryxApi
	rpc      *keryxrpc.Client // independent stream: service polling does not queue behind shares
	verifier *protocolVerifier
	clients  *clientListener
	path     string
	state    relayState
	awaitLedger
	// prompts holds the sealed prompts (hex) of unanswered requests sent in parts.
	prompts     map[string]string
	lastSent    map[string]time.Time
	lastSubmit  map[string]time.Time
	seenAt      map[string]time.Time
	sentAt      map[string]time.Time
	answeredAt  map[string]time.Time
	lastClaim   time.Time
	backfillDAA uint64
	lookup      *escrowLookup
	claimLimit  int
	// drawSeen counts the consecutive polls that listed the same draw of a response.
	drawSeen map[string]drawSighting
	// traces is nil unless trace records are kept.
	traces *traceStore
	// helpers are the `task#worker` pairs asked to open an audit in place of its owner.
	helpers map[string]bool
	// openingRefused is when a worker last failed an opening, by `draw#worker`.
	openingRefused   map[string]time.Time
	verifierRestarts int
	// lastRequest is the most recently observed request, shown by the dashboard.
	lastRequest string
	lastGood    time.Time
	daa         uint64
	err         string
}

func newServiceRelay(api *KeryxApi, verifier *protocolVerifier, path string) (*serviceRelay, error) {
	if path == "" {
		return nil, fmt.Errorf("service_state_file is required")
	}
	s := &serviceRelay{api: api, rpc: keryxrpc.NewClient(api.address), verifier: verifier, path: path,
		lastSent: make(map[string]time.Time), lastSubmit: make(map[string]time.Time),
		seenAt: make(map[string]time.Time), sentAt: make(map[string]time.Time), answeredAt: make(map[string]time.Time)}
	s.state = relayState{Version: 1, Escrow: verifier.identity.Pubkey, Identity: verifier.identity.Identity,
		Tasks: make(map[string]*relayTask), Pending: make(map[string]*relayTX)}
	info, statErr := os.Stat(path)
	if statErr == nil && info.Size() > 64*1024*1024 {
		return nil, fmt.Errorf("service state exceeds size limit")
	}
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) > 64*1024*1024 {
			return nil, fmt.Errorf("service state exceeds size limit")
		}
		if err = json.Unmarshal(data, &s.state); err != nil {
			return nil, fmt.Errorf("invalid service state; refusing to discard obligations")
		}
		if s.state.Version != 1 || s.state.Escrow != verifier.identity.Pubkey || s.state.Identity != verifier.identity.Identity || s.state.Tasks == nil || s.state.Pending == nil || len(s.state.Tasks) > maxServiceTasks {
			return nil, fmt.Errorf("service state identity/schema mismatch")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	// Older states encoded an empty root path as null. A child path's parent
	// decodes as an empty slice, so both forms must identify the same commitment.
	for _, task := range s.state.Tasks {
		for key, root := range task.PhaseRoots {
			if !strings.HasSuffix(key, ":null") {
				continue
			}
			canonical := strings.TrimSuffix(key, ":null") + ":[]"
			if existing, ok := task.PhaseRoots[canonical]; ok && existing != root {
				return nil, fmt.Errorf("conflicting retained attention root commitments")
			}
			task.PhaseRoots[canonical] = root
			delete(task.PhaseRoots, key)
		}
	}
	for _, pending := range s.state.Pending {
		if pending.Kind == "opening" && strings.HasSuffix(pending.Digest, ":null") {
			pending.Digest = strings.TrimSuffix(pending.Digest, ":null") + ":[]"
		}
	}
	return s, nil
}

func (s *serviceRelay) saveLocked() error {
	data, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	if len(data) > 64*1024*1024 {
		return fmt.Errorf("service state exceeds size limit")
	}
	if err = os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(s.path+".tmp", s.path)
	}
	return err
}

func (s *serviceRelay) ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err == "" && !s.lastGood.IsZero() && time.Since(s.lastGood) < 30*time.Second
}

func (s *serviceRelay) Start(ctx context.Context) {
	if s.lookup != nil {
		go s.lookupEscrows(ctx, lookupRetryDelay)
	}
	go func() {
		defer s.rpc.Close()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			err := s.poll()
			s.mu.Lock()
			if err != nil {
				s.err = err.Error()
			} else {
				s.err = ""
				s.lastGood = time.Now()
			}
			s.mu.Unlock()
			if err != nil {
				s.api.logger.Warnw("inference service is withholding mining work", "reason", err.Error())
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// Requests seen in a template/selected chain are candidates only. The node's
// GetAwaitedOpenings request ledger is the sole authority to dispatch/sign them.
func (s *serviceRelay) observeLocked(block *w.RpcBlock) error {
	if block == nil || block.Header == nil {
		return fmt.Errorf("missing service block header")
	}
	for i, tx := range block.Transactions {
		if tx == nil || tx.SubnetworkId != subnetworkAiRequest {
			continue
		}
		id, err := requestID(block, i)
		if err != nil {
			return err
		}
		if id == "" {
			continue
		}
		if _, exists := s.state.Tasks[id]; exists {
			continue
		}
		// This is a local decryptability check, not an approval or a miner attestation.
		if _, err = s.verifier.call(map[string]any{"op": "request", "payload": tx.Payload, "request_daa": block.Header.DaaScore}); err != nil {
			continue
		}
		if len(s.state.Tasks) >= maxServiceTasks {
			return fmt.Errorf("service task capacity reached; retain state and stop accepting new work")
		}
		s.state.Tasks[id] = &relayTask{ID: id, Payload: tx.Payload, DAA: block.Header.DaaScore}
		if s.seenAt != nil {
			s.seenAt[id] = time.Now()
		}
		s.lastRequest = id
		s.info("inference request observed", "request", id, "daa", block.Header.DaaScore)
	}
	return nil
}

// requestID returns the ID of transaction `i` of `block`, or "" when only the node can compute it
// and the block does not carry it: the request is then read from the chain block that includes it.
func requestID(block *w.RpcBlock, i int) (string, error) {
	tx := block.Transactions[i]
	if tx.Version != 0 {
		if block.VerboseData != nil && len(block.VerboseData.TransactionIds) == len(block.Transactions) {
			return block.VerboseData.TransactionIds[i], nil
		}
		return "", nil
	}
	app := keryxrpc.BlockToAppMessage(&w.RpcBlock{Header: block.Header, Transactions: []*w.RpcTransaction{tx}})
	domain, err := appmessage.RPCTransactionToDomainTransaction(app.Transactions[0])
	if err != nil {
		return "", fmt.Errorf("invalid node AiRequest transaction")
	}
	return consensushashing.TransactionID(domain).String(), nil
}

// dropUnsentLocked forgets the First Contact requests this identity never served and can no
// longer be drawn for.
func (s *serviceRelay) dropUnsentLocked() {
	for id, t := range s.state.Tasks {
		if t.ResponseID != "" || len(t.Sent) != 0 || !s.firstContact(t.DAA) {
			continue
		}
		_, awaited := s.active[id]
		lapsed := !awaited && !s.undrawn[id] && s.daa > t.DAA+pendingRequestHorizonDAA
		if s.closed[id] || lapsed {
			delete(s.state.Tasks, id)
		}
	}
	for id := range s.prompts {
		if t := s.state.Tasks[id]; t == nil || t.ResponseID != "" {
			delete(s.prompts, id)
		}
	}
}

// sealedPromptLocked returns the sealed prompt (hex) of a request sent in parts, or "" while the
// node does not hold every part.
func (s *serviceRelay) sealedPromptLocked(id string) (string, error) {
	if p := s.prompts[id]; p != "" {
		return p, nil
	}
	sealed, err := s.rpc.GetRequestPrompt(id)
	if err != nil || len(sealed) == 0 {
		return "", err
	}
	if s.prompts == nil {
		s.prompts = make(map[string]string)
	}
	s.prompts[id] = hex.EncodeToString(sealed)
	return s.prompts[id], nil
}

func (s *serviceRelay) scanChainLocked(header *w.RpcBlockHeader) error {
	if len(header.Parents) == 0 || len(header.Parents[0].ParentHashes) == 0 {
		return fmt.Errorf("service template has no parents")
	}
	// Choose the same selected parent as consensus: blue work, then hash.
	var selected *w.RpcBlock
	for _, hash := range header.Parents[0].ParentHashes {
		block, err := s.rpc.GetBlock(hash, true)
		if err != nil {
			return err
		}
		if selected == nil || moreBlueWork(block, selected) {
			selected = block
		}
	}
	if selected.VerboseData == nil {
		return fmt.Errorf("selected parent has no verbose data")
	}
	head := selected.VerboseData.Hash
	if head == s.state.Cursor {
		return nil
	}
	if selected.Header != nil {
		s.forgetLapsedCursorLocked(selected.Header.DaaScore)
	}
	current := selected
	var added []chainPoint
	reached := false
	retained := make(map[string]bool)
	for _, point := range s.state.Chain {
		retained[point.Hash] = true
	}
	for i := 0; i < 2048; i++ {
		if current.Header == nil || current.VerboseData == nil {
			return fmt.Errorf("incomplete service chain block")
		}
		hash := current.VerboseData.Hash
		if hash == s.state.Cursor || retained[hash] {
			reached = true
			break
		}
		if err := s.observeLocked(current); err != nil {
			return err
		}
		s.recordEscrowLocked(current)
		// Requests may be in a merged block, blue or red, rather than in the selected-chain block.
		for _, merged := range mergedHashes(current.VerboseData) {
			if merged == hash || merged == current.VerboseData.SelectedParentHash {
				continue
			}
			b, err := s.rpc.GetBlock(merged, true)
			if err != nil {
				return err
			}
			if err = s.observeLocked(b); err != nil {
				return err
			}
		}
		added = append(added, chainPoint{Hash: hash, DAA: current.Header.DaaScore})
		if s.state.Cursor == "" && i >= 127 {
			reached = true
			break
		}
		parent := current.VerboseData.SelectedParentHash
		if parent == "" {
			reached = s.state.Cursor == ""
			break
		}
		var err error
		current, err = s.rpc.GetBlock(parent, true)
		if err != nil {
			return err
		}
	}
	if !reached {
		return fmt.Errorf("service checkpoint is beyond the bounded chain scan; restore/reconcile state before resuming")
	}
	// Remove the old fork suffix before retaining draw-seed candidates.
	if s.state.Cursor != "" && len(added) > 0 {
		ancestor := current.VerboseData.Hash
		for i, p := range s.state.Chain {
			if p.Hash == ancestor {
				s.state.Chain = s.state.Chain[:i+1]
				break
			}
		}
	}
	for i := len(added) - 1; i >= 0; i-- {
		s.state.Chain = append(s.state.Chain, added[i])
	}
	if len(s.state.Chain) > 8192 {
		s.state.Chain = s.state.Chain[len(s.state.Chain)-8192:]
	}
	s.state.Cursor = head
	return nil
}

// forgetLapsedCursorLocked restarts the scan from the tip once every obligation the checkpoint
// covered is over.
func (s *serviceRelay) forgetLapsedCursorLocked(daa uint64) {
	n := len(s.state.Chain)
	if s.state.Cursor == "" || n == 0 || s.state.Chain[n-1].DAA+serviceRetentionDAA >= daa {
		return
	}
	s.info("chain scan restarted from the tip", "last_daa", s.state.Chain[n-1].DAA, "daa", daa)
	s.skippedChainLocked(s.state.Chain[n-1].DAA)
	s.state.Cursor, s.state.Chain = "", nil
}

// mergedHashes lists the merge set of a block, blue then red.
func mergedHashes(v *w.RpcBlockVerboseData) []string {
	return append(slices.Clone(v.MergeSetBluesHashes), v.MergeSetRedsHashes...)
}

func moreBlueWork(a, b *w.RpcBlock) bool {
	if a.Header == nil || a.VerboseData == nil {
		return false
	}
	if b.Header == nil || b.VerboseData == nil {
		return true
	}
	aw, bw := strings.TrimLeft(a.Header.BlueWork, "0"), strings.TrimLeft(b.Header.BlueWork, "0")
	if len(aw) != len(bw) {
		return len(aw) > len(bw)
	}
	if aw != bw {
		return aw > bw
	}
	return a.VerboseData.Hash > b.VerboseData.Hash
}

func (s *serviceRelay) poll() error {
	if err := s.verifier.ensure(); err != nil {
		return err
	}
	if n := s.verifier.restartCount(); n != s.verifierRestarts {
		s.verifierRestarts = n
		s.api.logger.Warnw("protocol verifier was restarted", "restarts", n)
	}
	template, err := s.rpc.GetBlockTemplate(s.api.payoutAddress, s.api.coinbaseExtra(nil))
	if err != nil {
		return err
	}
	if template.Block == nil || template.Block.Header == nil || (!template.IsSynced && !s.api.mineWhenNotSynced) {
		return fmt.Errorf("service node is not synced")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.daa = template.Block.Header.DaaScore
	for id, t := range s.state.Tasks {
		if s.daa > t.DAA && s.daa-t.DAA > serviceRetentionDAA && t.Draw == nil {
			delete(s.state.Tasks, id)
			for k := range s.lastSent {
				if strings.HasPrefix(k, id) {
					delete(s.lastSent, k)
				}
			}
		}
	}
	s.traces.prune(func(id string) bool { return s.state.Tasks[id] != nil })
	for k := range s.helpers {
		if id, _, _ := strings.Cut(k, "#"); s.state.Tasks[id] == nil {
			delete(s.helpers, k)
		}
	}
	for k, at := range s.openingRefused {
		if time.Since(at) > openingRefusedFor {
			delete(s.openingRefused, k)
		}
	}
	if err = s.observeLocked(template.Block); err != nil {
		return err
	}
	if err = s.scanChainLocked(template.Block.Header); err != nil {
		return err
	}
	hashes := make([]string, 0, len(s.state.Tasks))
	for h := range s.state.Tasks {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	ledger, err := s.nodeObligationsLocked(hashes)
	if err != nil {
		return err
	}
	if !ledger.RequestsChecked {
		return fmt.Errorf("node has not checked inference obligations")
	}
	s.daa = ledger.VirtualDaaScore
	s.awaitLedger = newAwaitLedger(ledger)
	s.dropUnsentLocked()
	for _, t := range s.state.Tasks {
		t.Draw = nil
	}
	for _, o := range ledger.Openings {
		if o.EscrowPubkey != s.state.Escrow {
			continue
		}
		var task *relayTask
		for _, t := range s.state.Tasks {
			if t.ResponseID == o.ResponseTxid {
				task = t
				break
			}
		}
		if task == nil {
			s.warnOnce("unknown-opening:"+o.ResponseTxid, "node awaits an opening with no retained worker/trace receipt", "response", o.ResponseTxid)
			continue
		}
		if o.DeadlineDaa <= s.daa {
			s.warnOnce("expired:"+o.ResponseTxid, "inference audit deadline expired", "request", task.ID, "response", task.ResponseID, "deadline_daa", o.DeadlineDaa)
			continue
		}
		task.Draw = o
		if s.drawSeen == nil {
			s.drawSeen = make(map[string]drawSighting)
		}
		seen := s.drawSeen[task.ResponseID]
		if seen.key == openingKey(o) {
			seen.polls++
		} else {
			seen = drawSighting{key: openingKey(o), polls: 1}
		}
		s.drawSeen[task.ResponseID] = seen
		if task.DrawBlock == "" || drawSeed(task.DrawBlock, task.ResponseID) != o.Seed {
			task.DrawBlock = ""
			for _, p := range s.state.Chain {
				if p.DAA >= o.AcceptedDaa && drawSeed(p.Hash, task.ResponseID) == o.Seed {
					task.DrawBlock = p.Hash
					break
				}
			}
		}
		if task.DrawBlock == "" {
			// The seed block may still be reorged out: wait for a later poll.
			task.Draw = nil
			continue
		}
	}
	if err = s.saveLocked(); err != nil {
		return err
	}
	// Persist all prepared envelopes before sending them; retries reuse identical bytes.
	if err = s.submitLocked(); err != nil {
		return err
	}
	s.readLookupLocked()
	s.backfillEscrowsLocked()
	s.claimLocked()
	s.pruneEscrowsLocked()
	return s.dispatchLocked()
}

func drawSeed(block, response string) string {
	a, ea := hex.DecodeString(block)
	b, eb := hex.DecodeString(response)
	if ea != nil || eb != nil || len(a) != 32 || len(b) != 32 {
		return ""
	}
	h, _ := blake2b.New256(nil)
	h.Write([]byte("KeryxTraceDrawV1"))
	h.Write(a)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *serviceRelay) workerLocked(owner, model string, busy map[string]bool) *gostratum.StratumContext {
	s.clients.clientLock.RLock()
	defer s.clients.clientLock.RUnlock()
	var selected *gostratum.StratumContext
	for _, cl := range s.clients.clients {
		if !cl.Connected() || !cl.IsAuthorized() || busy[cl.WorkerName] || (owner != "" && cl.WorkerName != owner) {
			continue
		}
		st := GetMiningState(cl)
		st.challengeLock.Lock()
		ok := st.capabilitiesReady
		st.challengeLock.Unlock()
		if !ok || !st.HasDeclaredModel(model) {
			continue
		}
		if selected == nil || cl.Id < selected.Id {
			selected = cl
		}
	}
	return selected
}

// workersForLocked returns the connected authorized workers that declared `model`.
func (s *serviceRelay) workersForLocked(model string) []*gostratum.StratumContext {
	s.clients.clientLock.RLock()
	defer s.clients.clientLock.RUnlock()
	var out []*gostratum.StratumContext
	for _, cl := range s.clients.clients {
		if !cl.Connected() || !cl.IsAuthorized() {
			continue
		}
		st := GetMiningState(cl)
		st.challengeLock.Lock()
		ready := st.capabilitiesReady
		st.challengeLock.Unlock()
		if ready && st.HasDeclaredModel(model) {
			out = append(out, cl)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// servingLocked reports whether `worker` holds a request it has not answered yet.
func (s *serviceRelay) servingLocked(worker string) bool {
	for h, t := range s.state.Tasks {
		if t.Owner != worker || t.ResponseID != "" {
			continue
		}
		if s.servableLocked(t, s.awaitLedger, s.daa) && !s.lastSent[h].IsZero() {
			return true
		}
	}
	return false
}

// openingsBuiltLocked reports whether verified openings for draw `key` already await publication.
func (s *serviceRelay) openingsBuiltLocked(key string) bool {
	for _, p := range s.state.Pending {
		if p.Kind == "opening" && p.Digest == key {
			return true
		}
	}
	return false
}

// openingRefusedFor is how long a worker that failed an opening is passed over for another one.
const openingRefusedFor = 30 * time.Minute

// openingWorkerLocked picks the worker asked for the audit of `t`: its owner, or another worker of
// the model holding the kept record when the owner is away or failed.
func (s *serviceRelay) openingWorkerLocked(t *relayTask) *gostratum.StratumContext {
	key := openingKey(t.Draw)
	owner := s.workerLocked(t.Owner, t.Model, nil)
	if owner != nil && s.openingRefused[key+"#"+owner.WorkerName].IsZero() {
		return owner
	}
	if !s.traces.has(t.ID) {
		return owner
	}
	helpers := slices.DeleteFunc(s.workersForLocked(t.Model), func(c *gostratum.StratumContext) bool {
		return c.WorkerName == t.Owner || !s.openingRefused[key+"#"+c.WorkerName].IsZero() || s.servingLocked(c.WorkerName)
	})
	if helper := s.leastLoadedLocked(helpers); helper != nil {
		return helper
	}
	return owner
}

// leastLoadedLocked picks the worker with the fewest unanswered requests and open audits.
func (s *serviceRelay) leastLoadedLocked(workers []*gostratum.StratumContext) *gostratum.StratumContext {
	var best *gostratum.StratumContext
	bestLoad := 0
	for _, c := range workers {
		load := 0
		for _, t := range s.state.Tasks {
			if t.Owner == c.WorkerName && (t.ResponseID == "" || t.Draw != nil) {
				load++
			}
		}
		if best == nil || load < bestLoad {
			best, bestLoad = c, load
		}
	}
	return best
}

func (s *serviceRelay) dispatchLocked() error {
	keys := make([]string, 0, len(s.state.Tasks))
	for h := range s.state.Tasks {
		keys = append(keys, h)
	}
	sort.Strings(keys)
	for _, h := range keys {
		t := s.state.Tasks[h]
		if !s.servableLocked(t, s.awaitLedger, s.daa) || t.ResponseID != "" {
			continue
		}
		v, err := s.verifier.call(map[string]any{"op": "request", "payload": t.Payload, "request_daa": t.DAA})
		if err != nil {
			return err
		}
		if v.Split {
			t.Split = true
			sealed, err := s.sealedPromptLocked(h)
			if err != nil {
				s.warnOnce("prompt:"+h, "sealed prompt unavailable", "request", h, "error", err)
			}
			if sealed == "" {
				continue
			}
			if v, err = s.verifier.call(map[string]any{"op": "request", "payload": t.Payload, "sealed": sealed, "request_daa": t.DAA}); err != nil {
				s.warnOnce("prompt:"+h, "sealed prompt cannot be opened", "request", h, "error", err)
				continue
			}
		}
		t.Model = v.Model
		var cl *gostratum.StratumContext
		workers := s.workersForLocked(v.Model)
		for _, c := range workers {
			if c.WorkerName == t.Owner {
				cl = c
			}
		}
		if cl == nil {
			cl = s.leastLoadedLocked(workers)
			if cl != nil && t.Owner != "" {
				s.info("inference request reassigned", "request", h, "from", t.Owner, "to", cl.WorkerName)
			}
		}
		if cl == nil {
			continue
		}
		conn := fmt.Sprintf("%s#%d", h, cl.Id)
		if _, done := s.lastSent[conn]; done {
			continue
		}
		if t.Owner != cl.WorkerName {
			t.Owner = cl.WorkerName
			t.Sent = append(t.Sent, cl.WorkerName)
			if err = s.saveLocked(); err != nil {
				return err
			}
		}
		trace := map[string]any{"tier": v.Tier, "chain": true, "attention": true, "prompt_len": v.PromptLen}
		if s.traces != nil {
			trace["upload"] = s.traces.uploadURL(cl.WorkerName, t.ID)
		}
		ext := map[string]any{"trace": trace}
		if err = cl.Send(gostratum.NewEvent("", "mining.ai_request", []any{t.ID, t.ID, t.ID, v.Model, v.Prompt, v.MaxTokens, v.Reward, ext})); err != nil {
			continue
		}
		s.lastSent[conn] = time.Now()
		s.lastSent[h] = time.Now()
		if s.sentAt != nil {
			if _, ok := s.sentAt[h]; !ok {
				s.sentAt[h] = time.Now()
			}
		}
		s.info("inference request sent", "request", h, "worker", cl.WorkerName, "tier", v.Tier, "since_observed", since(s.seenAt, h))
	}
	// Inference first: a worker with an unanswered request gets no audit work.
	for _, h := range keys {
		t := s.state.Tasks[h]
		if t.Draw == nil {
			continue
		}
		cl := s.openingWorkerLocked(t)
		if cl != nil && s.servingLocked(cl.WorkerName) {
			continue
		}
		if cl == nil {
			if last, ok := s.lastSent[t.ID+"#owner-missing"]; !ok || time.Since(last) > openingRetry {
				s.lastSent[t.ID+"#owner-missing"] = time.Now()
				s.api.logger.Warnw("audit waits for its worker to reconnect", "request", t.ID, "response", t.ResponseID, "worker", t.Owner, "trace_kept", s.traces.has(t.ID), "deadline_daa", t.Draw.DeadlineDaa)
			}
			continue
		}
		key := openingKey(t.Draw)
		if s.drawSeen[t.ResponseID].key != key || s.drawSeen[t.ResponseID].polls < stableDrawPolls || s.openingsBuiltLocked(key) {
			continue
		}
		last, asked := s.lastSent[key]
		if asked && time.Since(last) < openingRetry {
			continue
		}
		params := []any{t.ID, t.ResponseID, t.Draw.Seed, t.Draw.AttentionPath, "", ""}
		if cl.WorkerName != t.Owner {
			params = append(params[:5], s.traces.recordURL(cl.WorkerName, t.ID), t.Draw.AcceptedDaa)
			if s.helpers == nil {
				s.helpers = make(map[string]bool)
			}
			s.helpers[t.ID+"#"+cl.WorkerName] = true
		}
		if err := cl.Send(gostratum.NewEvent("", "mining.ai_opening", params)); err != nil {
			return err
		}
		if s.sentAt != nil {
			if _, ok := s.sentAt[key]; !ok {
				s.sentAt[key] = time.Now()
			}
		}
		s.info("audit opening requested", "request", t.ID, "response", t.ResponseID, "worker", cl.WorkerName, "pieces", t.Draw.Pieces, "path", t.Draw.AttentionPath, "deadline_daa", t.Draw.DeadlineDaa, "retry", asked)
		s.lastSent[key] = time.Now()
	}
	return nil
}

func openingKey(o *w.AwaitedOpeningMessage) string {
	b := []byte("[]")
	if len(o.AttentionPath) != 0 {
		b, _ = json.Marshal(o.AttentionPath)
	}
	return o.ResponseTxid + ":" + o.Seed + ":" + string(b)
}

func serviceTransaction(network, payload string) (*appmessage.RPCTransaction, string, error) {
	tx := &appmessage.RPCTransaction{SubnetworkID: network, Payload: payload, Inputs: []*appmessage.RPCTransactionInput{}, Outputs: []*appmessage.RPCTransactionOutput{}}
	domain, err := appmessage.RPCTransactionToDomainTransaction(tx)
	if err != nil {
		return nil, "", err
	}
	return tx, consensushashing.TransactionID(domain).String(), nil
}

func (s *serviceRelay) submitLocked() error {
	keys := make([]string, 0, len(s.state.Pending))
	for id := range s.state.Pending {
		keys = append(keys, id)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := s.state.Pending[keys[i]], s.state.Pending[keys[j]]
		if a.Kind != b.Kind {
			return a.Kind == "opening"
		}
		return a.Deadline < b.Deadline
	})
	sent := 0
	for _, id := range keys {
		p := s.state.Pending[id]
		t := s.state.Tasks[p.Task]
		if t == nil || p.Deadline <= s.daa {
			delete(s.state.Pending, id)
			delete(s.lastSubmit, id)
			continue
		}
		if p.Kind == "response" && s.closed[p.Task] {
			delete(s.state.Pending, id)
			delete(s.lastSubmit, id)
			continue
		}
		if w, ok := s.active[p.Task]; p.Kind == "response" && !requestOpen(w, ok, s.daa) {
			continue
		}
		if p.Kind == "opening" && (t.Draw == nil || p.Digest != openingKey(t.Draw)) {
			delete(s.state.Pending, id)
			continue
		}
		if time.Since(s.lastSubmit[id]) < 10*time.Second {
			continue
		}
		if sent >= 4 {
			break
		}
		sent++
		s.lastSubmit[id] = time.Now()
		returnedID, err := s.rpc.SubmitServiceTransaction(p.TX.SubnetworkID, p.TX.Payload)
		if err != nil && (strings.Contains(err.Error(), "already accepted by the consensus") ||
			(p.Kind == "opening" && strings.Contains(err.Error(), "is not awaited"))) {
			delete(s.state.Pending, id)
			delete(s.lastSubmit, id)
			continue
		}
		if err != nil {
			if !strings.Contains(err.Error(), "already") {
				s.api.logger.Warnw("prepared service transaction remains pending", "kind", p.Kind, "txid", id, "error", err)
			}
			continue
		}
		if returnedID != id {
			return fmt.Errorf("node service transaction ID mismatch")
		}
		s.info("service transaction submitted", "kind", p.Kind, "txid", id, "request", p.Task)
		// Mempool admission is not chain acceptance. Keep the envelope for reconciliation.
	}
	return s.saveLocked()
}

// warnOnce logs a warning at most once per key and openingRetry.
func (s *serviceRelay) warnOnce(key, msg string, kv ...any) {
	if s.lastSent == nil {
		return
	}
	if last, ok := s.lastSent["warn:"+key]; ok && time.Since(last) < openingRetry {
		return
	}
	s.lastSent["warn:"+key] = time.Now()
	if s.api != nil && s.api.logger != nil {
		s.api.logger.Warnw(msg, kv...)
	}
}

// submitNowLocked publishes a prepared envelope at once; failures are retried by the poll loop.
func (s *serviceRelay) submitNowLocked(id string) {
	p := s.state.Pending[id]
	if p == nil || s.rpc == nil {
		return
	}
	if s.lastSubmit != nil {
		s.lastSubmit[id] = time.Now()
	}
	returned, err := s.rpc.SubmitServiceTransaction(p.TX.SubnetworkID, p.TX.Payload)
	if err == nil && returned == id {
		s.info("service transaction submitted", "kind", p.Kind, "txid", id, "request", p.Task)
	}
}

func (s *serviceRelay) info(msg string, kv ...any) {
	if s.api != nil && s.api.logger != nil {
		s.api.logger.Infow(msg, kv...)
	}
}

// since returns the time elapsed since m[key], or zero when unknown.
func since(m map[string]time.Time, key string) time.Duration {
	if at, ok := m[key]; ok {
		return time.Since(at).Round(time.Millisecond)
	}
	return 0
}

func relayError(ctx *gostratum.StratumContext, event gostratum.JsonRpcEvent, code int, message string) error {
	if ctx.Logger != nil {
		ctx.Logger.Warn("worker message refused", zap.String("method", string(event.Method)), zap.Int("code", code), zap.String("reason", message))
	}
	return ctx.Reply(gostratum.JsonRpcResponse{Id: event.Id, Result: nil, Error: []any{code, message, nil}})
}

func (s *serviceRelay) HandleAnswer(ctx *gostratum.StratumContext, event gostratum.JsonRpcEvent) error {
	if !ctx.IsAuthorized() || len(event.Params) != 6 {
		return relayError(ctx, event, 24, "authorized traced response required")
	}
	p := make([]string, 5)
	for i := range p {
		var ok bool
		p[i], ok = event.Params[i].(string)
		if !ok {
			return relayError(ctx, event, 20, "invalid response fields")
		}
	}
	arrived := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.info("inference answer arrived", "request", p[1], "worker", ctx.WorkerName, "since_sent", since(s.sentAt, p[1]), "lock_wait", time.Since(arrived).Round(time.Millisecond))
	t := s.state.Tasks[p[1]]
	if t == nil || (t.Owner != ctx.WorkerName && !slices.Contains(t.Sent, ctx.WorkerName)) || p[0] != workerLogin(ctx) || p[2] != t.ID || p[3] != t.Model {
		return relayError(ctx, event, 24, "response does not belong to this worker/request/model")
	}
	raw, err := json.Marshal(event.Params)
	if err != nil {
		return relayError(ctx, event, 20, "invalid response")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if t.ResponseID != "" {
		if t.AnswerDigest != digest {
			return relayError(ctx, event, 22, "already answered by another worker")
		}
		if err := s.saveLocked(); err != nil {
			s.err = "cannot persist prepared response"
			return relayError(ctx, event, 46, "response persistence failed")
		}
		return ctx.Reply(gostratum.NewResponse(event, true, nil))
	}
	ledger, err := s.nodeObligationsLocked([]string{t.ID})
	if err != nil || !ledger.RequestsChecked {
		return relayError(ctx, event, 46, "node obligation check unavailable")
	}
	status := newAwaitLedger(ledger)
	deadline, awaited := status.active[t.ID]
	if !s.servableLocked(t, status, ledger.VirtualDaaScore) {
		return relayError(ctx, event, 21, "request is not currently awaited")
	}
	if deadline == 0 {
		deadline = t.DAA + pendingRequestHorizonDAA
	}
	extBytes, _ := json.Marshal(event.Params[5])
	var ext struct {
		Trace string `json:"trace"`
		Body  string `json:"body"`
	}
	if json.Unmarshal(extBytes, &ext) != nil {
		return relayError(ctx, event, 20, "invalid trace extension")
	}
	sealed := ""
	if t.Split {
		if sealed, err = s.sealedPromptLocked(t.ID); err != nil || sealed == "" {
			return relayError(ctx, event, 46, "sealed prompt unavailable")
		}
	}
	v, err := s.verifier.call(map[string]any{"op": "answer", "payload": t.Payload, "sealed": sealed, "request": t.ID, "text": p[4], "trace": ext.Trace, "body": ext.Body, "daa": ledger.VirtualDaaScore, "request_daa": t.DAA})
	if err != nil {
		if !s.verifier.healthy() {
			// Not the worker's fault: the request is sent again once the verifier is back.
			delete(s.lastSent, fmt.Sprintf("%s#%d", t.ID, ctx.Id))
		}
		return relayError(ctx, event, 20, "answer/trace verification failed")
	}
	tx, id, err := serviceTransaction(subnetworkAiResponse, v.Payload)
	if err != nil {
		return relayError(ctx, event, 20, "invalid signed response")
	}
	t.ResponseID = id
	t.Owner = ctx.WorkerName
	t.AnswerDigest = digest
	t.ResponsePayload = v.Payload
	if s.answeredAt != nil {
		s.answeredAt[t.ID] = time.Now()
	}
	s.info("inference answer received", "request", t.ID, "worker", ctx.WorkerName, "response", id, "since_sent", since(s.sentAt, t.ID), "since_observed", since(s.seenAt, t.ID))
	s.state.Pending[id] = &relayTX{TX: tx, Task: t.ID, Deadline: deadline, Kind: "response", Digest: digest}
	if err = s.saveLocked(); err != nil {
		s.err = "cannot persist prepared response"
		return relayError(ctx, event, 46, "response persistence failed")
	}
	if awaited {
		s.submitNowLocked(id)
	}
	return ctx.Reply(gostratum.NewResponse(event, true, nil))
}

func (s *serviceRelay) HandleOpening(ctx *gostratum.StratumContext, event gostratum.JsonRpcEvent) error {
	if !ctx.IsAuthorized() || len(event.Params) != 6 {
		return relayError(ctx, event, 24, "authorized opening required")
	}
	get := func(i int) string { v, _ := event.Params[i].(string); return v }
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.state.Tasks[get(1)]
	if t == nil || (t.Owner != ctx.WorkerName && !s.helpers[t.ID+"#"+ctx.WorkerName]) || get(0) != workerLogin(ctx) || get(2) != t.ResponseID || t.Draw == nil {
		return relayError(ctx, event, 24, "opening does not belong to this worker/response")
	}
	if get(5) != "" {
		key := openingKey(t.Draw)
		if s.openingRefused == nil {
			s.openingRefused = make(map[string]time.Time)
		}
		s.openingRefused[key+"#"+ctx.WorkerName] = time.Now()
		s.warnOnce("refused:"+key+ctx.WorkerName, "worker could not produce an audit opening", "request", t.ID, "worker", ctx.WorkerName, "reason", shortReason(get(5)))
		if next := s.openingWorkerLocked(t); next != nil && next.WorkerName != ctx.WorkerName {
			delete(s.lastSent, key)
		} else if t.Owner == ctx.WorkerName {
			s.err = "owning worker could not produce an audit opening"
		}
		return relayError(ctx, event, 46, "worker audit failure retained")
	}
	ledger, err := s.nodeObligationsLocked(nil)
	if err != nil {
		return relayError(ctx, event, 46, "node draw check unavailable")
	}
	var draw *w.AwaitedOpeningMessage
	for _, o := range ledger.Openings {
		if o.ResponseTxid == t.ResponseID && o.EscrowPubkey == s.state.Escrow {
			draw = o
			break
		}
	}
	pathBytes, _ := json.Marshal(event.Params[3])
	var path []uint64
	if draw == nil || draw.DeadlineDaa <= ledger.VirtualDaaScore || json.Unmarshal(pathBytes, &path) != nil || openingKey(draw) != openingKey(t.Draw) || fmt.Sprint(path) != fmt.Sprint(draw.AttentionPath) {
		return relayError(ctx, event, 21, "no matching current node audit draw")
	}
	previous := ""
	if len(path) > 0 {
		parent := proto.Clone(draw).(*w.AwaitedOpeningMessage)
		parent.AttentionPath = path[:len(path)-1]
		previous = t.PhaseRoots[openingKey(parent)]
	}
	v, err := s.verifier.call(map[string]any{"op": "opening", "body": get(4), "response": t.ResponseID, "seed_block": t.DrawBlock, "draw_seed": draw.Seed, "path": path, "pieces": draw.Pieces, "payload": t.Payload, "request": t.ID, "signed_response": t.ResponsePayload, "previous_root": previous, "accepted_daa": draw.AcceptedDaa})
	if err != nil {
		s.api.logger.Warnw("audit opening rejected by the verifier", "request", t.ID, "response", t.ResponseID, "pieces", draw.Pieces, "path", path, "accepted_daa", draw.AcceptedDaa, "error", err)
		return relayError(ctx, event, 20, "invalid audit opening or seed binding")
	}
	for _, payload := range v.Payloads {
		tx, id, err := serviceTransaction("0600000000000000000000000000000000000000", payload)
		if err != nil {
			return relayError(ctx, event, 20, "invalid signed opening")
		}
		s.state.Pending[id] = &relayTX{TX: tx, Task: t.ID, Deadline: draw.DeadlineDaa, Kind: "opening", Digest: openingKey(draw)}
	}
	s.info("audit opening verified", "request", t.ID, "response", t.ResponseID, "worker", ctx.WorkerName, "transactions", len(v.Payloads), "pieces", draw.Pieces, "path", path, "since_requested", since(s.sentAt, openingKey(draw)))
	if v.AttentionRoot != "" {
		if t.PhaseRoots == nil {
			t.PhaseRoots = make(map[string]string)
		}
		t.PhaseRoots[openingKey(draw)] = v.AttentionRoot
	}
	if err = s.saveLocked(); err != nil {
		s.err = "cannot persist prepared opening"
		return relayError(ctx, event, 46, "opening persistence failed")
	}
	for _, payload := range v.Payloads {
		if _, id, err := serviceTransaction("0600000000000000000000000000000000000000", payload); err == nil {
			s.submitNowLocked(id)
		}
	}
	return ctx.Reply(gostratum.NewResponse(event, true, nil))
}

// shortReason bounds a worker's text before it is logged.
func shortReason(text string) string {
	r := []rune(strings.ToValidUTF8(text, ""))
	return fmt.Sprintf("%q", string(r[:min(len(r), 120)]))
}

func workerLogin(ctx *gostratum.StratumContext) string {
	if ctx.WorkerName == "" {
		return ctx.WalletAddr
	}
	return ctx.WalletAddr + "." + ctx.WorkerName
}

// Loopback operator status contains no task payloads, plaintext or worker tokens.
func (s *serviceRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	audits := 0
	for _, t := range s.state.Tasks {
		if t.Draw != nil {
			audits++
		}
	}
	fresh := !s.lastGood.IsZero() && time.Since(s.lastGood) < 30*time.Second
	ready := fresh && s.err == ""
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !ready {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	json.NewEncoder(w).Encode(map[string]any{"ready": ready, "observed_utc": s.lastGood.UTC(), "virtual_daa": s.daa, "retained_requests": len(s.state.Tasks), "prepared_envelopes": len(s.state.Pending), "pending_audits": audits, "error": s.err})
}
