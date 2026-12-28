package keryxstratum

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	lookupAttempts    = 3
	lookupRetryDelay  = 20 * time.Second
	lookupMaxBytes    = 64 << 20
	lookupBlockTries  = 3
	lookupBlocksAStep = 200
)

// escrowLookup finds the blocks holding the bridge's unspent escrow outputs through the public
// API. Only block hashes are taken from it: the outputs are read from the node.
type escrowLookup struct {
	url    string
	client http.Client

	// Guarded by the service relay's lock.
	wanted  bool // the API has to be asked
	failed  bool // the API or some of its blocks could not be read
	pending []string
	tries   map[string]int
	total   int
	missing int
}

func newEscrowLookup(network, pubkey string) *escrowLookup {
	return &escrowLookup{url: publicAPI(network) + "/escrow/" + pubkey, client: http.Client{Timeout: 30 * time.Second}, wanted: true}
}

// parseEscrowBlocks lists the distinct blocks of an escrow listing, in its order.
func parseEscrowBlocks(body []byte) ([]string, error) {
	var outputs []struct {
		Block string `json:"block_hash"`
	}
	if err := json.Unmarshal(body, &outputs); err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	blocks := []string{}
	for _, o := range outputs {
		if len(o.Block) != 64 || !isHex(o.Block) {
			return nil, fmt.Errorf("invalid block hash in the escrow listing")
		}
		if !seen[o.Block] {
			seen[o.Block] = true
			blocks = append(blocks, o.Block)
		}
	}
	return blocks, nil
}

func (l *escrowLookup) fetch(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, lookupMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > lookupMaxBytes {
		return nil, fmt.Errorf("escrow listing too large")
	}
	return parseEscrowBlocks(body)
}

// lookupEscrows asks the API at startup and each time the chain scan skipped blocks.
func (s *serviceRelay) lookupEscrows(ctx context.Context, delay time.Duration) {
	attempts := 0
	for {
		s.mu.Lock()
		wanted := s.lookup.wanted
		s.mu.Unlock()
		if wanted {
			blocks, err := s.lookup.fetch(ctx)
			attempts++
			s.mu.Lock()
			if err == nil {
				s.lookup.accept(blocks)
				attempts = 0
			} else if attempts >= lookupAttempts {
				s.lookup.wanted, s.lookup.failed = false, true
				attempts = 0
				s.warnOnce("escrow-lookup", "escrow lookup failed", "error", err)
			}
			s.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (l *escrowLookup) accept(blocks []string) {
	l.wanted, l.failed = false, false
	l.pending, l.total, l.missing = blocks, len(blocks), 0
	l.tries = make(map[string]int)
	if l.pending == nil {
		l.pending = []string{}
	}
}

// readLookupLocked records the escrow outputs of the blocks found by the lookup.
func (s *serviceRelay) readLookupLocked() {
	l := s.lookup
	if l == nil || l.pending == nil {
		return
	}
	before := len(s.state.Escrows)
	for i := 0; i < lookupBlocksAStep && len(l.pending) > 0; i++ {
		hash := l.pending[0]
		block, err := s.rpc.GetBlock(hash, true)
		if err != nil || block.Header == nil || block.VerboseData == nil {
			l.pending = l.pending[1:]
			if l.tries[hash]++; l.tries[hash] < lookupBlockTries {
				l.pending = append(l.pending, hash)
			} else {
				l.missing++
			}
			break // retried on the next poll
		}
		l.pending = l.pending[1:]
		if block.VerboseData.IsChainBlock {
			s.recordEscrowLocked(block)
		}
	}
	if added := len(s.state.Escrows) - before; added > 0 {
		s.info("escrow outputs recovered", "outputs", added, "blocks_left", len(l.pending))
	}
	if len(l.pending) == 0 {
		l.pending = nil
		if l.missing > 0 {
			l.failed = true
			s.warnOnce("escrow-lookup-blocks", "escrow lookup incomplete: blocks missing from the node", "missing", l.missing, "blocks", l.total)
		} else if !l.wanted {
			s.state.EscrowGap = 0
		}
		v := s.escrowViewLocked()
		s.info("escrow lookup finished", "blocks", l.total, "outputs", v.tracked, "mature", v.mature, "locked_krx", float64(v.lockedSompi)/1e8)
	}
	s.saveLocked() //nolint:errcheck
}

// skippedChainLocked notes that chain blocks above `daa` were not scanned for escrow outputs.
func (s *serviceRelay) skippedChainLocked(daa uint64) {
	if s.state.EscrowGap == 0 || daa < s.state.EscrowGap {
		s.state.EscrowGap = daa
	}
	if s.lookup != nil {
		s.lookup.wanted, s.lookup.failed = true, false
	}
}
