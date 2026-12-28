package keryxstratum

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"time"
)

type verifierResult struct {
	OK            bool     `json:"ok"`
	Error         string   `json:"error"`
	Pubkey        string   `json:"pubkey"`
	Identity      string   `json:"identity"`
	Model         string   `json:"model"`
	Tier          uint32   `json:"tier"`
	FinalState    uint64   `json:"final_state"`
	PowLE         string   `json:"pow_le"`
	Payload       string   `json:"payload"`
	Payloads      []string `json:"payloads"`
	AttentionRoot string   `json:"attention_root"`
	Prompt        string   `json:"prompt"`
	PromptLen     uint32   `json:"prompt_len"`
	MaxTokens     uint32   `json:"max_tokens"`
	Reward        string   `json:"reward"`
	EscrowScript  string   `json:"escrow_script"`
	EscrowCsv     uint64   `json:"escrow_csv"`
	Txid          string   `json:"txid"`
	Split         bool     `json:"split"`
	// StrikeKeys are the strike keys of the payout identity, by First Contact tier.
	StrikeKeys      []string `json:"strike_keys"`
	FirstContactDAA uint64   `json:"first_contact_daa"`
	ClaimInputs     []struct {
		Txid            string `json:"txid"`
		Index           uint32 `json:"index"`
		SignatureScript string `json:"signature_script"`
		Sequence        uint64 `json:"sequence"`
		SigOpCount      uint32 `json:"sig_op_count"`
	} `json:"claim_inputs"`
	ClaimOutputs []struct {
		Amount  uint64 `json:"amount"`
		Version uint32 `json:"version"`
		Script  string `json:"script"`
	} `json:"claim_outputs"`
	Models []struct {
		Tier   uint32 `json:"tier"`
		Model  string `json:"model"`
		Lineup string `json:"lineup"`
	} `json:"models"`
}

// firstContact reports whether the First Contact rules are in force at `daa`.
func (r *verifierResult) firstContact(daa uint64) bool {
	return r.FirstContactDAA != 0 && daa >= r.FirstContactDAA
}

const (
	verifierTimeout       = 30 * time.Second
	verifierBackoffMin    = 2 * time.Second
	verifierBackoffMax    = time.Minute
	verifierBackoffForget = 10 * time.Minute
)

// The helper loads only the configured escrow key; it never returns that key.
// A failed/ambiguous helper call leaves the bridge closed to new mining work until the helper is
// started again with the same checks and the same identity.
type protocolVerifier struct {
	mu       sync.Mutex
	slots    chan struct{}
	cfg      BridgeConfig
	cmd      *exec.Cmd
	in       io.WriteCloser
	out      *bufio.Reader
	identity verifierResult
	failed   bool
	// closed forbids a restart.
	closed    bool
	startedAt time.Time
	nextStart time.Time
	backoff   time.Duration
	restarts  int
}

func newProtocolVerifier(cfg BridgeConfig) (*protocolVerifier, error) {
	if !filepath.IsAbs(cfg.VerifierBinary) {
		return nil, fmt.Errorf("verifier_binary must be an absolute path")
	}
	v := &protocolVerifier{slots: make(chan struct{}, 8), cfg: cfg}
	identity, err := v.startLocked()
	if err != nil {
		return nil, err
	}
	v.identity = identity
	return v, nil
}

// startLocked launches the helper and returns the identity it announces.
func (v *protocolVerifier) startLocked() (verifierResult, error) {
	none := verifierResult{}
	binaryPath, err := exec.LookPath(v.cfg.VerifierBinary)
	if err != nil {
		return none, fmt.Errorf("cannot resolve verifier executable")
	}
	if v.cfg.VerifierSHA256 != "" {
		f, err := os.Open(binaryPath)
		if err != nil {
			return none, err
		}
		defer f.Close()
		h := sha256.New()
		if _, err = io.Copy(h, f); err != nil {
			return none, err
		}
		if hex.EncodeToString(h.Sum(nil)) != v.cfg.VerifierSHA256 {
			return none, fmt.Errorf("verifier SHA256 mismatch")
		}
	}
	cmd := exec.Command(binaryPath)
	hideVerifierWindow(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		return none, err
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return none, err
	}
	if err = cmd.Start(); err != nil {
		return none, err
	}
	v.cmd, v.in, v.out = cmd, in, bufio.NewReaderSize(pipe, 64*1024)
	v.failed, v.startedAt = false, time.Now()
	init, err := json.Marshal(map[string]any{"op": "init", "network": v.cfg.Network, "payout": v.cfg.PayoutAddress, "cert": v.cfg.EscrowCert, "key_file": v.cfg.EscrowKeyFile})
	if err != nil {
		v.stopLocked()
		return none, err
	}
	identity, err := v.exchangeLocked(init)
	if err != nil {
		v.stopLocked()
		return none, err
	}
	return identity, nil
}

// restartLocked starts a failed helper again, at most once per backoff delay.
func (v *protocolVerifier) restartLocked() error {
	if !v.failed {
		return nil
	}
	if v.closed || v.cfg.VerifierBinary == "" {
		return fmt.Errorf("verifier unavailable")
	}
	now := time.Now()
	if now.Before(v.nextStart) {
		return fmt.Errorf("verifier unavailable; next start in %s", v.nextStart.Sub(now).Round(time.Second))
	}
	if now.Sub(v.startedAt) > verifierBackoffForget {
		v.backoff = 0
	}
	v.backoff = min(max(2*v.backoff, verifierBackoffMin), verifierBackoffMax)
	v.nextStart = now.Add(v.backoff)
	identity, err := v.startLocked()
	if err != nil {
		return fmt.Errorf("verifier restart failed: %w", err)
	}
	if !reflect.DeepEqual(identity, v.identity) {
		v.stopLocked()
		v.closed = true
		return fmt.Errorf("verifier identity changed; restart the bridge")
	}
	v.restarts++
	return nil
}

// ensure starts the helper again when it failed.
func (v *protocolVerifier) ensure() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.restartLocked()
}

func (v *protocolVerifier) restartCount() int { v.mu.Lock(); defer v.mu.Unlock(); return v.restarts }

func (v *protocolVerifier) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	v.stopLocked()
}
func (v *protocolVerifier) stopLocked() {
	if v.failed {
		return
	}
	v.failed = true
	if v.in != nil {
		v.in.Close()
	}
	if v.cmd != nil && v.cmd.Process != nil {
		v.cmd.Process.Kill()
		v.cmd.Wait()
	}
}
func (v *protocolVerifier) healthy() bool { v.mu.Lock(); defer v.mu.Unlock(); return !v.failed }

var errVerifierTransport = errors.New("verifier transport failed")

func (v *protocolVerifier) call(request any) (verifierResult, error) {
	select {
	case v.slots <- struct{}{}:
		defer func() { <-v.slots }()
	default:
		return verifierResult{}, fmt.Errorf("verifier busy")
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return verifierResult{}, err
	}
	if len(raw) > 10*1024*1024-1 {
		return verifierResult{}, fmt.Errorf("verifier request too large")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failed {
		return verifierResult{}, fmt.Errorf("verifier unavailable")
	}
	result, err := v.exchangeLocked(raw)
	// The helper keeps no state between calls: a request it died on is asked once more.
	if errors.Is(err, errVerifierTransport) && v.restartLocked() == nil {
		return v.exchangeLocked(raw)
	}
	return result, err
}

func (v *protocolVerifier) exchangeLocked(raw []byte) (verifierResult, error) {
	type result struct {
		value verifierResult
		err   error
	}
	done := make(chan result, 1)
	go func() {
		r := result{}
		if _, r.err = v.in.Write(append(raw, '\n')); r.err == nil {
			line, err := readBoundedLine(v.out, 10*1024*1024)
			r.err = err
			if err == nil {
				r.err = json.Unmarshal(line, &r.value)
			}
		}
		done <- r
	}()
	select {
	case r := <-done:
		if r.err != nil {
			v.stopLocked()
			return verifierResult{}, errVerifierTransport
		}
		if !r.value.OK {
			return r.value, fmt.Errorf("verifier: %s", r.value.Error)
		}
		return r.value, nil
	case <-time.After(verifierTimeout):
		v.stopLocked()
		<-done
		return verifierResult{}, fmt.Errorf("verifier timeout")
	}
}

func readBoundedLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(line)+len(chunk) > limit {
			return nil, fmt.Errorf("line limit exceeded")
		}
		line = append(line, chunk...)
		if err == nil {
			return line, nil
		}
		if err != bufio.ErrBufferFull {
			return nil, err
		}
	}
}
