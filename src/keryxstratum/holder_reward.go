package keryxstratum

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	holderRewardPoll = 15 * time.Minute
	// holderRewardFirstPoll is the delay between reads until the first one succeeds.
	holderRewardFirstPoll = time.Minute
)

// holderReward is the holder-reward standing of the payout address.
type holderReward struct {
	IsMiner   *bool    `json:"is_miner"`
	Bps       *uint64  `json:"bracket_bps"`
	Ratio     float64  `json:"ratio"`
	Probation bool     `json:"ratio_probation"`
	Next      *nextBps `json:"next_bracket"`

	Balance     uint64  `json:"balance_sompi"`
	Production  uint64  `json:"production_24h_sompi"`
	Counted     uint64  `json:"production_effective_sompi"` // above the 24 h total on probation
	FullRatio   float64 `json:"full_bracket_ratio"`
	FullBalance uint64  `json:"full_bracket_balance_sompi"`

	Income tierIncome `json:"income"`
}

type nextBps struct {
	Bps       uint64 `json:"bps"`
	NeedSompi uint64 `json:"need_sompi"`
}

func parseHolderReward(body []byte) (*holderReward, error) {
	var r holderReward
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	if r.IsMiner == nil || (*r.IsMiner && r.Bps == nil) {
		return nil, fmt.Errorf("incomplete holder reward")
	}
	return &r, nil
}

// standing is the current share of the miner cut, as the official miner words it.
func (r *holderReward) standing() string {
	if !*r.IsMiner {
		return "no block in the window yet"
	}
	text := fmt.Sprintf("%.0f%% of the miner cut (balance / production ratio %.3f)", float64(*r.Bps)/100, r.Ratio)
	if r.Probation {
		text += ", on probation"
	}
	return text
}

// next is what the next bracket needs, or "" at the top.
func (r *holderReward) next() string {
	if !*r.IsMiner || r.Next == nil {
		return ""
	}
	return fmt.Sprintf("hold %.2f KRX more for %.0f%%", float64(r.Next.NeedSompi)/1e8, float64(r.Next.Bps)/100)
}

func (r *holderReward) String() string {
	if n := r.next(); n != "" {
		return "Holder reward: " + r.standing() + "; " + n
	}
	return "Holder reward: " + r.standing()
}

type holderMonitor struct {
	mu     sync.RWMutex
	value  *holderReward
	url    string
	client http.Client
	logger *zap.SugaredLogger
}

// publicAPI is the base URL of the public explorer API.
func publicAPI(network string) string {
	if network == "testnet" {
		return "https://testnet.keryx-labs.com/api/v1"
	}
	return "https://keryx-labs.com/api/v1"
}

func newHolderMonitor(network, address string, logger *zap.SugaredLogger) *holderMonitor {
	return &holderMonitor{url: publicAPI(network) + "/addresses/" + address + "/holder-reward", client: http.Client{Timeout: 15 * time.Second}, logger: logger}
}

func (m *holderMonitor) snapshot() *holderReward {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.value
}

func (m *holderMonitor) Start(ctx context.Context) {
	go func() {
		for {
			if err := m.poll(ctx); err != nil {
				m.logger.Debugw("holder reward unavailable", "error", err)
			}
			delay := holderRewardPoll
			if m.snapshot() == nil {
				delay = holderRewardFirstPoll
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}()
}

func (m *holderMonitor) poll(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.url, nil)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	r, err := parseHolderReward(body)
	if err != nil {
		return err
	}
	m.mu.Lock()
	changed := m.value == nil || m.value.String() != r.String()
	m.value = r
	m.mu.Unlock()
	if changed {
		m.logger.Info(r.String())
	}
	return nil
}
