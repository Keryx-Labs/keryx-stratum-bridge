package keryxstratum

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc"
	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"go.uber.org/zap"
)

type escrowStanding struct {
	EscrowKey         string    `json:"escrow_key"`
	ServiceIdentity   string    `json:"service_identity"`
	ObservedUTC       time.Time `json:"observed_utc"`
	VirtualDAA        uint64    `json:"virtual_daa"`
	Available         bool      `json:"available"`
	ConsecutiveMisses uint32    `json:"consecutive_misses"`
	LifetimeStrikes   uint32    `json:"lifetime_strikes"`
	LastStrikeDAA     uint64    `json:"last_strike_daa"`
	SuspendedUntilDAA uint64    `json:"suspended_until_daa"`
	PendingBurns      uint64    `json:"pending_burns"`
	BurnedClaims      uint64    `json:"burned_claims"`
	BurnedSompi       string    `json:"burned_sompi"`
	Error             string    `json:"error,omitempty"`
	// Tiers is set from First Contact, where a streak and a suspension belong to one tier. The
	// fields above then hold the worst streak, every lifetime strike and the suspension of all tiers.
	Tiers []tierStanding `json:"tiers,omitempty"`
}

type tierStanding struct {
	Tier              uint32 `json:"tier"`
	StrikeKey         string `json:"strike_key"`
	ConsecutiveMisses uint32 `json:"consecutive_misses"`
	LifetimeStrikes   uint32 `json:"lifetime_strikes"`
	LastStrikeDAA     uint64 `json:"last_strike_daa"`
	SuspendedUntilDAA uint64 `json:"suspended_until_daa"`
}

// suspended reports whether production is suspended on every tier.
func (v escrowStanding) suspended() bool { return v.SuspendedUntilDAA > v.VirtualDAA }

// tierSuspended reports whether production is suspended on `tier`.
func (v escrowStanding) tierSuspended(tier uint32) bool {
	return v.suspended() || slices.ContainsFunc(v.Tiers, func(t tierStanding) bool {
		return t.Tier == tier && t.SuspendedUntilDAA > v.VirtualDAA
	})
}

// suspendedTiers lists the suspended tiers, ascending.
func (v escrowStanding) suspendedTiers() []uint32 {
	var out []uint32
	for _, t := range v.Tiers {
		if v.tierSuspended(t.Tier) {
			out = append(out, t.Tier)
		}
	}
	return out
}

func joinTiers(tiers []uint32) string {
	return strings.Trim(strings.ReplaceAll(fmt.Sprint(tiers), " ", ","), "[]")
}

// strikeKeys are the per-tier strike keys of an identity and the DAA score they apply from.
type strikeKeys struct {
	keys []string
	from uint64
}
type strikeMonitor struct {
	mu         sync.RWMutex
	value      escrowStanding
	rpc        *keryxrpc.Client
	nodeSynced func() (bool, error)
	keys       strikeKeys
	logger     *zap.SugaredLogger
	lastStatus string
}

var escrowStrikeGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{Name: "ks_escrow_service_status", Help: "Node service standing by delegated escrow key and payout identity; missing/stale observations are unavailable."}, []string{"escrow_key", "service_identity", "field"})

var tierStrikeGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{Name: "ks_escrow_tier_status", Help: "Node service standing by tier of the payout identity, from First Contact."}, []string{"escrow_key", "service_identity", "tier", "field"})

func newStrikeMonitor(address, key, identity string, nodeSynced func() (bool, error)) *strikeMonitor {
	return &strikeMonitor{rpc: keryxrpc.NewClient(address), nodeSynced: nodeSynced, value: escrowStanding{EscrowKey: key, ServiceIdentity: identity, BurnedSompi: "0"}}
}

func (m *strikeMonitor) snapshot() escrowStanding {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v := m.value
	if v.ObservedUTC.IsZero() || time.Since(v.ObservedUTC) > 45*time.Second {
		v.Available = false
		v.Error = "node observation unavailable or stale"
	}
	return v
}
func (m *strikeMonitor) Start(ctx context.Context) {
	go func() {
		defer m.rpc.Close()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			m.poll()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
func (m *strikeMonitor) poll() {
	if m.nodeSynced == nil {
		m.unavailable("node sync observation unavailable")
		return
	}
	synced, syncErr := m.nodeSynced()
	if syncErr != nil || !synced {
		m.unavailable("node strike observation unavailable: node is not synced")
		return
	}
	r, err := m.rpc.GetServiceStrikes()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.value.Available = false
		m.value.Error = "node strike RPC unavailable"
		escrowStrikeGauge.WithLabelValues(m.value.EscrowKey, m.value.ServiceIdentity, "available").Set(0)
		return
	}
	v := projectStanding(r, m.value.EscrowKey, m.value.ServiceIdentity, m.keys, time.Now().UTC())
	m.value = v
	m.logStatusLocked()
	for field, value := range map[string]float64{"available": boolFloat(v.Available), "consecutive_misses": float64(v.ConsecutiveMisses), "lifetime_strikes": float64(v.LifetimeStrikes), "last_strike_daa": float64(v.LastStrikeDAA), "suspended_until_daa": float64(v.SuspendedUntilDAA), "pending_burns": float64(v.PendingBurns), "burned_claims": float64(v.BurnedClaims), "burned_sompi": sompiFloat(v.BurnedSompi), "observed_unix": float64(v.ObservedUTC.Unix())} {
		escrowStrikeGauge.WithLabelValues(v.EscrowKey, v.ServiceIdentity, field).Set(value)
	}
	for _, t := range v.Tiers {
		for field, value := range map[string]float64{"consecutive_misses": float64(t.ConsecutiveMisses), "lifetime_strikes": float64(t.LifetimeStrikes), "last_strike_daa": float64(t.LastStrikeDAA), "suspended_until_daa": float64(t.SuspendedUntilDAA)} {
			tierStrikeGauge.WithLabelValues(v.EscrowKey, v.ServiceIdentity, strconv.FormatUint(uint64(t.Tier), 10), field).Set(value)
		}
	}
}

// logStatusLocked logs the standing when it changes.
func (m *strikeMonitor) logStatusLocked() {
	status := m.value.status()
	if m.logger == nil || !m.value.Available || status == m.lastStatus {
		return
	}
	m.lastStatus = status
	if status == "clear" {
		m.logger.Info("service-bond: no strikes against this miner")
	} else {
		m.logger.Warn("service-bond: " + status)
	}
}

// bar is the standing as the official miner shows it in its status bar.
func (v escrowStanding) bar() string {
	total := fmt.Sprintf("%d total", v.LifetimeStrikes)
	switch tiers := v.suspendedTiers(); {
	case v.suspended():
		return "SUSPENDED · " + total
	case len(tiers) == 1:
		return fmt.Sprintf("SUSPENDED on tier %d · %s", tiers[0], total)
	case len(tiers) > 1:
		return "SUSPENDED on tiers " + joinTiers(tiers) + " · " + total
	case v.PendingBurns > 0:
		return fmt.Sprintf("%d active · %d pending · %s", v.ConsecutiveMisses, v.PendingBurns, total)
	}
	return fmt.Sprintf("%d active · %s", v.ConsecutiveMisses, total)
}

// details lists the strikes, burns and suspensions behind the bar, worded as in the official miner.
func (v escrowStanding) details() []string {
	var out []string
	if len(v.Tiers) == 0 && v.ConsecutiveMisses > 0 {
		out = append(out, fmt.Sprintf("strike %d (last at daa %d)", v.ConsecutiveMisses, v.LastStrikeDAA))
	}
	for _, t := range v.Tiers {
		if t.ConsecutiveMisses > 0 {
			out = append(out, fmt.Sprintf("strike %d on tier %d (last at daa %d)", t.ConsecutiveMisses, t.Tier, t.LastStrikeDAA))
		}
	}
	if v.PendingBurns > 0 {
		out = append(out, fmt.Sprintf("%d escrow claims / %.2f KRX burning at finality", v.BurnedClaims, sompiFloat(v.BurnedSompi)/1e8))
	}
	if v.suspended() {
		out = append(out, fmt.Sprintf("production suspended until daa %d", v.SuspendedUntilDAA))
	}
	for _, t := range v.Tiers {
		if t.SuspendedUntilDAA > v.VirtualDAA {
			out = append(out, fmt.Sprintf("production suspended on tier %d until daa %d", t.Tier, t.SuspendedUntilDAA))
		}
	}
	return out
}

func (v escrowStanding) status() string {
	if details := v.details(); len(details) > 0 {
		return strings.Join(details, "; ")
	}
	return "clear"
}

func (m *strikeMonitor) unavailable(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.value.Available = false
	m.value.Error = reason
	escrowStrikeGauge.WithLabelValues(m.value.EscrowKey, m.value.ServiceIdentity, "available").Set(0)
}
func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
func (m *strikeMonitor) String() string {
	v := m.snapshot()
	if !v.Available {
		return fmt.Sprintf("escrow %s: node strikes unavailable (last observation %s)", v.EscrowKey, v.ObservedUTC.Format(time.RFC3339))
	}
	line := fmt.Sprintf("escrow %s | identity %s | strikes %d consecutive / %d lifetime | pending burns %d (%s sompi) | suspended until DAA %d", v.EscrowKey, v.ServiceIdentity, v.ConsecutiveMisses, v.LifetimeStrikes, v.PendingBurns, v.BurnedSompi, v.SuspendedUntilDAA)
	for _, t := range v.Tiers {
		if t.ConsecutiveMisses != 0 {
			line += fmt.Sprintf(" | tier %d: %d consecutive", t.Tier, t.ConsecutiveMisses)
		}
		if t.SuspendedUntilDAA > v.VirtualDAA {
			line += fmt.Sprintf(" | tier %d suspended until DAA %d", t.Tier, t.SuspendedUntilDAA)
		}
	}
	return line
}
func (m *strikeMonitor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	v := m.snapshot()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !v.Available {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	json.NewEncoder(w).Encode(v)
}

func projectStanding(r *w.GetServiceStrikesResponseMessage, key, identity string, tiers strikeKeys, observed time.Time) escrowStanding {
	v := escrowStanding{EscrowKey: key, ServiceIdentity: identity, Available: true, ObservedUTC: observed, VirtualDAA: r.VirtualDaaScore, BurnedSompi: "0"}
	// Consensus penalties are keyed by miner_key(payout SPK), not by the hot
	// escrow key itself. The delegation certificate verified at startup supplies
	// the binding used here. Never attribute an IP/client-side challenge to it.
	for _, x := range r.Strikes {
		if strings.EqualFold(x.Miner, v.ServiceIdentity) {
			v.ConsecutiveMisses = x.ConsecutiveMisses
			v.LastStrikeDAA = x.LastStrikeDaaScore
		}
	}
	for _, x := range r.LifetimeStrikes {
		if strings.EqualFold(x.Miner, v.ServiceIdentity) {
			v.LifetimeStrikes = x.Strikes
		}
	}
	for _, x := range r.Suspended {
		if strings.EqualFold(x.Miner, v.ServiceIdentity) && x.UntilDaaScore > v.SuspendedUntilDAA {
			v.SuspendedUntilDAA = x.UntilDaaScore
		}
	}
	var burned uint64
	for _, x := range r.PendingBurns {
		if strings.EqualFold(x.Miner, v.ServiceIdentity) {
			v.PendingBurns++
			v.BurnedClaims += uint64(x.BurnedClaims)
			if ^uint64(0)-burned < x.BurnedSompi {
				v.Available = false
				v.Error = "node burn total overflow"
			} else {
				burned += x.BurnedSompi
			}
		}
	}
	v.BurnedSompi = strconv.FormatUint(burned, 10)
	if tiers.from != 0 && r.VirtualDaaScore >= tiers.from {
		projectTiers(&v, r, tiers.keys)
	}
	return v
}

// projectTiers fills the per-tier standing; an identity streak no longer counts.
func projectTiers(v *escrowStanding, r *w.GetServiceStrikesResponseMessage, keys []string) {
	v.ConsecutiveMisses, v.LastStrikeDAA = 0, 0
	for tier, key := range keys {
		t := tierStanding{Tier: uint32(tier), StrikeKey: key}
		for _, x := range r.Strikes {
			if strings.EqualFold(x.Miner, key) {
				t.ConsecutiveMisses, t.LastStrikeDAA = x.ConsecutiveMisses, x.LastStrikeDaaScore
			}
		}
		for _, x := range r.LifetimeStrikes {
			if strings.EqualFold(x.Miner, key) {
				t.LifetimeStrikes = x.Strikes
			}
		}
		for _, x := range r.Suspended {
			if strings.EqualFold(x.Miner, key) {
				t.SuspendedUntilDAA = max(t.SuspendedUntilDAA, x.UntilDaaScore)
			}
		}
		v.ConsecutiveMisses = max(v.ConsecutiveMisses, t.ConsecutiveMisses)
		v.LastStrikeDAA = max(v.LastStrikeDAA, t.LastStrikeDAA)
		v.LifetimeStrikes += t.LifetimeStrikes
		v.Tiers = append(v.Tiers, t)
	}
}

func sompiFloat(amount string) float64 { v, _ := strconv.ParseFloat(amount, 64); return v }
