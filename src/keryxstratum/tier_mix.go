package keryxstratum

import (
	"fmt"
	"math"
	"slices"
)

// tierInfo is a First Contact tier: its model and its reward as a percentage of the miner cut.
type tierInfo struct {
	model string
	pays  int
}

var firstContactLineup = [...]tierInfo{
	{"Kev-4B", 25}, {"GLiDE-9B", 40}, {"Gemma-4-26B-A4B", 55}, {"Cerno-27B", 60}, {"Inkling-2-Mini", 95},
	{"Qwen4-35B-A3B", 200}, {"Ling-3.2-air", 350}, {"GLM-5.3-Flash", 400}, {"DeepSeek-V4.1-Flash-1214", 1200},
}

// tierIncome is the base income of the payout address over the last blocks, by proven tier.
type tierIncome struct {
	WindowDAA uint64   `json:"income_window_daa"`
	Base      []uint64 `json:"tier_base_sompi"`
}

// tierMix lists the share of each tier in the income, largest first, or nil below two tiers.
func (r *holderReward) tierMix() [][]seg {
	type share struct {
		tier   int
		amount uint64
	}
	var shares []share
	var total float64
	for tier, amount := range r.Income.Base {
		if amount > 0 {
			shares = append(shares, share{tier, amount})
			total += float64(amount)
		}
	}
	if len(shares) < 2 {
		return nil
	}
	slices.SortStableFunc(shares, func(a, b share) int {
		switch {
		case a.amount > b.amount:
			return -1
		case a.amount < b.amount:
			return 1
		}
		return 0
	})
	var rows [][]seg
	for _, s := range shares {
		name, pays := fmt.Sprintf("tier %d", s.tier), ""
		if s.tier < len(firstContactLineup) {
			name, pays = firstContactLineup[s.tier].model, fmt.Sprintf("pays %d%%", firstContactLineup[s.tier].pays)
		}
		rows = append(rows, []seg{{"  " + pad(name, 26), colText}, {pad(pays, 12), colDim},
			{fmt.Sprintf("%6.1f %%", 100*float64(s.amount)/total), colOK}})
	}
	return rows
}

// tierMixTitle names the time span the mix covers.
func (r *holderReward) tierMixTitle() string {
	const daaPerHour = 36_000
	return fmt.Sprintf("TIER MIX (%.0fH)", max(1, math.Round(float64(r.Income.WindowDAA)/daaPerHour)))
}
