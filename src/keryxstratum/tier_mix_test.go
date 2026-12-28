package keryxstratum

import (
	"strings"
	"testing"
)

func TestTierMixIsSortedByShare(t *testing.T) {
	r, err := parseHolderReward([]byte(`{"is_miner":true,"bracket_bps":500,"income":{"income_window_daa":864000,"tier_base_sompi":[100,0,0,600,0,0,0,0,300]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, row := range r.tierMix() {
		text := ""
		for _, s := range row {
			text += s.text
		}
		got = append(got, strings.Join(strings.Fields(text), " "))
		if segsWidth(row) > dialPaneWidth {
			t.Fatalf("%q is too wide", text)
		}
	}
	if want := "Cerno-27B pays 60% 60.0 %|DeepSeek-V4.1-Flash-1214 pays 1200% 30.0 %|Kev-4B pays 25% 10.0 %"; strings.Join(got, "|") != want {
		t.Fatal(got)
	}
	if r.tierMixTitle() != "TIER MIX (24H)" {
		t.Fatal(r.tierMixTitle())
	}
	for _, body := range []string{`{"is_miner":true,"bracket_bps":500,"income":{"tier_base_sompi":[5,0]}}`, `{"is_miner":true,"bracket_bps":500,"income":null}`, `{"is_miner":false}`} {
		if r, err := parseHolderReward([]byte(body)); err != nil || r.tierMix() != nil {
			t.Fatalf("%s: %v", body, err)
		}
	}
}

func TestClaimBatchesAreOrderedTheSameEveryTime(t *testing.T) {
	a, b, c := &escrowOutput{Txid: "aa", DAA: 5}, &escrowOutput{Txid: "aa", Index: 1, DAA: 5}, &escrowOutput{Txid: "bb", DAA: 4}
	for _, batch := range [][]*escrowOutput{{a, b, c}, {b, a, c}, {c, b, a}} {
		sortEscrows(batch)
		if batch[0] != c || batch[1] != a || batch[2] != b {
			t.Fatal("unstable claim order")
		}
	}
}
