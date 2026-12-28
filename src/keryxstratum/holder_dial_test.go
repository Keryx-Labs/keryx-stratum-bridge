package keryxstratum

import (
	"fmt"
	"testing"
)

const holderBody = `{"is_miner":true,"bracket_bps":%d,"ratio":72.4,"ratio_probation":%t,"next_bracket":{"bps":4000,"need_sompi":12345678901},
"balance_sompi":123456789012345678,"production_24h_sompi":9876500000000,"production_effective_sompi":9876500000000,"full_bracket_ratio":240,"full_bracket_balance_sompi":123456789012345678}`

func TestDialKeepsItsSizeAndLightsUpWithTheReward(t *testing.T) {
	lit := func(value float64) (n int) {
		for _, row := range dialCells(value) {
			for _, c := range row {
				if c.text != " " {
					n++
				}
			}
		}
		return n
	}
	for percent := 0; percent <= 100; percent++ {
		r, err := parseHolderReward(fmt.Appendf(nil, holderBody, percent*100, percent%2 == 0))
		if err != nil {
			t.Fatal(err)
		}
		rows := r.dial()
		if len(rows) != dialRows+1 {
			t.Fatalf("%d rows", len(rows))
		}
		for i, row := range rows {
			// Only the probation note may be cut on the narrowest pane.
			if n := segsWidth(row); n > dialPaneWidth && !(i == 4 && r.Probation) {
				t.Fatalf("row %d is %d wide at %d %%", i, n, percent)
			}
		}
	}
	if lit(1) <= lit(0) {
		t.Fatal("the dial does not light up")
	}
	if a, b := groupedKRX(123_456_700_000_000, false), groupedKRX(1, true); a != "1,234,567 KRX" || b != "1 KRX" {
		t.Fatal(a, b)
	}
	r, _ := parseHolderReward(fmt.Appendf(nil, holderBody, 3000, true))
	if got := r.short(); got != "30% (+124 KRX for 40%) probation" {
		t.Fatal(got)
	}
	r, _ = parseHolderReward([]byte(`{"is_miner":false}`))
	if r.dial() != nil {
		t.Fatal("dial drawn before the first block")
	}
}

func TestDialLeavesRoomForTheLogs(t *testing.T) {
	for _, c := range []struct {
		height, without, with int
		fits                  bool
	}{{40, 22, 21, true}, {27, 22, 21, false}, {29, 22, 21, true}, {40, 22, 26, true}, {39, 22, 26, false}} {
		if dialFits(c.height, c.without, c.with) != c.fits {
			t.Errorf("%+v", c)
		}
	}
}
