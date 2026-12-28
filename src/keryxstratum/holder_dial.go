package keryxstratum

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Dial size in terminal cells; a braille cell is 2 x 4 dots.
const (
	dialColumns = 27
	dialRows    = 7
	// dialPaneWidth is the narrowest pane that holds the dial and its readout.
	dialPaneWidth = 66
)

var colWhite = rgb{0xff, 0xff, 0xff}

// supportsBraille reports whether the terminal font can be expected to have braille patterns.
func supportsBraille() bool {
	if runtime.GOOS == "windows" {
		return os.Getenv("WT_SESSION") != ""
	}
	return os.Getenv("TERM") != "linux"
}

// dialColor is the color of the dial at `at` (0 to 1): red, amber, then green.
func dialColor(at float64) rgb {
	from, to, t := colErr, colWarn, at*2
	if at >= 0.5 {
		from, to, t = colWarn, colBright, at*2-1
	}
	mix := func(a, z uint8) uint8 { return uint8(math.Round(float64(a) + (float64(z)-float64(a))*t)) }
	return rgb{mix(from.r, to.r), mix(from.g, to.g), mix(from.b, to.b)}
}

// dialCells draws a half-circle gauge with its needle at `value` (0 to 1).
func dialCells(value float64) [][]seg {
	bits := [4][2]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}
	const radius = dialColumns - 0.5
	const centerX, centerY = radius, dialRows*4 - 2.0
	needleY, needleX := math.Sincos(math.Pi * (1 - value))

	// The highest layer of a cell gives its color; 0 is an empty dot.
	dot := func(x, y int) (int, rgb) {
		dx, dy := float64(x)-centerX, centerY-float64(y)
		r := math.Hypot(dx, dy)
		along, across := dx*needleX+dy*needleY, math.Abs(dx*needleY-dy*needleX)
		if r <= 2.3 || (along > 0 && along <= radius-7 && across <= 1.1-0.5*along/radius) {
			return 4, colWhite
		}
		if dy < 0 {
			return 0, colText
		}
		at := 1 - math.Atan2(dy, dx)/math.Pi
		if at <= value && r > radius-4 && r <= radius+0.3 {
			return 3, dialColor(at)
		}
		if r > radius-1 && r <= radius+0.3 {
			return 2, colDim
		}
		offTick := math.Abs(at-math.Round(at*10)/10) * math.Pi * r
		if r > radius-6.5 && r <= radius-4.5 && offTick <= 0.5 {
			return 1, colDim
		}
		return 0, colText
	}

	rows := make([][]seg, dialRows)
	for row := range rows {
		for column := range dialColumns {
			char, top, col := rune(0), 0, colText
			for y := range bits {
				for x, bit := range bits[y] {
					layer, c := dot(column*2+x, row*4+y)
					if layer == 0 {
						continue
					}
					char |= bit
					if layer > top {
						top, col = layer, c
					}
				}
			}
			text := " "
			if top > 0 {
				text = string(0x2800 + char)
			}
			rows[row] = append(rows[row], seg{text, col})
		}
	}
	return rows
}

// bigNumber writes `value` in digits three rows high.
func bigNumber(value int) [3]string {
	digits := [10][3]string{
		{"█▀█", "█ █", "▀▀▀"}, {"▀█ ", " █ ", "▀▀▀"}, {"▀▀█", "█▀▀", "▀▀▀"}, {"▀▀█", " ▀█", "▀▀▀"}, {"█ █", "▀▀█", "  ▀"},
		{"█▀▀", "▀▀█", "▀▀▀"}, {"█▀▀", "█▀█", "▀▀▀"}, {"▀▀█", "  █", "  ▀"}, {"█▀█", "█▀█", "▀▀▀"}, {"█▀█", "▀▀█", "▀▀▀"},
	}
	var out [3]string
	for row := range out {
		var parts []string
		for _, d := range strconv.Itoa(max(0, value)) {
			parts = append(parts, digits[d-'0'][row])
		}
		out[row] = strings.Join(parts, " ")
	}
	return out
}

// groupedKRX is a whole KRX amount with its thousands separated.
func groupedKRX(sompi uint64, roundUp bool) string {
	krx := sompi / 100_000_000
	if roundUp && sompi%100_000_000 != 0 {
		krx++
	}
	digits := strconv.FormatUint(krx, 10)
	var b strings.Builder
	for i, c := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String() + " KRX"
}

// short is the standing on one line, for terminals without room for the dial.
func (r *holderReward) short() string {
	if !*r.IsMiner {
		return "no block yet"
	}
	text := fmt.Sprintf("%.0f%%", float64(*r.Bps)/100)
	if r.Next != nil {
		text += fmt.Sprintf(" (+%s for %.0f%%)", groupedKRX(r.Next.NeedSompi, true), float64(r.Next.Bps)/100)
	}
	if r.Probation {
		text += " probation"
	}
	return text
}

// dial is the holder-reward gauge and its readout, or nil before the first block.
func (r *holderReward) dial() [][]seg {
	if !*r.IsMiner {
		return nil
	}
	percent := float64(*r.Bps) / 100
	value := min(1, max(0, percent/100))
	col := dialColor(value)
	number := bigNumber(int(math.Round(percent)))
	line := func(label, value string, c rgb) []seg {
		return []seg{{fmt.Sprintf("%-16s", label), colDim}, {value, c}}
	}
	probation := ""
	production := line("Production 24h", groupedKRX(r.Production, false), colText)
	if r.Probation {
		probation = "   on probation"
		production = append(production, seg{" (counted: " + strings.TrimSuffix(groupedKRX(r.Counted, false), " KRX") + ")", colWarn})
	}
	next := line("Next", "top bracket reached", colBright)
	if r.Next != nil {
		next = line(fmt.Sprintf("Next: %.0f%%", float64(r.Next.Bps)/100), "+"+groupedKRX(r.Next.NeedSompi, true), colBright)
	}
	readout := [dialRows + 1][]seg{
		{{number[0], col}},
		{{number[1], col}, {probation, colWarn}},
		{{number[2], col}, {" %", col}, {" of the miner cut", colDim}},
		line("Balance", groupedKRX(r.Balance, false), colText),
		production,
		line("Days held", fmt.Sprintf("%.1f of %.0f", r.Ratio, r.FullRatio), colText),
		next,
		line("100% at", groupedKRX(r.FullBalance, false), colText),
	}
	cells := append(dialCells(value), []seg{{fmt.Sprintf("0%*s", dialColumns-1, "100"), colDim}})
	rows := make([][]seg, len(cells))
	for i := range cells {
		rows[i] = append(append([]seg{{" ", colText}}, cells[i]...), seg{"   ", colText})
		rows[i] = append(rows[i], readout[i]...)
	}
	return rows
}

func segsWidth(segs []seg) int {
	n := 0
	for _, s := range segs {
		n += utf8.RuneCountInString(s.text)
	}
	return n
}
