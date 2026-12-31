package mgmt

import (
	"fmt"
	"strings"
)

// unifiedDiff is a plain line diff of a and b (longest common subsequence) with three lines of context, and the number
// of changed lines. Config files are small, so the quadratic table is fine.
func unifiedDiff(a, b string) (string, int) {
	al, bl := strings.Split(strings.TrimRight(a, "\n"), "\n"), strings.Split(strings.TrimRight(b, "\n"), "\n")
	n, m := len(al), len(bl)
	if n*m > 4_000_000 {
		return "(the files are too large to diff here)", -1
	}
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type op struct {
		k byte // ' ', '-', '+'
		t string
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && al[i] == bl[j]:
			ops = append(ops, op{' ', al[i]})
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			ops = append(ops, op{'+', bl[j]})
			j++
		default:
			ops = append(ops, op{'-', al[i]})
			i++
		}
	}
	changed := 0
	keep := make([]bool, len(ops))
	for k, o := range ops {
		if o.k == ' ' {
			continue
		}
		changed++
		for c := max(0, k-3); c <= min(len(ops)-1, k+3); c++ {
			keep[c] = true
		}
	}
	if changed == 0 {
		return "", 0
	}
	var sb strings.Builder
	sb.WriteString("--- installed\n+++ proposed\n")
	gap := false
	for k, o := range ops {
		if !keep[k] {
			gap = true
			continue
		}
		if gap {
			sb.WriteString("@@\n")
			gap = false
		}
		fmt.Fprintf(&sb, "%c%s\n", o.k, o.t)
	}
	return sb.String(), changed
}
