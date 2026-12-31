/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tui

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// The palette of mottainai-cli.
var (
	colorAccent  = lipgloss.Color("#7D56F4")
	colorAccent2 = lipgloss.Color("#00B4D8")
	colorError   = lipgloss.Color("#F85149")
	colorWhite   = lipgloss.Color("#FFFFFF")

	mutedStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#808080"))
	borderStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#5C5C7A"))
	okStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("#3FB950"))
	warnStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#D29922"))
	infoStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#58A6FF"))
	errorStyle    = lipgloss.NewStyle().Foreground(colorError)
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(colorAccent)
	keyStyle      = lipgloss.NewStyle().Bold(true).Foreground(colorAccent2)
	selectedStyle = lipgloss.NewStyle().Bold(true).Background(colorAccent).Foreground(colorWhite)
)

func statusStyle(v string) (lipgloss.Style, bool) {
	switch v {
	case "running":
		return infoStyle, true
	case "exited 0", "healthy":
		return okStyle, true
	case "failed", "timed out", "unhealthy":
		return errorStyle, true
	case "creating", "starting", "stopping", "stopped", "drain", "drain-reboot", "cancelled":
		return warnStyle, true
	}
	if strings.HasPrefix(v, "exited ") {
		return errorStyle, true
	}
	return lipgloss.Style{}, false
}

// clean removes the escape sequences and the control characters: names and output
// arrive from the guests and must not control the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, ansi.Strip(s))
}

// cleanLine is clean for the texts of a single line.
func cleanLine(s string) string { return strings.ReplaceAll(clean(s), "\n", " ") }

// age formats a duration like 45s, 12m, 3h or 5d.
func age(d time.Duration) string {
	switch {
	case d < 0:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

func pad(s string, w int) string {
	if d := w - lipgloss.Width(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func truncate(s string, w int) string { return ansi.Truncate(s, max(w, 1), "…") }

func centerTitle(t string, width int) string {
	tw := lipgloss.Width(t)
	if tw >= width {
		return titleStyle.Render(truncate(t, width))
	}
	left := (width - tw) / 2
	return borderStyle.Render(strings.Repeat("─", left)) + titleStyle.Render(t) +
		borderStyle.Render(strings.Repeat("─", width-tw-left))
}

// omitColumns removes the last columns, at most n, if they don't fit. The last
// that remains can be cut to 12 characters.
func omitColumns(w []int, n, total int) []int {
	for ; n > 0; n-- {
		others := len(w) - 1
		for _, x := range w[:len(w)-1] {
			others += x
		}
		if last := len(w) - 1; others+min(w[last], 12) <= total {
			w[last] = min(w[last], total-others)
			break
		}
		w = w[:len(w)-1]
	}
	return w
}

// fitWidths shrinks the widest columns.
func fitWidths(w []int, total int) {
	sum := len(w) - 1
	for _, x := range w {
		sum += x
	}
	for sum > total {
		idx := 0
		for i := range w {
			if w[i] > w[idx] {
				idx = i
			}
		}
		if w[idx] <= 6 {
			return
		}
		w[idx]--
		sum--
	}
}
