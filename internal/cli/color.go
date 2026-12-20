package cli

import (
	"io"
	"os"
	"strings"
)

const (
	ansiReset      = "\x1b[0m"
	ansiBold       = "\x1b[1m"
	ansiDim        = "\x1b[2m"
	ansiGreen      = "\x1b[32m"
	ansiYellow     = "\x1b[33m"
	ansiBoldRed    = "\x1b[1;31m"
	ansiBoldYellow = "\x1b[1;33m"
)

type fdHolder interface {
	Fd() uintptr
}

func writerIsTerminal(w io.Writer) bool {
	f, ok := w.(fdHolder)
	if !ok {
		return false
	}
	return fdIsTerminal(f.Fd())
}

// colorEnabledForWriter enables ANSI styling only when writing to a terminal
// and neither NO_COLOR (non-empty, per no-color.org) nor TERM=dumb is set.
func colorEnabledForWriter(w io.Writer, isTerminal func(io.Writer) bool, lookupEnv func(string) (string, bool)) bool {
	if v, ok := lookupEnv("NO_COLOR"); ok && v != "" {
		return false
	}
	if term, ok := lookupEnv("TERM"); ok && strings.EqualFold(strings.TrimSpace(term), "dumb") {
		return false
	}
	return isTerminal(w)
}

func (a *App) useColor(w io.Writer) bool {
	isTTY := a.IsOutputTTY
	if isTTY == nil {
		isTTY = writerIsTerminal
	}
	return colorEnabledForWriter(w, isTTY, os.LookupEnv)
}

func (a *App) styleText(w io.Writer, code, text string) string {
	if !a.useColor(w) {
		return text
	}
	return code + text + ansiReset
}

func (a *App) formatError(w io.Writer, text string) string {
	return a.styleText(w, ansiBoldRed, text)
}

func (a *App) formatWarning(w io.Writer, text string) string {
	return a.styleText(w, ansiBoldYellow, text)
}

func (a *App) formatCaution(w io.Writer, text string) string {
	return a.styleText(w, ansiYellow, text)
}

func (a *App) formatOK(w io.Writer, text string) string {
	return a.styleText(w, ansiGreen, text)
}

func (a *App) formatBold(w io.Writer, text string) string {
	return a.styleText(w, ansiBold, text)
}

func (a *App) formatDim(w io.Writer, text string) string {
	return a.styleText(w, ansiDim, text)
}
