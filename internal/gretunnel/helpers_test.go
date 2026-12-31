package gretunnel

import (
	"log/slog"
	"time"
)

func nilLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }
func sleepMS(n int)           { time.Sleep(time.Duration(n) * time.Millisecond) }
