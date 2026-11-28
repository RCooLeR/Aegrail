package bootstrap

import (
	"github.com/RCooLeR/kit/logx"
	"github.com/rs/zerolog"
)

// NewLogger builds the Hub's root logger on stderr: JSON when
// AEGRAIL_LOG_FORMAT is exactly "json", readable console lines otherwise. A
// level zerolog does not know (including one padded with spaces) falls back to
// info instead of stopping the Hub, as it always has.
func NewLogger(cfg LoggingConfig) zerolog.Logger {
	level := cfg.Level
	if _, err := zerolog.ParseLevel(level); err != nil {
		level = zerolog.InfoLevel.String()
	}
	logger, err := logx.New(logx.Options{Level: level, Console: cfg.Format != "json"})
	if err != nil {
		// logx refuses only an unknown level, which was replaced above; should
		// it ever refuse more, keep logging at info rather than not at all.
		logger, _ = logx.New(logx.Options{Console: cfg.Format != "json"})
	}
	return logger
}
