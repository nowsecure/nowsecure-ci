package internal

import (
	"os"

	"github.com/rs/zerolog"
)

func LoggerWithLevel(level zerolog.Level) zerolog.Logger {
	return zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr}).
		With().
		Timestamp().
		Logger().
		Level(level)
}
