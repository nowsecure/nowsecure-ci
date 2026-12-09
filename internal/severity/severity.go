// Package severity ranks NowSecure finding severities.
package severity

import (
	"fmt"
	"strings"
)

type Level int

const (
	Info Level = iota
	Low
	Medium
	High
	Critical
)

var names = []string{"info", "low", "medium", "high", "critical"}

// Names lists the accepted severity names from lowest to highest.
func Names() []string {
	return append([]string(nil), names...)
}

func (l Level) String() string {
	return names[l]
}

// Parse accepts a severity name for a flag value and rejects anything unknown.
func Parse(s string) (Level, error) {
	for i, n := range names {
		if strings.EqualFold(s, n) {
			return Level(i), nil
		}
	}
	return Info, fmt.Errorf("invalid severity %q: must be one of %s", s, strings.Join(names, ", "))
}

// Of ranks a severity reported by the API. Unrecognized values rank as Info so that
// they never trip a gate.
func Of(s string) Level {
	l, err := Parse(s)
	if err != nil {
		return Info
	}
	return l
}
