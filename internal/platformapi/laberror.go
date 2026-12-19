package platformapi

import (
	"errors"
	"fmt"
	"strconv"

	nserrors "github.com/nowsecure/nowsecure-ci/internal/errors"
)

var _ nserrors.CIError = (*LabRouteError)(nil)

func (w *LabRouteError) Error() string {
	if w.Status != nil && w.Name != nil && w.Message != nil {
		return fmt.Sprintf("HTTP %s - %s: %s", *w.Status, *w.Name, *w.Message)
	}

	// Not every error body has the lab route shape (e.g. statusCode/error/message),
	// so report whatever is present rather than dereferencing missing fields.
	status := firstOf(w.Status, w.AdditionalProperties["statusCode"])
	name := firstOf(w.Name, w.AdditionalProperties["error"])
	message := firstOf(w.Message, w.Description)
	if status == "" && name == "" && message == "" {
		return "HTTP error with an unrecognized response body"
	}
	return fmt.Sprintf("HTTP %s - %s: %s", orUnknown(status), orUnknown(name), orUnknown(message))
}

func firstOf(values ...any) string {
	for _, v := range values {
		switch v := v.(type) {
		case *string:
			if v != nil && *v != "" {
				return *v
			}
		case nil:
		default:
			if s := fmt.Sprint(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func (w *LabRouteError) ExitCode() int {
	return 1
}

// StatusCode reads the status from the lab route shape or, failing that, a statusCode field.
// statusCode decodes as a float64; a whole number prints without a decimal point, and
// anything else fails Atoi, so callers fall back to the HTTP response's status.
func (w *LabRouteError) StatusCode() (int, error) {
	status := firstOf(w.Status, w.AdditionalProperties["statusCode"])
	if status == "" {
		return 0, errors.New("status code not defined on response")
	}
	return strconv.Atoi(status)
}
