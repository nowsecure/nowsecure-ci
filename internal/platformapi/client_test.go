package platformapi

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

type statusDoer struct {
	status int
	body   string
}

func (d statusDoer) Do(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: d.status,
		Status:     http.StatusText(d.status),
		Body:       io.NopCloser(bytes.NewReader([]byte(d.body))),
		Header:     http.Header{"Content-Type": []string{"text/html"}},
	}, nil
}

// A non-JSON error response (e.g. a gateway's HTML error page) leaves JSON4XX/JSON5XX nil. It
// must not be returned as a nil *LabRouteError, which panics when the caller logs it.
func TestCancelAssessmentErrorWithoutBody(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusBadGateway} {
		client, err := ClientFromConfig(Config{Host: "https://localhost:8080"}, statusDoer{status: status, body: "<html>error</html>"})
		require.NoError(t, err)

		err = CancelAssessment(context.Background(), client, "android", "com.example.app", 1)
		require.Error(t, err)
		require.NotPanics(t, func() { _ = err.Error() })
		require.Contains(t, err.Error(), http.StatusText(status))
	}
}
