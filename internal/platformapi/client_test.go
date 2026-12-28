package platformapi

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

type statusDoer struct {
	status      int
	body        string
	contentType string
}

func (d statusDoer) Do(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: d.status,
		Status:     http.StatusText(d.status),
		Body:       io.NopCloser(bytes.NewReader([]byte(d.body))),
		Header:     http.Header{"Content-Type": []string{cmp.Or(d.contentType, "text/html")}},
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

func TestHTTPStatus(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		contentType string
		body        string
		wantText    string
		wantLabErr  bool
	}{
		{"no body", http.StatusBadGateway, "text/html", "<html>error</html>", "unexpected response status Bad Gateway", false},
		{"lab route body", http.StatusNotFound, "application/json", `{"status":"404","name":"NotFound","message":"gone"}`, "HTTP 404 - NotFound: gone", true},
		{"statusCode body", http.StatusForbidden, "application/json", `{"statusCode":403,"error":"Forbidden","message":"denied"}`, "HTTP 403 - Forbidden: denied", true},
		{"body without a status", http.StatusServiceUnavailable, "application/json", `{"message":"try later"}`, "Service Unavailable: HTTP unknown - unknown: try later", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doer := statusDoer{status: tc.status, body: tc.body, contentType: tc.contentType}
			client, err := ClientFromConfig(Config{Host: "https://localhost:8080"}, doer)
			require.NoError(t, err)

			_, err = GetFindings(context.Background(), client, 1)
			require.EqualError(t, err, tc.wantText)
			code, ok := HTTPStatus(err)
			require.True(t, ok)
			require.Equal(t, tc.status, code)

			// main logs the body of a LabRouteError that it can reach directly.
			_, isLabErr := err.(*LabRouteError)
			require.Equal(t, tc.wantLabErr, isLabErr)
		})
	}

	_, ok := HTTPStatus(errors.New("dial tcp: connection refused"))
	require.False(t, ok)
}
