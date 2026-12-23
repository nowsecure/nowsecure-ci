package platformapi

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLabRouteErrorMessage(t *testing.T) {
	cases := map[string]string{
		`{"status":"404","name":"NotFound","message":"no such user"}`: "HTTP 404 - NotFound: no such user",
		`{"statusCode":403,"error":"Forbidden","message":"denied"}`:   "HTTP 403 - Forbidden: denied",
		`{"message":"only a message"}`:                                "HTTP unknown - unknown: only a message",
		`{}`:                                                          "HTTP error with an unrecognized response body",
	}

	for body, want := range cases {
		var e LabRouteError
		require.NoError(t, json.Unmarshal([]byte(body), &e))
		assert.Equal(t, want, e.Error(), body)
	}
}

func TestLabRouteErrorStatusCode(t *testing.T) {
	cases := map[string]int{
		`{"status":"404","name":"NotFound","message":"no such user"}`: 404,
		`{"statusCode":403,"error":"Forbidden","message":"denied"}`:   403,
	}
	for body, want := range cases {
		var e LabRouteError
		require.NoError(t, json.Unmarshal([]byte(body), &e))
		got, err := e.StatusCode()
		require.NoError(t, err, body)
		assert.Equal(t, want, got, body)
	}

	var e LabRouteError
	require.NoError(t, json.Unmarshal([]byte(`{"message":"only a message"}`), &e))
	_, err := e.StatusCode()
	require.Error(t, err)
}
