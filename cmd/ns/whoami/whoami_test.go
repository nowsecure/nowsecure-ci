package whoami

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
)

const userRef = "2c2b2a29-2827-4625-a423-222120191817"

type routeDoer map[string]string

func (d routeDoer) Do(req *http.Request) (*http.Response, error) {
	body, ok := d[req.URL.Path]
	status := http.StatusOK
	if !ok {
		body, status = `{"name":"NotFound","message":"no route","statusCode":404}`, http.StatusNotFound
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Body:       io.NopCloser(bytes.NewReader([]byte(body))),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
	}, nil
}

func jwt(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func run(t *testing.T, doer routeDoer, token string) (string, error) {
	client, err := platformapi.ClientFromConfig(platformapi.Config{Host: "https://localhost:8080", Token: token}, doer)
	require.NoError(t, err)

	out := filepath.Join(t.TempDir(), "out.json")
	config := &internal.BaseConfig{PlatformClient: client, Output: out, OutputFormat: output.JSON}
	ctx := zerolog.New(io.Discard).WithContext(context.Background())
	runErr := Whoami(ctx, token, config)

	got, _ := os.ReadFile(out)
	return string(got), runErr
}

func TestWhoami(t *testing.T) {
	doer := routeDoer{
		"/account/user/" + userRef: `{"ref":"` + userRef + `","name":"CI Bot","email":"ci@example.com","username":"cibot","is_service_account":true,"active":true,"created_at":"","updated_at":null,"groups":[],"roles":[],"all_capabilities":[],"capabilities":[],"privileges":[],"id":1,"organizationId":2,"organization_id":2,"OrganizationId":2,"groupRefs":[]}`,
		"/my/organization":         `{"ref":"6e6d6c6b-6a69-4867-a665-646362616059","name":"Example Org","id":2,"active":true,"created_at":""}`,
	}

	got, err := run(t, doer, jwt(`{"sub":"`+userRef+`","iss":"nowsecure"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{
		"user": {"ref":"`+userRef+`","name":"CI Bot","email":"ci@example.com","username":"cibot","is_service_account":true},
		"organization": {"ref":"6e6d6c6b-6a69-4867-a665-646362616059","name":"Example Org"}
	}`, got)
}

func TestWhoamiRejectsNonJWT(t *testing.T) {
	for _, token := range []string{"plain-token", jwt(`{"iss":"nowsecure"}`), jwt(`{"sub":"not-a-uuid"}`), "a.!!!.c"} {
		_, err := run(t, routeDoer{}, token)
		require.ErrorContains(t, err, "token is not a NowSecure API token", token)
	}
}

func TestWhoamiUserLookupFails(t *testing.T) {
	_, err := run(t, routeDoer{}, jwt(`{"sub":"`+userRef+`"}`))
	require.ErrorContains(t, err, "failed to look up user "+userRef)
}
