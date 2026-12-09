package whoami

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
)

type User struct {
	Ref              uuid.UUID `json:"ref"`
	Name             string    `json:"name"`
	Email            *string   `json:"email"`
	Username         *string   `json:"username"`
	IsServiceAccount bool      `json:"is_service_account"`
}

type Organization struct {
	Ref  uuid.UUID `json:"ref"`
	Name string    `json:"name"`
}

type Identity struct {
	User         User         `json:"user"`
	Organization Organization `json:"organization"`
}

func Command(v *viper.Viper, config *internal.BaseConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the user and organization that the API token belongs to",
		Long: `Show the user and organization that the API token belongs to.

Useful for checking that a pipeline is using the intended token.`,
		Example: `ns whoami
NS_TOKEN=... ns whoami -o identity.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := internal.LoggerWithLevel(config.LogLevel).WithContext(cmd.Context())
			return Whoami(ctx, v.GetString("token"), config)
		},
	}
}

func Whoami(ctx context.Context, token string, config *internal.BaseConfig) error {
	userRef, err := tokenSubject(token)
	if err != nil {
		return err
	}

	w, err := output.New(config.Output, config.OutputFormat)
	if err != nil {
		return err
	}
	defer w.Close()

	user, err := platformapi.GetUser(ctx, config.PlatformClient, userRef)
	if err != nil {
		return fmt.Errorf("failed to look up user %s: %w", userRef, err)
	}

	org, err := platformapi.GetMyOrganization(ctx, config.PlatformClient)
	if err != nil {
		return fmt.Errorf("failed to look up organization: %w", err)
	}

	return w.Write(Identity{
		User: User{
			Ref:              user.Ref,
			Name:             user.Name,
			Email:            user.Email,
			Username:         user.Username,
			IsServiceAccount: user.IsServiceAccount,
		},
		Organization: Organization{
			Ref:  org.Ref,
			Name: org.Name,
		},
	})
}

// tokenSubject reads the user ref from the token's "sub" claim. The platform has no "current
// user" endpoint, so the token is decoded locally. Its signature is not checked here; the
// API checks it on the requests that follow.
func tokenSubject(token string) (uuid.UUID, error) {
	invalid := errors.New("token is not a NowSecure API token (expected a JWT with a user ref in its sub claim)")

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return uuid.Nil, invalid
	}

	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return uuid.Nil, invalid
	}

	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return uuid.Nil, invalid
	}

	ref, err := uuid.Parse(claims.Sub)
	if err != nil {
		return uuid.Nil, invalid
	}
	return ref, nil
}
