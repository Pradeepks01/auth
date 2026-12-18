package provider

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestAppleProviderAuthCodeURL(t *testing.T) {
	newProvider := func(authURL string) AppleProvider {
		return AppleProvider{
			Config: &oauth2.Config{
				ClientID: "com.example.service",
				Endpoint: oauth2.Endpoint{
					AuthURL: authURL,
				},
				RedirectURL: "https://example.supabase.co/auth/v1/callback",
				Scopes:      []string{"email", "name"},
			},
		}
	}

	t.Run("forwards caller options, enforces form_post, and encodes spaces as %20", func(t *testing.T) {
		p := newProvider("https://appleid.apple.com/auth/authorize")

		raw := p.AuthCodeURL(
			"state-123",
			oauth2.SetAuthURLParam("nonce", "nonce-abc"),
			oauth2.SetAuthURLParam("login_hint", "user+tag@example.com"),
			oauth2.SetAuthURLParam("response_mode", "query"),
		)

		u, err := url.Parse(raw)
		require.NoError(t, err)
		require.NotContains(t, u.RawQuery, "+")
		require.Contains(t, u.RawQuery, "scope=email%20name")

		q := u.Query()
		require.Equal(t, "state-123", q.Get("state"))
		require.Equal(t, "nonce-abc", q.Get("nonce"))
		require.Equal(t, "user+tag@example.com", q.Get("login_hint"))
		require.Equal(t, "form_post", q.Get("response_mode"))
		require.Equal(t, "email name", q.Get("scope"))
	})

	t.Run("does not panic on malformed base AuthURL", func(t *testing.T) {
		p := newProvider("://invalid-url")

		require.NotPanics(t, func() {
			raw := p.AuthCodeURL("state-123", oauth2.SetAuthURLParam("nonce", "nonce-abc"))
			require.True(t, strings.HasPrefix(raw, "://invalid-url"))
			require.Contains(t, raw, "nonce=nonce-abc")
			require.Contains(t, raw, "response_mode=form_post")
		})
	})
}
