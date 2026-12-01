package hscontrol

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/types/key"
)

func postConfirmation(t *testing.T, b *oidcBrowser, authID types.AuthID, csrf, name string) (int, string) {
	t.Helper()
	resp, err := b.client.PostForm(b.srv.URL+"/register/confirm/"+authID.String(), url.Values{
		registerConfirmCSRFCookie: {csrf}, "given_name": {name},
	})
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

func TestOIDCConfirmationRequiresNameWithoutConsumingSession(t *testing.T) {
	for i, name := range []string{"", "two words", "network.example", strings.Repeat("x", 64)} {
		t.Run(fmt.Sprintf("invalid-label-%d", i), func(t *testing.T) {
			b := newOIDCBrowser(t)
			authID, registerURL := b.pendingNode(t)
			_, _, body := b.get(t, registerURL)
			csrf := csrfInputRe.FindStringSubmatch(body)[1]
			before := b.app.state.ListNodes().Len()
			status, body := postConfirmation(t, b, authID, csrf, name)
			require.Equal(t, http.StatusBadRequest, status)
			require.Contains(t, body, "Choose a name for this device")
			cached, ok := b.app.state.GetAuthCacheEntry(authID)
			require.True(t, ok)
			require.False(t, cached.IsFinished())
			require.Equal(t, before, b.app.state.ListNodes().Len())
			status, _ = postConfirmation(t, b, authID, csrf, "chosen-tablet")
			require.Equal(t, http.StatusOK, status)
			confirmURL, err := url.Parse(b.srv.URL + "/register/confirm/" + authID.String())
			require.NoError(t, err)
			b.client.Jar.SetCookies(confirmURL, []*http.Cookie{{Name: registerConfirmCSRFCookie, Value: csrf, Path: "/"}})
			status, _ = postConfirmation(t, b, authID, csrf, "other-tablet")
			require.Equal(t, http.StatusGone, status)
		})
	}
}

func TestOIDCConfirmationNamesLocalhostDevice(t *testing.T) {
	b := newOIDCBrowser(t)
	authID := types.MustAuthID()
	require.NoError(t, b.app.state.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: key.NewMachine().Public(), NodeKey: key.NewNode().Public(), Hostname: "localhost",
	})))
	_, _, body := b.get(t, b.publicURL+"/register/"+authID.String())
	require.Contains(t, body, `name="given_name"`)
	require.Contains(t, body, `value=""`)
	require.Contains(t, body, "Choose a name for this device")
	csrf := csrfInputRe.FindStringSubmatch(body)[1]
	status, _ := postConfirmation(t, b, authID, csrf, "travel-tablet")
	require.Equal(t, http.StatusOK, status)
	require.True(t, b.app.state.ListNodes().ContainsFunc(func(n types.NodeView) bool {
		return n.Hostname() == "localhost" && n.GivenName() == "travel-tablet" && n.GivenNameExplicit()
	}))
}

func TestOIDCConfirmationCollisionCanBeCorrected(t *testing.T) {
	b := newOIDCBrowser(t)
	for i := range 2 {
		authID, registerURL := b.pendingNode(t)
		_, _, body := b.get(t, registerURL)
		csrf := csrfInputRe.FindStringSubmatch(body)[1]
		status, body := postConfirmation(t, b, authID, csrf, "tablet")
		if i == 0 {
			require.Equal(t, http.StatusOK, status)
			continue
		}
		require.Equal(t, http.StatusConflict, status)
		require.Contains(t, body, "already in use")
		cached, ok := b.app.state.GetAuthCacheEntry(authID)
		require.True(t, ok)
		require.False(t, cached.IsFinished())
		status, _ = postConfirmation(t, b, authID, csrf, "tablet-two")
		require.Equal(t, http.StatusOK, status)
	}
}

func TestOIDCConfirmationIgnoresQueryNamesAndRejectsDuplicateFormNames(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		t.Run(fmt.Sprintf("duplicate-%t", duplicate), func(t *testing.T) {
			b := newOIDCBrowser(t)
			authID, registerURL := b.pendingNode(t)
			_, _, body := b.get(t, registerURL)
			csrf := csrfInputRe.FindStringSubmatch(body)[1]
			fields := url.Values{registerConfirmCSRFCookie: {csrf}}
			if duplicate {
				fields["given_name"] = []string{"tablet", "other"}
			}
			resp, err := b.client.PostForm(b.srv.URL+"/register/confirm/"+authID.String()+"?given_name=query-name", fields)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			cached, ok := b.app.state.GetAuthCacheEntry(authID)
			require.True(t, ok)
			require.False(t, cached.IsFinished())
		})
	}
}

func TestOIDCConfirmationPrefillsSanitizedClientName(t *testing.T) {
	b := newOIDCBrowser(t)
	_, registerURL := b.pendingNode(t)
	_, _, body := b.get(t, registerURL)
	require.Contains(t, body, `value="reload-victim"`)
	require.NotContains(t, body, `readonly=""`)
}
