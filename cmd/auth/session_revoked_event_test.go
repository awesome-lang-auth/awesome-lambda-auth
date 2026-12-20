package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	auth "github.com/nik2208/awesome-go-auth"
)

// sessions.emitRevokedEvents, sessions.revokeOthersOnPasswordChange and
// registration.checkEmail on the composed application: what a webhook
// subscriber is sent, and what each route answers.

type endedSession struct {
	event, userID, sessionID, reason string
	sessionIDs                       []string
}

func endedSessions(t *testing.T, rec *recordingDeliverer) []endedSession {
	t.Helper()
	var out []endedSession
	for _, a := range rec.seen() {
		if a.Event != auth.EventSessionRevoked && a.Event != auth.EventAuthLogout {
			continue
		}
		var body struct {
			Data struct {
				Reason     string   `json:"reason"`
				SessionIDs []string `json:"sessionIds"`
			} `json:"data"`
			Metadata struct {
				UserID    string `json:"userId"`
				SessionID string `json:"sessionId"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(a.Body, &body); err != nil {
			t.Fatalf("webhook body: %v: %s", err, a.Body)
		}
		out = append(out, endedSession{a.Event, body.Metadata.UserID, body.Metadata.SessionID, body.Data.Reason, body.Data.SessionIDs})
	}
	return out
}

func endedSessionsApp(t *testing.T, on bool) (*App, *recordingDeliverer) {
	t.Helper()
	bundle := newToolsBundle()
	subscribe(t, bundle, auth.WebhookConfig{
		URL: "https://receiver.example.test/hook", Events: []string{auth.EventSessionRevoked, auth.EventAuthLogout}, Secret: "s",
	})
	rec := &recordingDeliverer{}
	return newQueuedApp(t, bundle, rec,
		"AWESOME_AUTH_SESSIONS_EMIT_REVOKED_EVENTS", fmt.Sprint(on),
		"AWESOME_AUTH_SESSIONS_REVOKE_OTHERS_ON_PASSWORD_CHANGE", fmt.Sprint(on),
		"AWESOME_AUTH_REGISTRATION_CHECK_EMAIL", fmt.Sprint(on),
		"AWESOME_AUTH_RATE_LIMIT_ENABLED", "false"), rec
}

func sidOf(t *testing.T, access string) string {
	t.Helper()
	sid, _ := jwsPayload(t, access)["sid"].(string)
	if sid == "" {
		t.Fatal("the access token names no session")
	}
	return sid
}

func TestAPasswordChangeEndsAndAnnouncesTheOthers(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		app, rec := endedSessionsApp(t, on)
		const email = "change@example.test"
		mine, mineRefresh := bearerTokens(t, app, email)
		bearerJSON := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
		other := decodeBody(t, invoke(t, app, http.MethodPost, "/auth/login", bearerJSON, nil, loginBody(email, testPassword)))
		userID := userIDOf(t, app, mine)

		resp := invoke(t, app, http.MethodPost, "/auth/change-password", bearer(mine), nil,
			fmt.Sprintf(`{"currentPassword":%q,"newPassword":"another-correct-horse-battery"}`, testPassword))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("on=%v: change-password = %d %s", on, resp.StatusCode, resp.Body)
		}
		refresh := func(token any) int {
			return invoke(t, app, http.MethodPost, "/auth/refresh", bearerJSON, nil, fmt.Sprintf(`{"refreshToken":%q}`, token)).StatusCode
		}
		if got := refresh(mineRefresh); got != http.StatusOK {
			t.Errorf("on=%v: the session that changed the password refreshes %d, want 200", on, got)
		}
		wantOther := http.StatusOK
		if on {
			wantOther = http.StatusUnauthorized
		}
		if got := refresh(other["refreshToken"]); got != wantOther {
			t.Errorf("on=%v: the other session refreshes %d, want %d", on, got, wantOther)
		}
		got := endedSessions(t, rec)
		if !on {
			if len(got) != 0 {
				t.Errorf("announced %+v with the key off", got)
			}
			continue
		}
		sid := sidOf(t, other["accessToken"].(string))
		if len(got) != 1 || got[0].event != auth.EventSessionRevoked || got[0].userID != userID || got[0].sessionID != sid ||
			got[0].reason != auth.SessionRevokedByPasswordChange || !slices.Equal(got[0].sessionIDs, []string{sid}) {
			t.Errorf("announced %+v, want session %s of %s once", got, sid, userID)
		}
	}
}

func TestClosingASessionAndSigningOutAreAnnounced(t *testing.T) {
	t.Parallel()
	app, rec := endedSessionsApp(t, true)
	access, _ := bearerTokens(t, app, "close@example.test")
	sid := sidOf(t, access)
	if resp := invoke(t, app, http.MethodDelete, "/auth/sessions/"+sid, bearer(access), nil, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE session = %d %s", resp.StatusCode, resp.Body)
	}
	// With the access token alone, as an app that lost its refresh token does.
	second, _ := bearerTokens(t, app, "bye@example.test")
	if resp := invoke(t, app, http.MethodPost, "/auth/logout", bearer(second), nil, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("logout = %d %s", resp.StatusCode, resp.Body)
	}
	got := endedSessions(t, rec)
	if len(got) != 2 ||
		got[0].event != auth.EventSessionRevoked || got[0].sessionID != sid || got[0].reason != auth.SessionRevokedByUser ||
		got[1].event != auth.EventAuthLogout || got[1].sessionID != sidOf(t, second) || got[1].userID == "" {
		t.Errorf("announced %+v", got)
	}
}

func TestRegistrationChecksTheAddressWhenAsked(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		app, _ := endedSessionsApp(t, on)
		resp := invoke(t, app, http.MethodPost, "/auth/register", jsonHeaders(), nil, loginBody("mario@gmail", testPassword))
		want := http.StatusCreated
		if on {
			want = http.StatusBadRequest
		}
		if resp.StatusCode != want || (on && decodeBody(t, resp)["code"] != "INVALID_INPUT") {
			t.Errorf("on=%v: register = %d %s, want %d", on, resp.StatusCode, resp.Body, want)
		}
	}
}
