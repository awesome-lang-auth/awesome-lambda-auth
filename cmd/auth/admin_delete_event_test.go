package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	auth "github.com/nik2208/awesome-go-auth"

	"github.com/nik2208/awesome-lambda-auth/internal/config"
)

// admin.deleteUserEmitsEvent: DELETE /admin/api/users/{id}, called by the
// identity service on admin.machineAccess, enqueues the same
// identity.user.deleted webhook DELETE /auth/account enqueues.

func adminDeleteEventEnv(emit bool) []string {
	return []string{
		"AWESOME_AUTH_ADMIN_ENABLED", "true",
		"AWESOME_AUTH_ADMIN_ACCESS_POLICY", config.AdminAccessPolicyIsAdmin,
		"AWESOME_AUTH_ADMIN_MACHINE_ACCESS_IAM_PRINCIPALS", testMachineRole,
		"AWESOME_AUTH_ADMIN_DELETE_USER_EMITS_EVENT", fmt.Sprint(emit),
		"AWESOME_AUTH_RATE_LIMIT_ENABLED", "false",
	}
}

// deletedBodies returns the identity.user.deleted envelopes enqueued so far,
// keyed by metadata.userId, with the user id and the timestamp taken out so
// that what is left can be compared.
func deletedBodies(t *testing.T, rec *recordingDeliverer) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, a := range rec.seen() {
		if a.Event != auth.EventUserDeleted {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(a.Body, &body); err != nil {
			t.Fatalf("webhook body: %v", err)
		}
		meta, _ := body["metadata"].(map[string]any)
		id, _ := meta["userId"].(string)
		delete(meta, "userId")
		delete(meta, "correlationId")
		delete(body, "timestamp")
		raw, _ := json.Marshal(body)
		out[id] = string(raw)
	}
	return out
}

func userIDOf(t *testing.T, app *App, access string) string {
	t.Helper()
	me := decodeBody(t, invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""))
	id, _ := me["id"].(string)
	if id == "" {
		t.Fatalf("/me = %v, want the user's id", me)
	}
	return id
}

func TestAdminDeletionEnqueuesTheAccountDeletionWebhook(t *testing.T) {
	t.Parallel()
	bundle := newToolsBundle()
	subscribe(t, bundle, auth.WebhookConfig{
		URL: "https://receiver.example.test/hook", Events: []string{auth.EventUserDeleted}, Secret: "s",
	})
	rec := &recordingDeliverer{}
	app := newQueuedApp(t, bundle, rec, adminDeleteEventEnv(true)...)

	selfAccess, _ := bearerTokens(t, app, "self-deleted@example.test")
	selfID := userIDOf(t, app, selfAccess)
	if del := invoke(t, app, http.MethodDelete, "/auth/account", bearer(selfAccess), nil, ""); del.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /auth/account = %d (%s)", del.StatusCode, del.Body)
	}

	adminAccess, _ := bearerTokens(t, app, "admin-deleted@example.test")
	adminID := userIDOf(t, app, adminAccess)
	path := "/admin/api/users/" + adminID
	if del := invokeIAM(t, app, http.MethodDelete, path, jsonHeaders(), testMachineCaller, ""); del.StatusCode != http.StatusOK {
		t.Fatalf("DELETE %s as the identity service = %d (%s)", path, del.StatusCode, del.Body)
	}

	bodies := deletedBodies(t, rec)
	if len(bodies) != 2 || bodies[selfID] == "" || bodies[adminID] == "" {
		t.Fatalf("identity.user.deleted enqueued for %v, want one per route (%s, %s)", bodies, selfID, adminID)
	}
	if bodies[selfID] != bodies[adminID] {
		t.Fatalf("the two envelopes differ:\n account %s\n admin   %s", bodies[selfID], bodies[adminID])
	}
}

func TestAdminDeletionWithoutTheOptionEnqueuesNothing(t *testing.T) {
	t.Parallel()
	bundle := newToolsBundle()
	subscribe(t, bundle, auth.WebhookConfig{
		URL: "https://receiver.example.test/hook", Events: []string{auth.EventUserDeleted}, Secret: "s",
	})
	rec := &recordingDeliverer{}
	app := newQueuedApp(t, bundle, rec, adminDeleteEventEnv(false)...)

	access, _ := bearerTokens(t, app, "quiet-deleted@example.test")
	id := userIDOf(t, app, access)
	if del := invokeIAM(t, app, http.MethodDelete, "/admin/api/users/"+id, jsonHeaders(), testMachineCaller, ""); del.StatusCode != http.StatusOK {
		t.Fatalf("admin DELETE = %d (%s)", del.StatusCode, del.Body)
	}
	if bodies := deletedBodies(t, rec); len(bodies) != 0 {
		t.Fatalf("enqueued %v without admin.deleteUserEmitsEvent, want nothing", bodies)
	}
}

// Without tools.enabled the core has no bus: the option is accepted, the
// deletion works, and the loader says the event goes nowhere.
func TestAdminDeletionEventWithoutToolsWarns(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	var mu sync.Mutex
	env := with(baseEnv(), adminDeleteEventEnv(true)...)
	app, err := New(t.Context(), Options{
		Getenv: envFunc(env), Logger: newLogger(&lockedWriter{w: &logs, mu: &mu}, slog.LevelWarn), Stores: memoryStores,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(app.Close)
	access, _ := bearerTokens(t, app, "no-tools@example.test")
	id := userIDOf(t, app, access)
	if del := invokeIAM(t, app, http.MethodDelete, "/admin/api/users/"+id, jsonHeaders(), testMachineCaller, ""); del.StatusCode != http.StatusOK {
		t.Fatalf("admin DELETE = %d (%s)", del.StatusCode, del.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "admin.deleteUserEmitsEvent") || !strings.Contains(logs.String(), "tools.enabled") {
		t.Errorf("started without the warning naming tools.enabled: %s", logs.String())
	}
}
