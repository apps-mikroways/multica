package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/multica-ai/multica/server/internal/auth"
)

// TestCredentialRoutesRejectRestrictedPAT exercises the real Auth -> router ->
// handler chain: a restricted mul_ PAT cannot mint, list or revoke credentials,
// and can still renew and revoke itself. The client forges X-Actor-Source to
// prove that a header cannot change how the token is classified.
func TestCredentialRoutesRejectRestrictedPAT(t *testing.T) {
	if testPool == nil {
		t.Skip("no database connection")
	}
	ctx := context.Background()

	insertPAT := func(name string, restricted bool) (raw, id string) {
		t.Helper()
		raw, err := auth.GeneratePATToken()
		if err != nil {
			t.Fatalf("generate pat: %v", err)
		}
		if err := testPool.QueryRow(ctx, `
			INSERT INTO personal_access_token (user_id, name, token_hash, token_prefix, restricted)
			VALUES ($1, $2, $3, $4, $5) RETURNING id::text
		`, testUserID, name, auth.HashToken(raw), raw[:12], restricted).Scan(&id); err != nil {
			t.Fatalf("insert pat: %v", err)
		}
		return raw, id
	}
	t.Cleanup(func() {
		testPool.Exec(context.Background(), `DELETE FROM personal_access_token WHERE user_id = $1 AND name LIKE 'restricted-pat-it-%'`, testUserID)
	})

	restrictedPAT, restrictedID := insertPAT("restricted-pat-it-self", true)
	plainPAT, plainID := insertPAT("restricted-pat-it-plain", false)

	isActive := func(id string) bool {
		var revoked bool
		if err := testPool.QueryRow(ctx, `SELECT revoked FROM personal_access_token WHERE id = $1`, id).Scan(&revoked); err != nil {
			t.Fatalf("read pat: %v", err)
		}
		return !revoked
	}
	countPATs := func() int {
		var n int
		if err := testPool.QueryRow(ctx, `SELECT count(*) FROM personal_access_token WHERE user_id = $1 AND NOT revoked`, testUserID).Scan(&n); err != nil {
			t.Fatalf("count pats: %v", err)
		}
		return n
	}
	do := func(t *testing.T, method, path, bearer string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req, err := http.NewRequest(method, testServer.URL+path, &buf)
		if err != nil {
			t.Fatalf("create request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Actor-Source", "member")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("perform request: %v", err)
		}
		return resp
	}

	before := countPATs()
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{name: "cli-token", method: http.MethodPost, path: "/api/cli-token"},
		{name: "create pat", method: http.MethodPost, path: "/api/tokens", body: map[string]any{"name": "restricted-pat-it-escalation"}},
		{name: "list pats", method: http.MethodGet, path: "/api/tokens"},
		{name: "revoke other pat", method: http.MethodDelete, path: "/api/tokens/" + plainID},
		{name: "revoke itself by id", method: http.MethodDelete, path: "/api/tokens/" + restrictedID},
		{name: "lark binding redeem", method: http.MethodPost, path: "/api/lark/binding/redeem", body: map[string]any{"token": "not-a-binding-token"}},
		{name: "slack binding redeem", method: http.MethodPost, path: "/api/slack/binding/redeem", body: map[string]any{"token": "not-a-binding-token"}},
		{name: "dingtalk binding redeem", method: http.MethodPost, path: "/api/dingtalk/binding/redeem", body: map[string]any{"token": "not-a-binding-token"}},
		{name: "wecom binding redeem", method: http.MethodPost, path: "/api/wecom/binding/redeem", body: map[string]any{"token": "not-a-binding-token"}},
		{name: "telegram binding redeem", method: http.MethodPost, path: "/api/telegram/binding/redeem", body: map[string]any{"token": "not-a-binding-token"}},
		{name: "daemon workspaces", method: http.MethodGet, path: "/api/daemon/workspaces"},
	} {
		t.Run("restricted "+tc.name, func(t *testing.T) {
			resp := do(t, tc.method, tc.path, restrictedPAT, tc.body)
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body: %s)", resp.StatusCode, body)
			}
			// RequireHumanActor also answers 403; the message proves the
			// restricted-PAT guard is the one that refused.
			if !bytes.Contains(body, []byte("restricted personal access token")) {
				t.Fatalf("body = %s, want the restricted PAT error", body)
			}
		})
	}
	if after := countPATs(); after != before {
		t.Fatalf("active PAT count changed %d -> %d; rejected requests must have no side effect", before, after)
	}

	// A restricted PAT keeps its owner's ordinary access.
	t.Run("restricted reads /api/me", func(t *testing.T) {
		resp := do(t, http.MethodGet, "/api/me", restrictedPAT, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})
	t.Run("restricted renews itself", func(t *testing.T) {
		resp := do(t, http.MethodPost, "/api/tokens/current/renew", restrictedPAT, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})

	// Unrestricted PATs keep their behavior.
	t.Run("unrestricted reaches the daemon API", func(t *testing.T) {
		resp := do(t, http.MethodGet, "/api/daemon/workspaces", plainPAT, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})
	t.Run("unrestricted lists pats", func(t *testing.T) {
		resp := do(t, http.MethodGet, "/api/tokens", plainPAT, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("restricted revokes itself", func(t *testing.T) {
		resp := do(t, http.MethodDelete, "/api/tokens/current", restrictedPAT, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", resp.StatusCode)
		}
		if isActive(restrictedID) {
			t.Fatal("restricted PAT is still active after revoking itself")
		}
		if !isActive(plainID) {
			t.Fatal("revoking the current PAT revoked another PAT")
		}
		after := do(t, http.MethodGet, "/api/me", restrictedPAT, nil)
		defer after.Body.Close()
		if after.StatusCode != http.StatusUnauthorized {
			t.Fatalf("revoked PAT status = %d, want 401", after.StatusCode)
		}
	})

	t.Run("task token cannot revoke current", func(t *testing.T) {
		var agentID string
		if err := testPool.QueryRow(ctx, `SELECT id::text FROM agent WHERE workspace_id = $1 ORDER BY created_at LIMIT 1`, testWorkspaceID).Scan(&agentID); err != nil {
			t.Fatalf("load integration-test agent: %v", err)
		}
		matToken := mintAgentTaskToken(t, agentID, ensureAgentTask(t, agentID), testUserID)
		resp := do(t, http.MethodDelete, "/api/tokens/current", matToken, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
	})
}
