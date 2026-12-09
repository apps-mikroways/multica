package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/middleware"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

// insertPATForTest creates a PAT row for the shared test user and returns
// (rawToken, patID). The row is removed when the test ends.
func insertPATForTest(t *testing.T, restricted bool, expiresAt time.Time) (string, string) {
	t.Helper()
	raw, err := auth.GeneratePATToken()
	if err != nil {
		t.Fatalf("generate pat: %v", err)
	}
	pat, err := testHandler.Queries.CreatePersonalAccessToken(context.Background(), db.CreatePersonalAccessTokenParams{
		UserID:      parseUUID(testUserID),
		Name:        "restricted-pat-test",
		TokenHash:   auth.HashToken(raw),
		TokenPrefix: raw[:12],
		ExpiresAt:   pgtype.Timestamptz{Time: expiresAt, Valid: !expiresAt.IsZero()},
		Restricted:  restricted,
	})
	if err != nil {
		t.Fatalf("create pat: %v", err)
	}
	patID := uuidToString(pat.ID)
	t.Cleanup(func() {
		testPool.Exec(context.Background(), `DELETE FROM personal_access_token WHERE id = $1`, parseUUID(patID))
	})
	return raw, patID
}

// serveWithBearer runs req through the real Auth middleware with the given
// bearer token, so the handler sees the credential exactly as in production.
func serveWithBearer(h http.HandlerFunc, req *http.Request, bearer string) *httptest.ResponseRecorder {
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	middleware.Auth(testHandler.Queries, nil, nil)(h).ServeHTTP(w, req)
	return w
}

func patIsActive(t *testing.T, patID string) bool {
	t.Helper()
	var revoked bool
	if err := testPool.QueryRow(context.Background(), `SELECT revoked FROM personal_access_token WHERE id = $1`, parseUUID(patID)).Scan(&revoked); err != nil {
		t.Fatalf("read pat %s: %v", patID, err)
	}
	return !revoked
}

func countUserPATs(t *testing.T) int {
	t.Helper()
	var n int
	if err := testPool.QueryRow(context.Background(), `SELECT count(*) FROM personal_access_token WHERE user_id = $1`, parseUUID(testUserID)).Scan(&n); err != nil {
		t.Fatalf("count pats: %v", err)
	}
	return n
}

// TestRestrictedPAT_HandlersRefuseCredentialManagement pins the handler-level
// backstop: even if a route refactor drops RejectRestrictedPAT, a restricted
// PAT cannot mint, list or revoke credentials.
func TestRestrictedPAT_HandlersRefuseCredentialManagement(t *testing.T) {
	if testHandler == nil {
		t.Skip("no database connection")
	}
	restrictedRaw, _ := insertPATForTest(t, true, time.Time{})
	_, targetID := insertPATForTest(t, false, time.Time{})
	t.Cleanup(func() {
		testPool.Exec(context.Background(), `DELETE FROM personal_access_token WHERE user_id = $1 AND name = 'restricted-escalation'`, parseUUID(testUserID))
	})
	installationID := "00000000-0000-0000-0000-000000000001"

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		req     *http.Request
	}{
		{"create pat", testHandler.CreatePersonalAccessToken, newRequest("POST", "/api/tokens", map[string]any{"name": "restricted-escalation"})},
		{"list pats", testHandler.ListPersonalAccessTokens, newRequest("GET", "/api/tokens", nil)},
		{"revoke other pat", testHandler.RevokePersonalAccessToken, withURLParam(newRequest("DELETE", "/api/tokens/"+targetID, nil), "id", targetID)},
		{"cli token", testHandler.IssueCliToken, newRequest("POST", "/api/cli-token", nil)},
		{"rotate plugin token", testHandler.RotatePluginToken, withURLParam(newRequest("POST", "/api/workspaces/"+testWorkspaceID+"/plugins/"+installationID+"/token", nil), "installationId", installationID)},
		{"revoke plugin token", testHandler.RevokePluginToken, withURLParam(newRequest("DELETE", "/api/workspaces/"+testWorkspaceID+"/plugins/"+installationID+"/token", nil), "installationId", installationID)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := countUserPATs(t)
			w := serveWithBearer(tc.handler, tc.req, restrictedRaw)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body: %s)", w.Code, w.Body.String())
			}
			if !bytes.Contains(w.Body.Bytes(), []byte(restrictedPATMessage)) {
				t.Fatalf("body = %s, want %q", w.Body.String(), restrictedPATMessage)
			}
			if bytes.Contains(w.Body.Bytes(), []byte(`"token"`)) {
				t.Fatalf("rejected request leaked a token: %s", w.Body.String())
			}
			if after := countUserPATs(t); after != before {
				t.Fatalf("PAT rows changed %d -> %d; rejected request must have no side effect", before, after)
			}
			if !patIsActive(t, targetID) {
				t.Fatal("another PAT was revoked by a restricted PAT")
			}
		})
	}
}

func TestRestrictedPAT_CanRenewItself(t *testing.T) {
	if testHandler == nil {
		t.Skip("no database connection")
	}
	raw, _ := insertPATForTest(t, true, time.Now().Add(3*24*time.Hour))

	w := serveWithBearer(testHandler.RenewCurrentPersonalAccessToken, newRequest("POST", "/api/tokens/current/renew", nil), raw)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if !decodeRenewResponse(t, w).Renewed {
		t.Fatal("renewed = false, want true")
	}
}

func TestRevokeCurrentPAT(t *testing.T) {
	if testHandler == nil {
		t.Skip("no database connection")
	}
	for _, restricted := range []bool{true, false} {
		name := "unrestricted"
		if restricted {
			name = "restricted"
		}
		t.Run(name, func(t *testing.T) {
			raw, selfID := insertPATForTest(t, restricted, time.Time{})
			_, otherID := insertPATForTest(t, false, time.Time{})

			w := serveWithBearer(testHandler.RevokeCurrentPersonalAccessToken, newRequest("DELETE", "/api/tokens/current", nil), raw)
			if w.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
			}
			if patIsActive(t, selfID) {
				t.Fatal("the calling PAT is still active")
			}
			if !patIsActive(t, otherID) {
				t.Fatal("revoking the current PAT revoked another PAT")
			}
		})
	}

	t.Run("non-PAT credential", func(t *testing.T) {
		_, otherID := insertPATForTest(t, false, time.Time{})
		w := httptest.NewRecorder()
		testHandler.RevokeCurrentPersonalAccessToken(w, newRequest("DELETE", "/api/tokens/current", nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 (body: %s)", w.Code, w.Body.String())
		}
		var body map[string]string
		_ = json.NewDecoder(w.Body).Decode(&body)
		if body["error"] == "" {
			t.Fatal("missing error message")
		}
		if !patIsActive(t, otherID) {
			t.Fatal("a non-PAT request revoked a PAT")
		}
	})
}
