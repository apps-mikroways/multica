package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/multica-ai/multica/server/internal/auth"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

// insertRestrictedPATFixture creates a user with one PAT and returns the raw
// token. The rows are removed when the test ends.
func insertRestrictedPATFixture(t *testing.T, pool *pgxpool.Pool, email string, restricted bool) (rawToken, userID string) {
	t.Helper()
	ctx := context.Background()
	_, _ = pool.Exec(ctx, `DELETE FROM "user" WHERE email = $1`, email)
	if err := pool.QueryRow(ctx, `INSERT INTO "user" (name, email) VALUES ('Restricted PAT Test', $1) RETURNING id`, email).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM personal_access_token WHERE user_id = $1`, userID)
		pool.Exec(context.Background(), `DELETE FROM "user" WHERE id = $1`, userID)
	})
	raw, err := auth.GeneratePATToken()
	if err != nil {
		t.Fatalf("generate pat: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO personal_access_token (user_id, name, token_hash, token_prefix, restricted)
		VALUES ($1, 'restricted-pat-test', $2, $3, $4)
	`, userID, auth.HashToken(raw), raw[:12], restricted); err != nil {
		t.Fatalf("insert pat: %v", err)
	}
	return raw, userID
}

// serveWithPAT runs one request through mw and reports what the next handler
// saw in the request context.
func serveWithPAT(t *testing.T, mw func(http.Handler) http.Handler, rawToken string) (isPAT, isRestricted bool) {
	t.Helper()
	called := false
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		isPAT = IsPersonalAccessToken(r.Context())
		isRestricted = IsRestrictedPersonalAccessToken(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if !called {
		t.Fatalf("next handler not called (status %d, body %s)", w.Code, w.Body.String())
	}
	return isPAT, isRestricted
}

func TestAuth_RestrictedPATFromDatabase(t *testing.T) {
	pool := openPool(t)
	defer pool.Close()
	queries := db.New(pool)

	restrictedRaw, _ := insertRestrictedPATFixture(t, pool, "restricted-pat-db@multica.test", true)
	plainRaw, _ := insertRestrictedPATFixture(t, pool, "plain-pat-db@multica.test", false)

	if isPAT, isRestricted := serveWithPAT(t, Auth(queries, nil, nil), restrictedRaw); !isPAT || !isRestricted {
		t.Fatalf("restricted PAT: isPAT=%v isRestricted=%v, want true/true", isPAT, isRestricted)
	}
	if isPAT, isRestricted := serveWithPAT(t, Auth(queries, nil, nil), plainRaw); !isPAT || isRestricted {
		t.Fatalf("unrestricted PAT: isPAT=%v isRestricted=%v, want true/false", isPAT, isRestricted)
	}
}

func TestAuth_RestrictedPATFromCache(t *testing.T) {
	cache := auth.NewPATCache(newRedisTestClient(t))
	ctx := context.Background()

	restrictedRaw, plainRaw := "mul_restricted_cache_test_token", "mul_plain_cache_test_token"
	cache.Set(ctx, auth.HashToken(restrictedRaw), auth.PATCacheEntry{UserID: "cached-restricted-user", Restricted: true}, auth.AuthCacheTTL)
	cache.Set(ctx, auth.HashToken(plainRaw), auth.PATCacheEntry{UserID: "cached-plain-user"}, auth.AuthCacheTTL)

	// nil queries: a cache miss would 401, so reaching next proves a hit.
	if _, isRestricted := serveWithPAT(t, Auth(nil, cache, nil), restrictedRaw); !isRestricted {
		t.Fatal("restricted cache hit: isRestricted=false, want true")
	}
	if _, isRestricted := serveWithPAT(t, Auth(nil, cache, nil), plainRaw); isRestricted {
		t.Fatal("unrestricted cache hit: isRestricted=true, want false")
	}
}

// Every middleware that fills the shared PAT cache must store the flag, or a
// later Auth cache hit would treat a restricted token as unrestricted.
func TestPATCacheFillsKeepRestrictedFlag(t *testing.T) {
	pool := openPool(t)
	defer pool.Close()
	queries := db.New(pool)
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		email string
		mw    func(*auth.PATCache) func(http.Handler) http.Handler
	}{
		{"Auth", "restricted-pat-fill-auth@multica.test", func(c *auth.PATCache) func(http.Handler) http.Handler {
			return Auth(queries, c, nil)
		}},
		{"DaemonAuth", "restricted-pat-fill-daemon@multica.test", func(c *auth.PATCache) func(http.Handler) http.Handler {
			return DaemonAuth(queries, c, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := auth.NewPATCache(newRedisTestClient(t))
			raw, _ := insertRestrictedPATFixture(t, pool, tc.email, true)

			h := tc.mw(cache)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			h.ServeHTTP(httptest.NewRecorder(), req)

			entry, ok := cache.Get(ctx, auth.HashToken(raw))
			if !ok || !entry.Restricted {
				t.Fatalf("cache entry after %s fill = (%+v, %v), want restricted hit", tc.name, entry, ok)
			}
		})
	}
}

// Claiming a task on the daemon API mints run credentials, so DaemonAuth
// refuses restricted PATs on both the cache and the database paths.
func TestDaemonAuth_RejectsRestrictedPAT(t *testing.T) {
	cache := auth.NewPATCache(newRedisTestClient(t))
	ctx := context.Background()

	restrictedRaw, plainRaw := "mul_restricted_daemon_cache_token", "mul_plain_daemon_cache_token"
	cache.Set(ctx, auth.HashToken(restrictedRaw), auth.PATCacheEntry{UserID: "cached-restricted-user", Restricted: true}, auth.AuthCacheTTL)
	cache.Set(ctx, auth.HashToken(plainRaw), auth.PATCacheEntry{UserID: "cached-plain-user"}, auth.AuthCacheTTL)

	serve := func(raw string) int {
		h := DaemonAuth(nil, cache, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/api/daemon/workspaces", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if code := serve(restrictedRaw); code != http.StatusForbidden {
		t.Fatalf("restricted cache hit: status = %d, want 403", code)
	}
	if code := serve(plainRaw); code != http.StatusOK {
		t.Fatalf("unrestricted cache hit: status = %d, want 200", code)
	}
}
