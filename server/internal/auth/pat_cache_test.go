package auth

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

const redisTestDB = 11

// newRedisTestClient connects to REDIS_TEST_URL, uses this package's logical
// test DB, flushes, and skips when unset so `go test ./...` works on a stock
// laptop without a Redis instance running.
func newRedisTestClient(t *testing.T) *redis.Client {
	t.Helper()
	url := os.Getenv("REDIS_TEST_URL")
	if url == "" {
		t.Skip("REDIS_TEST_URL not set")
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		t.Fatalf("parse REDIS_TEST_URL: %v", err)
	}
	opts.DB = redisTestDB
	rdb := redis.NewClient(opts)
	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("REDIS_TEST_URL unreachable: %v", err)
	}
	if err := rdb.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("flushdb: %v", err)
	}
	t.Cleanup(func() {
		rdb.FlushDB(context.Background())
		rdb.Close()
	})
	return rdb
}

func TestPATCache_NilSafe(t *testing.T) {
	var c *PATCache // nil
	ctx := context.Background()

	if v, ok := c.Get(ctx, "any-hash"); ok || v != (PATCacheEntry{}) {
		t.Fatalf("nil cache must miss; got (%+v, %v)", v, ok)
	}
	c.Set(ctx, "any-hash", PATCacheEntry{UserID: "user-1"}, AuthCacheTTL) // no panic
	c.Invalidate(ctx, "any-hash")                                         // no panic
}

func TestNewPATCache_NilRedisReturnsNil(t *testing.T) {
	if c := NewPATCache(nil); c != nil {
		t.Fatalf("NewPATCache(nil) must return nil, got %#v", c)
	}
}

func TestPATCache_SetGetInvalidate(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	if c == nil {
		t.Fatal("NewPATCache returned nil")
	}
	ctx := context.Background()

	if _, ok := c.Get(ctx, "missing"); ok {
		t.Fatal("expected miss before set")
	}

	c.Set(ctx, "hash-A", PATCacheEntry{UserID: "user-A"}, AuthCacheTTL)
	if v, ok := c.Get(ctx, "hash-A"); !ok || v.UserID != "user-A" || v.Restricted {
		t.Fatalf("expected unrestricted hit user-A, got (%+v, %v)", v, ok)
	}

	c.Invalidate(ctx, "hash-A")
	if v, ok := c.Get(ctx, "hash-A"); ok {
		t.Fatalf("expected miss after invalidate, got (%+v, %v)", v, ok)
	}
}

// A lookup that read the token before its revocation committed must not
// re-cache it after Invalidate, whichever write lands first.
func TestPATCache_StaleFillCannotOutliveInvalidate(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	ctx := context.Background()

	// The stale fill lands after the revocation.
	c.Invalidate(ctx, "hash-A")
	c.Set(ctx, "hash-A", PATCacheEntry{UserID: "user-A"}, AuthCacheTTL)
	if v, ok := c.Get(ctx, "hash-A"); ok {
		t.Fatalf("a fill after Invalidate must not re-cache the token, got %+v", v)
	}

	// The stale fill lands before the revocation.
	c.Set(ctx, "hash-B", PATCacheEntry{UserID: "user-B"}, AuthCacheTTL)
	c.Invalidate(ctx, "hash-B")
	if v, ok := c.Get(ctx, "hash-B"); ok {
		t.Fatalf("Invalidate must replace an earlier fill, got %+v", v)
	}

	ttl, err := rdb.TTL(ctx, patCacheKey("hash-A")).Result()
	if err != nil {
		t.Fatalf("TTL: %v", err)
	}
	if ttl <= 0 || ttl > AuthCacheTTL+time.Second {
		t.Fatalf("revoked marker TTL = %v, want ~%v", ttl, AuthCacheTTL)
	}
}

// Servers on v1 return any present v1 value as the token's user id, and v2
// values carry no restricted flag, so neither key is ever written or read
// here. Invalidate must clear the legacy entries older servers filled.
func TestPATCache_InvalidateClearsLegacyKeysWithoutWritingThem(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	ctx := context.Background()

	for _, legacy := range legacyPATCacheKeys("hash-A") {
		if err := rdb.Set(ctx, legacy, "user-A", AuthCacheTTL).Err(); err != nil {
			t.Fatalf("seed legacy key %s: %v", legacy, err)
		}
	}
	c.Invalidate(ctx, "hash-A")
	for _, legacy := range legacyPATCacheKeys("hash-A") {
		if n, err := rdb.Exists(ctx, legacy).Result(); err != nil || n != 0 {
			t.Fatalf("legacy key %s exists = %d (err %v), want deleted", legacy, n, err)
		}
	}

	c.Invalidate(ctx, "hash-B")
	c.Set(ctx, "hash-C", PATCacheEntry{UserID: "user-C"}, AuthCacheTTL)
	for _, hash := range []string{"hash-B", "hash-C"} {
		for _, legacy := range legacyPATCacheKeys(hash) {
			if n, err := rdb.Exists(ctx, legacy).Result(); err != nil || n != 0 {
				t.Fatalf("cache wrote legacy key %s (exists = %d, err %v)", legacy, n, err)
			}
		}
	}
}

// A v2 entry has no restricted flag. A server still on v2 can fill one for a
// restricted token, so this server must never read it as a hit.
func TestPATCache_IgnoresV2Entries(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	ctx := context.Background()

	if err := rdb.Set(ctx, "mul:auth:pat:v2:hash-A", "user-A", AuthCacheTTL).Err(); err != nil {
		t.Fatalf("seed v2 key: %v", err)
	}
	if v, ok := c.Get(ctx, "hash-A"); ok {
		t.Fatalf("v2 entry must be a miss, got %+v", v)
	}
}

func TestPATCache_RestrictedFlagRoundTrips(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	ctx := context.Background()

	c.Set(ctx, "hash-R", PATCacheEntry{UserID: "user-R", Restricted: true}, AuthCacheTTL)
	c.Set(ctx, "hash-U", PATCacheEntry{UserID: "user-U"}, AuthCacheTTL)

	if v, ok := c.Get(ctx, "hash-R"); !ok || v.UserID != "user-R" || !v.Restricted {
		t.Fatalf("restricted entry = (%+v, %v), want user-R restricted", v, ok)
	}
	if v, ok := c.Get(ctx, "hash-U"); !ok || v.UserID != "user-U" || v.Restricted {
		t.Fatalf("unrestricted entry = (%+v, %v), want user-U unrestricted", v, ok)
	}
	if raw, err := rdb.Get(ctx, "mul:auth:pat:v3:hash-R").Result(); err != nil || raw != "r:user-R" {
		t.Fatalf("stored value = %q (err %v), want %q under the v3 key", raw, err, "r:user-R")
	}
}

// An unrecognised value must fall back to the database, never pass as an
// unrestricted hit.
func TestPATCache_MalformedValueIsMiss(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	ctx := context.Background()

	for i, raw := range []string{"user-A", "x:user-A", "u:", "r:", ""} {
		hash := fmt.Sprintf("hash-%d", i)
		if err := rdb.Set(ctx, patCacheKey(hash), raw, AuthCacheTTL).Err(); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if v, ok := c.Get(ctx, hash); ok {
			t.Fatalf("value %q must be a miss, got %+v", raw, v)
		}
	}
}

// TestPATCache_TTL pins the contract that entries expire on AuthCacheTTL so
// the auth middleware refreshes last_used_at at most once per window.
//
// We don't sleep AuthCacheTTL (60s); instead we assert the TTL is what the
// constructor set, which is the property the middleware actually depends
// on.
func TestPATCache_TTL(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	if c == nil {
		t.Fatal("NewPATCache returned nil")
	}
	ctx := context.Background()

	c.Set(ctx, "hash-T", PATCacheEntry{UserID: "user-T"}, AuthCacheTTL)
	ttl, err := rdb.TTL(ctx, patCacheKey("hash-T")).Result()
	if err != nil {
		t.Fatalf("TTL: %v", err)
	}
	// Redis returns the remaining TTL; allow a small skew for rounding.
	if ttl <= 0 || ttl > AuthCacheTTL+time.Second {
		t.Fatalf("unexpected TTL %v (want ~%v)", ttl, AuthCacheTTL)
	}
}

func TestTTLForExpiry(t *testing.T) {
	now := time.Date(2026, 4, 29, 12, 0, 0, 0, time.UTC)

	// No expiry set → full AuthCacheTTL.
	if got := TTLForExpiry(now, time.Time{}); got != AuthCacheTTL {
		t.Fatalf("zero expires_at: got %v, want %v", got, AuthCacheTTL)
	}

	// Far-future expiry → full AuthCacheTTL.
	far := now.Add(24 * time.Hour)
	if got := TTLForExpiry(now, far); got != AuthCacheTTL {
		t.Fatalf("far-future expires_at: got %v, want %v", got, AuthCacheTTL)
	}

	// Sooner-than-TTL expiry → clamped to remaining lifetime.
	soon := now.Add(10 * time.Second)
	if got := TTLForExpiry(now, soon); got != 10*time.Second {
		t.Fatalf("sooner expires_at: got %v, want 10s", got)
	}

	// Already expired (or exactly now) → 0, caller skips caching.
	if got := TTLForExpiry(now, now); got != 0 {
		t.Fatalf("expires_at == now: got %v, want 0", got)
	}
	if got := TTLForExpiry(now, now.Add(-time.Second)); got != 0 {
		t.Fatalf("past expires_at: got %v, want 0", got)
	}
}

// TestPATCache_Set_RespectsClampedTTL is the regression test for the
// review finding: a PAT expiring in <AuthCacheTTL must NOT be cached for
// the full AuthCacheTTL window, otherwise it would continue passing auth
// on cache hit after expires_at.
func TestPATCache_Set_RespectsClampedTTL(t *testing.T) {
	rdb := newRedisTestClient(t)
	c := NewPATCache(rdb)
	if c == nil {
		t.Fatal("NewPATCache returned nil")
	}
	ctx := context.Background()

	// Cache with a 5s TTL — what TTLForExpiry would return for a token
	// expiring 5s from now.
	c.Set(ctx, "hash-short", PATCacheEntry{UserID: "user-short"}, 5*time.Second)
	ttl, err := rdb.TTL(ctx, patCacheKey("hash-short")).Result()
	if err != nil {
		t.Fatalf("TTL: %v", err)
	}
	if ttl <= 0 || ttl > 5*time.Second+time.Second {
		t.Fatalf("expected clamped TTL ~5s, got %v", ttl)
	}

	// Zero / negative TTL must skip caching entirely (already-expired
	// token's TOCTOU-safe path).
	c.Set(ctx, "hash-zero", PATCacheEntry{UserID: "user-zero"}, 0)
	if _, ok := c.Get(ctx, "hash-zero"); ok {
		t.Fatal("zero-TTL Set must not cache")
	}
	c.Set(ctx, "hash-neg", PATCacheEntry{UserID: "user-neg"}, -time.Second)
	if _, ok := c.Get(ctx, "hash-neg"); ok {
		t.Fatal("negative-TTL Set must not cache")
	}
}
