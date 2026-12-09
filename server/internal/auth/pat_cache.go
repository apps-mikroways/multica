package auth

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// AuthCacheTTL bounds how long a token-hash lookup stays cached before
// the auth middleware goes back to Postgres. Shared by PATCache and
// DaemonTokenCache so both kinds of token follow the same revocation
// latency contract. Short enough that revocation lag from a missed
// invalidation is bounded; long enough that a high-frequency client
// (CLI, daemon) collapses from one DB round-trip per request to one
// per TTL window.
const AuthCacheTTL = 10 * time.Minute

// patCachePrefix namespaces auth-cache keys away from the realtime relay
// (ws:*) and local-skill (mul:local_skill:*) keys.
//
// v3 values carry the token's restricted flag ("u:<user_id>" or
// "r:<user_id>") and can hold a revoked marker. Older servers read v1 keys
// as a bare user id and v2 keys as a user id without the flag, so v3 never
// writes or reads either; Invalidate still deletes the legacy keys that
// pre-upgrade servers may have filled.
const patCachePrefix = "mul:auth:pat:v3:"

var legacyPATCachePrefixes = []string{"mul:auth:pat:", "mul:auth:pat:v2:"}

// PATCacheEntry is what a cached PAT lookup resolves to.
type PATCacheEntry struct {
	UserID string
	// Restricted mirrors personal_access_token.restricted: the token cannot
	// mint or manage credentials.
	Restricted bool
}

const (
	patCacheUnrestrictedTag = "u:"
	patCacheRestrictedTag   = "r:"
)

func encodePATCacheEntry(e PATCacheEntry) string {
	if e.Restricted {
		return patCacheRestrictedTag + e.UserID
	}
	return patCacheUnrestrictedTag + e.UserID
}

// decodePATCacheEntry fails closed: anything that is not a tagged, non-empty
// user id (including the revoked marker) is reported as a miss.
func decodePATCacheEntry(v string) (PATCacheEntry, bool) {
	var e PATCacheEntry
	switch {
	case strings.HasPrefix(v, patCacheRestrictedTag):
		e = PATCacheEntry{UserID: strings.TrimPrefix(v, patCacheRestrictedTag), Restricted: true}
	case strings.HasPrefix(v, patCacheUnrestrictedTag):
		e = PATCacheEntry{UserID: strings.TrimPrefix(v, patCacheUnrestrictedTag)}
	default:
		return PATCacheEntry{}, false
	}
	if e.UserID == "" {
		return PATCacheEntry{}, false
	}
	return e, true
}

// PATCache caches resolved PAT lookups in Redis. A nil *PATCache is safe
// to use — every method becomes a no-op or reports a cache miss, and the
// auth middleware degrades to direct DB lookups.
//
// Invalidate overwrites the entry with a revoked marker for a full
// AuthCacheTTL and Set only fills an absent key (SETNX), so a lookup that
// read the token before its revocation committed cannot re-cache it.
type PATCache struct {
	rdb redis.UniversalClient
}

// patRevokedValue can never be a user id.
const patRevokedValue = "revoked"

// NewPATCache returns a cache backed by rdb. Pass nil to disable caching;
// the returned *PATCache is safe to call but never hits Redis.
func NewPATCache(rdb redis.UniversalClient) *PATCache {
	if rdb == nil {
		return nil
	}
	return &PATCache{rdb: rdb}
}

func patCacheKey(hash string) string { return patCachePrefix + hash }

func legacyPATCacheKeys(hash string) []string {
	keys := make([]string, len(legacyPATCachePrefixes))
	for i, prefix := range legacyPATCachePrefixes {
		keys[i] = prefix + hash
	}
	return keys
}

// Get returns the cached entry for a token hash. ok=false on cache miss,
// a revoked marker, an unrecognised value, or any Redis error — a dead Redis
// must not take down auth.
func (c *PATCache) Get(ctx context.Context, hash string) (PATCacheEntry, bool) {
	if c == nil {
		return PATCacheEntry{}, false
	}
	v, err := c.rdb.Get(ctx, patCacheKey(hash)).Result()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			slog.Warn("pat_cache: get failed; falling back to DB", "error", err)
		}
		return PATCacheEntry{}, false
	}
	return decodePATCacheEntry(v)
}

// Set populates an absent entry with the given TTL. Callers MUST pass a TTL no
// longer than the token's remaining lifetime — otherwise an entry could
// outlive the PAT's expires_at and let an expired token pass auth on
// cache hit. Use TTLForExpiry to compute it from a token's expires_at.
//
// Errors are logged and swallowed — a cache write failure is not a
// request failure.
func (c *PATCache) Set(ctx context.Context, hash string, entry PATCacheEntry, ttl time.Duration) {
	if c == nil || ttl <= 0 {
		return
	}
	if err := c.rdb.SetNX(ctx, patCacheKey(hash), encodePATCacheEntry(entry), ttl).Err(); err != nil {
		slog.Warn("pat_cache: set failed", "error", err)
	}
}

// TTLForExpiry returns the cache TTL for a token given its expires_at.
//   - Zero expiresAt (token never expires) → full AuthCacheTTL.
//   - expiresAt in the future → min(AuthCacheTTL, time until expiry).
//   - expiresAt at or before now → 0 (caller should skip caching; the
//     middleware shouldn't reach here because the SELECT already
//     filters expired tokens, but a TOCTOU between SELECT and Set is
//     possible).
//
// Pass time.Time{} when the token has no expiry (pgtype.Timestamptz with
// Valid=false maps to a zero Time).
func TTLForExpiry(now, expiresAt time.Time) time.Duration {
	if expiresAt.IsZero() {
		return AuthCacheTTL
	}
	remaining := expiresAt.Sub(now)
	if remaining <= 0 {
		return 0
	}
	if remaining < AuthCacheTTL {
		return remaining
	}
	return AuthCacheTTL
}

// Invalidate marks hash revoked. Called after PAT revocation commits so the
// revoke takes effect immediately rather than waiting for the TTL.
func (c *PATCache) Invalidate(ctx context.Context, hash string) {
	if c == nil {
		return
	}
	key := patCacheKey(hash)
	stale := legacyPATCacheKeys(hash)
	if err := c.rdb.Set(ctx, key, patRevokedValue, AuthCacheTTL).Err(); err != nil {
		slog.Warn("pat_cache: invalidate failed; deleting", "error", err)
		stale = append(stale, key)
	}
	// One key per DEL: the keys can hash to different cluster slots.
	for _, k := range stale {
		if err := c.rdb.Del(ctx, k).Err(); err != nil {
			slog.Warn("pat_cache: delete failed; entry will expire on TTL", "error", err)
		}
	}
}
