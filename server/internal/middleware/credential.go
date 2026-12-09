package middleware

import "context"

type credentialContextKey struct{}

// patCredential is what Auth records about the mul_ personal access token
// that authenticated a request.
type patCredential struct {
	restricted bool
}

// withPersonalAccessToken marks a request authenticated by a mul_ personal
// access token. It is a context value rather than X-Actor-Source on purpose:
// handlers treat any non-empty X-Actor-Source as a machine credential (see
// requireInboxOwnerAccess), and a PAT must keep behaving like its human
// everywhere except where a handler opts in to telling them apart.
func withPersonalAccessToken(ctx context.Context, restricted bool) context.Context {
	return context.WithValue(ctx, credentialContextKey{}, patCredential{restricted: restricted})
}

// IsPersonalAccessToken reports whether Auth authenticated this request with a
// mul_ personal access token. Only Auth sets it, so clients cannot forge it.
func IsPersonalAccessToken(ctx context.Context) bool {
	_, ok := ctx.Value(credentialContextKey{}).(patCredential)
	return ok
}

// IsRestrictedPersonalAccessToken reports whether Auth authenticated this
// request with a restricted mul_ personal access token, which cannot mint or
// manage credentials. Only Auth sets it, so clients cannot forge it.
func IsRestrictedPersonalAccessToken(ctx context.Context) bool {
	pat, ok := ctx.Value(credentialContextKey{}).(patCredential)
	return ok && pat.restricted
}
