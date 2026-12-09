package handler

import (
	"net/http"

	"github.com/multica-ai/multica/server/internal/middleware"
)

// humanActorOnlyMessage is what an agent relays to its user when it hits a
// human-only route, so it names who has to act.
const humanActorOnlyMessage = "only a person signed in to Multica can do this, not an agent run or machine token; ask the user to do it themselves in Multica"

// RequireHumanActor rejects machine credentials on human-only route groups.
// Auth strips client-supplied X-Actor-Source and stamps task_token;
// that authoritative header distinguishes a machine acting for its human owner.
// resolveActor classifies workspace authorship and is not this authorization gate.
//
// Attach this middleware only to human-only scopes such as billing. Issue and
// chat routes permit authorized agent traffic. Classify new auth sources here
// when adding them; unknown values currently remain human-equivalent.
func RequireHumanActor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isMachineCredentialActor(r) {
			writeError(w, http.StatusForbidden, humanActorOnlyMessage)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// actsAsAgent reports whether r is held to the agent rules that guard secrets
// (custom_env, mcp_config, agent MCP bindings). A machine credential counts
// even when resolveActor attributed the request to its owner.
func actsAsAgent(r *http.Request, actorType string) bool {
	return actorType == "agent" || isMachineCredentialActor(r)
}

// isMachineCredentialActor centralizes the authoritative actor-source check so
// sensitive handlers can keep a fail-closed backstop in addition to their
// router middleware. Unknown actor sources intentionally remain human-equivalent
// until their authentication branch is explicitly classified here.
func isMachineCredentialActor(r *http.Request) bool {
	// X-Actor-Source is server-set only. The auth middleware strips any
	// client-supplied value before stamping its own, so a recognized value here
	// is authoritative.
	switch r.Header.Get("X-Actor-Source") {
	case "task_token":
		return true
	default:
		return false
	}
}

// restrictedPATMessage is returned when a restricted PAT reaches a route that
// mints or manages credentials.
const restrictedPATMessage = "a restricted personal access token cannot manage credentials"

// RejectRestrictedPAT refuses restricted personal access tokens on routes that
// mint or manage credentials (PATs, CLI session tokens, plugin tokens). A
// restricted PAT keeps its owner's other permissions; it only cannot create,
// list or revoke credentials, so revoking it ends the access it grants.
// Renewing and revoking the calling token itself stay outside this guard.
func RejectRestrictedPAT(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isRestrictedCredential(r) {
			writeError(w, http.StatusForbidden, restrictedPATMessage)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isRestrictedCredential is the handler-level backstop for RejectRestrictedPAT.
// The flag is a context value set only by the Auth middleware, so a client
// cannot forge or clear it.
func isRestrictedCredential(r *http.Request) bool {
	return middleware.IsRestrictedPersonalAccessToken(r.Context())
}
