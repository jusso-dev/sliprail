package sshproxy

import (
	"net/http"
	"strings"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/pam"
)

func (g *Gateway) handleTestCommandPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Command         string                  `json:"command"`
		EAMTier         int                     `json:"eam_tier"`
		DraftName       string                  `json:"draft_name,omitempty"`
		DraftPattern    string                  `json:"draft_pattern,omitempty"`
		DraftAction     pam.CommandPolicyAction `json:"draft_action,omitempty"`
		DraftReason     string                  `json:"draft_reason,omitempty"`
		DraftMaxEAMTier *int                    `json:"draft_max_eam_tier,omitempty"`
	}
	if err := api.DecodeJSON(r, &body); err != nil {
		api.WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	policies, err := g.pam.ListCommandPolicies(r.Context())
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var draft *pam.CreateCommandPolicyInput
	if strings.TrimSpace(body.DraftPattern) != "" {
		draft = &pam.CreateCommandPolicyInput{
			Name:       body.DraftName,
			Pattern:    body.DraftPattern,
			Action:     body.DraftAction,
			Reason:     body.DraftReason,
			MaxEAMTier: body.DraftMaxEAMTier,
		}
	}
	res, err := SimulateCommandPolicy(body.Command, body.EAMTier, policies, draft)
	if err != nil {
		api.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"simulation": res})
}
