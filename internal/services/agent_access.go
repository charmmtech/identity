package services

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"buf.build/gen/go/charmmtech/partners/connectrpc/go/charmmtech/partners/v1/partnersv1connect"
	partnersv1 "buf.build/gen/go/charmmtech/partners/protocolbuffers/go/charmmtech/partners/v1"
	"connectrpc.com/connect"
	"github.com/charmmtech/nextools"
)

// AgentApprover says whether the calling agent may use the agent RPCs.
type AgentApprover interface {
	RequireApproved(ctx context.Context, claims *nextools.Claims, headers http.Header) error
}

type partnersAgentApprover struct {
	client partnersv1connect.PartnerServiceClient
}

// NewPartnersAgentApprover reads approval from the partners service, which owns every partner's
// profile and status. Token claims and Keycloak attributes only hold copies that can be stale.
func NewPartnersAgentApprover(client partnersv1connect.PartnerServiceClient) AgentApprover {
	return &partnersAgentApprover{client: client}
}

func (approver *partnersAgentApprover) RequireApproved(ctx context.Context, claims *nextools.Claims, headers http.Header) error {
	req := connect.NewRequest(&partnersv1.ListMyPartnerProfilesRequest{Type: partnersv1.PartnerType_PARTNER_TYPE_AGENT})
	// The agent's own token: partners returns the profiles of whoever is calling.
	req.Header().Set("Authorization", headers.Get("Authorization"))
	// Partners requires the tenant header to match the token's country.
	country := claims.Country
	if country == "" {
		country = headers.Get(nextools.XCountryKey)
	}
	if country != "" {
		req.Header().Set(nextools.XCountryKey, country)
	}

	resp, err := approver.client.ListMyPartnerProfiles(ctx, req)
	if err != nil {
		// Not a refusal: say that the check failed, so it isn't mistaken for a missing approval.
		code := connect.CodeUnavailable
		switch connect.CodeOf(err) {
		case connect.CodeUnauthenticated, connect.CodeCanceled, connect.CodeDeadlineExceeded:
			code = connect.CodeOf(err)
		}
		return connect.NewError(code, fmt.Errorf("could not check agent approval with the partners service: %w", err))
	}

	profiles := resp.Msg.GetProfiles()
	for _, profile := range profiles {
		if profile.GetStatus() == partnersv1.PartnerStatus_PARTNER_STATUS_APPROVED {
			return nil
		}
	}
	if len(profiles) == 0 {
		return connect.NewError(connect.CodePermissionDenied, errors.New("approved agent access is required: this account has no agent profile"))
	}
	// Profiles come newest first.
	status := strings.ToLower(strings.TrimPrefix(profiles[0].GetStatus().String(), "PARTNER_STATUS_"))
	return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("approved agent access is required: this agent profile is %s", status))
}
