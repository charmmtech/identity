package services

import (
	"context"
	"errors"
	"sort"
	"strings"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
)

// ListAgentOnboardedUsers is ListMyOnboardedUsers for staff looking at an agent: the agent is named
// in the request, and needn't be approved (or still enabled) for their record to be read. Staff
// only (authz).
func (service *identityService) ListAgentOnboardedUsers(ctx context.Context, in *connect.Request[identityv1.ListAgentOnboardedUsersRequest]) (*identityv1.ListAgentOnboardedUsersResponse, error) {
	agentID := strings.TrimSpace(in.Msg.GetAgentUserId())
	if agentID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("agent_user_id is required"))
	}
	claims, err := limitedManager(ctx)
	if err != nil {
		return nil, err
	}
	if err := service.requireVisible(ctx, agentID); err != nil {
		return nil, err
	}
	withoutCountry := int32(0) // counted, but only Root may see who they are
	users, err := service.usersOnboardedBy(ctx, agentID, func(user *identityv1.User) bool {
		if canSee(claims, user) {
			return true
		}
		if userAttribute(user, "country") == "" {
			withoutCountry++
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	// Latest first; customers with no recorded time last.
	sort.SliceStable(users, func(i, j int) bool {
		a, b := users[i].GetOnboardedAt(), users[j].GetOnboardedAt()
		if a == nil || b == nil {
			return a != nil && b == nil
		}
		return a.AsTime().After(b.AsTime())
	})
	verified := int32(0)
	for _, user := range users {
		if user.GetVerified() {
			verified++
		}
	}

	page := max(int(in.Msg.GetPagination().GetPage()), 0)
	limit := int(in.Msg.GetPagination().GetLimit())
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	total := len(users)
	start := min(page*limit, total)
	end := min(start+limit, total)
	return &identityv1.ListAgentOnboardedUsersResponse{
		Users: users[start:end],
		Pagination: &commonv1.PageResponse{
			Page: int32(page), Limit: int32(limit),
			TotalItems: int32(total), TotalPages: int32((total + limit - 1) / limit),
		},
		Verified:       verified,
		WithoutCountry: withoutCountry,
	}, nil
}
