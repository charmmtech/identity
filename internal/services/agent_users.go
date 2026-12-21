package services

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const onboardedByAgentAttribute = "onboarded_by_agent_id"

func agentIDFromContext(ctx context.Context) (string, error) {
	claims, _ := ctx.Value(nextools.ContextKeyUser).(*nextools.Claims)
	if claims == nil || claims.Id == "" || !claims.HasRole("Agent") {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("approved agent access is required"))
	}
	return claims.Id, nil
}

func (service *identityService) requireApprovedAgent(ctx context.Context) (string, error) {
	agentID, err := agentIDFromContext(ctx)
	if err != nil {
		return "", err
	}
	agent, err := service.repository.GetUser(ctx, agentID)
	if err != nil {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("approved agent access is required"))
	}
	if !agent.GetEnabled() {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("approved agent access is required"))
	}
	if status := strings.ToLower(userAttribute(agent, "account_status")); status != "" && status != "approved" && status != "active" {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("approved agent access is required"))
	}
	return agentID, nil
}

func userAttribute(user *identityv1.User, name string) string {
	if user == nil || user.GetAttributes()[name] == nil || len(user.GetAttributes()[name].GetValues()) == 0 {
		return ""
	}
	return user.GetAttributes()[name].GetValues()[0]
}

func summaryForAgent(user *identityv1.User, agentID string) *identityv1.AgentUserSummary {
	phone := user.GetUsername()
	if attrPhone := userAttribute(user, "phone_number"); attrPhone != "" {
		phone = attrPhone
	}
	joined := user.GetCreatedAt()
	onboardedAt := userAttribute(user, "onboarded_at")
	var parsed *time.Time
	if onboardedAt != "" {
		if millis, err := strconv.ParseInt(onboardedAt, 10, 64); err == nil {
			t := time.UnixMilli(millis)
			parsed = &t
		} else if t, err := time.Parse(time.RFC3339, onboardedAt); err == nil {
			parsed = &t
		}
	}
	result := &identityv1.AgentUserSummary{
		Id: user.GetId(), FirstName: user.GetFirstName(), LastName: user.GetLastName(),
		PhoneE164: phone, Reference: user.GetReference(), Verified: user.GetEnabled(),
		JoinedAt: joined, OnboardedByMe: userAttribute(user, onboardedByAgentAttribute) == agentID,
	}
	if parsed != nil {
		result.OnboardedAt = timestamppb.New(*parsed)
	}
	return result
}

func (service *identityService) FindUserByPhone(ctx context.Context, in *connect.Request[identityv1.FindUserByPhoneRequest]) (*identityv1.FindUserByPhoneResponse, error) {
	agentID, err := service.requireApprovedAgent(ctx)
	if err != nil {
		return nil, err
	}
	phone := in.Msg.GetPhoneE164()
	users, err := service.repository.ListUsers(ctx, &identityv1.ListUsersRequest{Username: phone, IncludeRoles: true})
	if err != nil {
		return nil, err
	}
	for _, user := range users {
		if (user.GetUsername() == phone || userAttribute(user, "phone_number") == phone) && containsRole(user.GetRoles(), "User") {
			return &identityv1.FindUserByPhoneResponse{User: summaryForAgent(user, agentID)}, nil
		}
	}
	return &identityv1.FindUserByPhoneResponse{}, nil
}

func (service *identityService) MarkUserOnboardedByAgent(ctx context.Context, in *connect.Request[identityv1.MarkUserOnboardedByAgentRequest]) (*identityv1.MarkUserOnboardedByAgentResponse, error) {
	agentID, err := service.requireApprovedAgent(ctx)
	if err != nil {
		return nil, err
	}
	verifier, ok := service.repository.(interface {
		VerifyUserAccessToken(context.Context, string) (string, error)
	})
	if !ok {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("customer token verification is not configured"))
	}
	verifiedUserID, err := verifier.VerifyUserAccessToken(ctx, in.Msg.GetCustomerAccessToken())
	if err != nil || verifiedUserID != in.Msg.GetUserId() {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("customer phone verification is required"))
	}
	user, err := service.repository.GetUser(ctx, in.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	if !user.GetEnabled() || !containsRole(user.GetRoles(), "User") {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("verified customer account is required"))
	}
	owner := userAttribute(user, onboardedByAgentAttribute)
	if owner != "" && owner != agentID {
		return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("this user is already linked to another agent"))
	}
	if owner == "" {
		attributes := user.GetAttributes()
		if attributes == nil {
			attributes = map[string]*identityv1.AttributeValues{}
		}
		attributes[onboardedByAgentAttribute] = &identityv1.AttributeValues{Values: []string{agentID}}
		attributes["onboarded_at"] = &identityv1.AttributeValues{Values: []string{time.Now().UTC().Format(time.RFC3339)}}
		updated, updateErr := service.repository.UpdateUser(ctx, &identityv1.UpdateUserRequest{Id: user.GetId(), User: &identityv1.UserRequest{
			Username: user.GetUsername(), Email: user.GetEmail(), EmailVerified: user.GetEmailVerified(),
			FirstName: user.GetFirstName(), LastName: user.GetLastName(), Enabled: user.GetEnabled(),
			MfaEnabled: user.GetMfaEnabled(), RequiredActions: user.GetRequiredActions(), Attributes: attributes,
		}})
		if updateErr != nil {
			return nil, updateErr
		}
		user = updated
	}
	return &identityv1.MarkUserOnboardedByAgentResponse{User: summaryForAgent(user, agentID)}, nil
}

func (service *identityService) ListMyOnboardedUsers(ctx context.Context, in *connect.Request[identityv1.ListMyOnboardedUsersRequest]) (*identityv1.ListMyOnboardedUsersResponse, error) {
	agentID, err := service.requireApprovedAgent(ctx)
	if err != nil {
		return nil, err
	}
	users, err := service.repository.ListUsers(ctx, &identityv1.ListUsersRequest{IncludeRoles: true})
	if err != nil {
		return nil, err
	}
	filtered := make([]*identityv1.AgentUserSummary, 0)
	for _, user := range users {
		if userAttribute(user, onboardedByAgentAttribute) != agentID || !containsRole(user.GetRoles(), "User") {
			continue
		}
		filtered = append(filtered, summaryForAgent(user, agentID))
	}
	page, limit := int32(0), int32(20)
	if request := in.Msg.GetPagination(); request != nil {
		page, limit = request.GetPage(), request.GetLimit()
		if limit <= 0 || limit > 100 {
			limit = 20
		}
	}
	start := int(page * limit)
	if start > len(filtered) {
		start = len(filtered)
	}
	end := start + int(limit)
	if end > len(filtered) {
		end = len(filtered)
	}
	return &identityv1.ListMyOnboardedUsersResponse{Users: filtered[start:end], Pagination: &commonv1.PageResponse{Page: page, Limit: limit, TotalItems: int32(len(filtered)), TotalPages: int32((len(filtered) + int(limit) - 1) / int(limit))}}, nil
}

func containsRole(roles []string, target string) bool {
	for _, role := range roles {
		if role == target {
			return true
		}
	}
	return false
}
