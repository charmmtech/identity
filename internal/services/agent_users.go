package services

import (
	"context"
	"fmt"
	"net/http"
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

func agentClaims(ctx context.Context) (*nextools.Claims, error) {
	claims, _ := ctx.Value(nextools.ContextKeyUser).(*nextools.Claims)
	if claims == nil || claims.Id == "" || !claims.HasRole("Agent") {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("the Agent role is required"))
	}
	return claims, nil
}

// requireApprovedAgent returns the caller's id if they are an enabled agent whose profile the
// partners service has approved.
func (service *identityService) requireApprovedAgent(ctx context.Context, headers http.Header) (string, error) {
	claims, err := agentClaims(ctx)
	if err != nil {
		return "", err
	}
	agent, err := service.repository.GetUser(ctx, claims.Id)
	if err != nil {
		return "", err
	}
	if !agent.GetEnabled() {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("this agent account is disabled"))
	}
	if err := service.agents.RequireApproved(ctx, claims, headers); err != nil {
		return "", err
	}
	return claims.Id, nil
}

func userAttribute(user *identityv1.User, name string) string {
	if user == nil || user.GetAttributes()[name] == nil || len(user.GetAttributes()[name].GetValues()) == 0 {
		return ""
	}
	return user.GetAttributes()[name].GetValues()[0]
}

// Phone sign-up (keycloak charmm-phone-authenticator) names accounts after the number without "+"
// and keeps the E.164 number in the phoneNumber attribute. Older accounts may use phone_number.
var phoneAttributes = []string{"phoneNumber", "phone_number", "mobile_number"}

// phoneForms returns the number as E.164 ("+233...") and as digits ("233..."), digits last.
func phoneForms(phone string) []string {
	digits := make([]rune, 0, len(phone))
	for _, r := range phone {
		if r >= '0' && r <= '9' {
			digits = append(digits, r)
		}
	}
	if len(digits) == 0 {
		return nil
	}
	return []string{"+" + string(digits), string(digits)}
}

func hasPhone(user *identityv1.User, forms []string) bool {
	values := []string{user.GetUsername()}
	for _, name := range phoneAttributes {
		values = append(values, userAttribute(user, name))
	}
	for _, value := range values {
		for _, form := range forms {
			if value != "" && value == form {
				return true
			}
		}
	}
	return false
}

// phoneVerified reports whether the customer proved the number with a code: phone sign-up and
// sign-in set phoneNumberVerified. A disabled account is never verified.
func phoneVerified(user *identityv1.User) bool {
	return user.GetEnabled() && strings.EqualFold(userAttribute(user, "phoneNumberVerified"), "true")
}

// userPhone is the account's number in E.164.
func userPhone(user *identityv1.User) string {
	for _, name := range phoneAttributes {
		if forms := phoneForms(userAttribute(user, name)); len(forms) > 0 {
			return forms[0]
		}
	}
	username := strings.TrimPrefix(user.GetUsername(), "+")
	if username != "" && strings.Trim(username, "0123456789") == "" {
		return "+" + username
	}
	return user.GetUsername()
}

func summaryForAgent(user *identityv1.User, agentID string) *identityv1.AgentUserSummary {
	phone := userPhone(user)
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
		PhoneE164: phone, Reference: user.GetReference(), Verified: phoneVerified(user),
		JoinedAt: joined, OnboardedByMe: userAttribute(user, onboardedByAgentAttribute) == agentID,
	}
	if parsed != nil {
		result.OnboardedAt = timestamppb.New(*parsed)
	}
	return result
}

func (service *identityService) FindUserByPhone(ctx context.Context, in *connect.Request[identityv1.FindUserByPhoneRequest]) (*identityv1.FindUserByPhoneResponse, error) {
	agentID, err := service.requireApprovedAgent(ctx, in.Header())
	if err != nil {
		return nil, err
	}
	forms := phoneForms(in.Msg.GetPhoneE164())
	if len(forms) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("a phone number is required"))
	}
	// Keycloak matches usernames by substring, so the digits also find a "+233..." username.
	users, err := service.repository.ListUsers(ctx, &identityv1.ListUsersRequest{Username: forms[len(forms)-1], IncludeRoles: true})
	if err != nil {
		return nil, err
	}
	var match *identityv1.User
	for _, user := range users {
		if !hasPhone(user, forms) || !containsRole(user.GetRoles(), "User") {
			continue
		}
		if match == nil || (!match.GetEnabled() && user.GetEnabled()) {
			match = user
		}
	}
	if match != nil {
		return &identityv1.FindUserByPhoneResponse{User: summaryForAgent(match, agentID)}, nil
	}
	return &identityv1.FindUserByPhoneResponse{}, nil
}

func (service *identityService) MarkUserOnboardedByAgent(ctx context.Context, in *connect.Request[identityv1.MarkUserOnboardedByAgentRequest]) (*identityv1.MarkUserOnboardedByAgentResponse, error) {
	agentID, err := service.requireApprovedAgent(ctx, in.Header())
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
	// An agent signs people up where they work. Without a country, managers can't see the customer.
	// The agent's comes from their own token; one the customer already has is never replaced.
	country := ""
	if userAttribute(user, attrCountry) == "" {
		if claims, claimsErr := agentClaims(ctx); claimsErr == nil {
			country = strings.ToUpper(strings.TrimSpace(claims.Country))
		}
	}
	if owner == "" || country != "" {
		attributes := user.GetAttributes()
		if attributes == nil {
			attributes = map[string]*identityv1.AttributeValues{}
		}
		if owner == "" {
			attributes[onboardedByAgentAttribute] = &identityv1.AttributeValues{Values: []string{agentID}}
			attributes["onboarded_at"] = &identityv1.AttributeValues{Values: []string{time.Now().UTC().Format(time.RFC3339)}}
		}
		if country != "" {
			attributes[attrCountry] = &identityv1.AttributeValues{Values: []string{country}}
		}
		updated, updateErr := service.repository.UpdateUser(ctx, &identityv1.UpdateUserRequest{Id: user.GetId(), User: &identityv1.UserRequest{
			Username: user.GetUsername(), Email: user.GetEmail(), EmailVerified: user.GetEmailVerified(),
			FirstName: user.GetFirstName(), LastName: user.GetLastName(), Enabled: user.GetEnabled(),
			MfaEnabled: user.GetMfaEnabled(), RequiredActions: user.GetRequiredActions(), Attributes: attributes,
		}})
		if updateErr != nil {
			return nil, updateErr
		}
		user = updated
		agentCountry := ""
		if claims, claimsErr := agentClaims(ctx); claimsErr == nil {
			agentCountry = claims.Country
		}
		if strings.TrimSpace(agentCountry) == "" && service.onboardings != nil {
			if agent, agentErr := service.repository.GetUser(ctx, agentID); agentErr == nil {
				agentCountry = accountCountry(agent)
			}
		}
		service.recordOnboarding(ctx, user, agentID, agentCountry)
	}
	return &identityv1.MarkUserOnboardedByAgentResponse{User: summaryForAgent(user, agentID)}, nil
}

func (service *identityService) ListMyOnboardedUsers(ctx context.Context, in *connect.Request[identityv1.ListMyOnboardedUsersRequest]) (*identityv1.ListMyOnboardedUsersResponse, error) {
	agentID, err := service.requireApprovedAgent(ctx, in.Header())
	if err != nil {
		return nil, err
	}
	filtered, err := service.usersOnboardedBy(ctx, agentID, nil)
	if err != nil {
		return nil, err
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

// userPageSize is how many accounts to read from Keycloak at a time. Without a page size Keycloak
// returns only the first 100.
const userPageSize = 100

// usersOnboardedBy returns every customer linked to the agent, or only those visible allows.
func (service *identityService) usersOnboardedBy(ctx context.Context, agentID string, visible func(*identityv1.User) bool) ([]*identityv1.AgentUserSummary, error) {
	onboarded := make([]*identityv1.AgentUserSummary, 0)
	for page := int32(0); ; page++ {
		// Roles cost extra Keycloak calls per account, so load them only for the agent's own users.
		users, err := service.repository.ListUsers(ctx, &identityv1.ListUsersRequest{Page: &commonv1.PageRequest{Page: page, Limit: userPageSize}})
		if err != nil {
			return nil, err
		}
		for _, user := range users {
			if userAttribute(user, onboardedByAgentAttribute) != agentID || (visible != nil && !visible(user)) {
				continue
			}
			full, err := service.repository.GetUser(ctx, user.GetId())
			if err != nil {
				if connect.CodeOf(err) == connect.CodeNotFound {
					continue // deleted since the page was read
				}
				return nil, err
			}
			if containsRole(full.GetRoles(), "User") {
				onboarded = append(onboarded, summaryForAgent(full, agentID))
			}
		}
		if len(users) < userPageSize {
			return onboarded, nil
		}
	}
}

func containsRole(roles []string, target string) bool {
	for _, role := range roles {
		if role == target {
			return true
		}
	}
	return false
}
