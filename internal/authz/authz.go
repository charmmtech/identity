// Package authz decides who may call each identity RPC.
//
// Until 2026-12-11 the identity service only checked that a token was valid, so any signed-in
// customer could list every account, change passwords or hand themselves roles. Now every RPC has
// a rule here and the interceptor refuses calls that don't match it, including RPCs added to the
// proto later without a rule (deny by default).
//
// Rules are keyed by method name rather than by the generated procedure constants so that this
// file doesn't need to change when the generated code does.
package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
)

// Realm roles, as Keycloak issues them.
const (
	RoleRoot            = "Root"
	RoleCountryManager  = "Country Manager"
	RoleCampaignManager = "Campaign Manager"
)

// Rule says who may call one RPC. Root may call everything and isn't listed.
type Rule struct {
	// Roles that may call it.
	Roles []string
	// AnyUser lets every signed-in user call it (the handler scopes it to the caller).
	AnyUser bool
	// ServiceAccounts lets other services (client-credentials tokens) call it.
	ServiceAccounts bool
}

var (
	staff     = []string{RoleCountryManager, RoleCampaignManager}
	agentOnly = Rule{Roles: []string{"Agent"}}

	// Reads of accounts, roles and groups: the console's staff pages (users, employees,
	// supplier creation) and other services.
	read = Rule{Roles: staff, ServiceAccounts: true}
	// Changing someone's account: country managers (HR) and Root.
	manageUsers = Rule{Roles: []string{RoleCountryManager}, ServiceAccounts: true}
	// Campaign managers can onboard and approve agents. Decide further limits each request to
	// agent accounts and the Agent realm role.
	manageAgents = Rule{Roles: []string{RoleCountryManager, RoleCampaignManager}, ServiceAccounts: true}
	// Defining roles and groups: Root only.
	rootOnly = Rule{}
	// The caller's own profile.
	self = Rule{AnyUser: true}
)

// Policy maps each IdentityService method name to its rule. A method missing from here is refused.
var Policy = map[string]Rule{
	"GetUser":          read,
	"ListUsers":        read,
	"ListUserSessions": read,
	"GetUserMfa":       read,
	"GetRole":          read,
	"ListRoles":        read,
	"GetGroup":         read,
	"ListGroups":       read,

	"CreateUser":           manageAgents,
	"UpdateUser":           manageAgents,
	"DeleteUser":           manageUsers,
	"SetUserEnabled":       manageUsers,
	"SetUserPassword":      manageUsers,
	"RevokeUserSession":    manageUsers,
	"UpdateUserMfa":        manageUsers,
	"AssignRolesToUser":    manageAgents,
	"RemoveRolesFromUser":  manageUsers,
	"AddUserToGroups":      manageUsers,
	"RemoveUserFromGroups": manageUsers,

	"CreateRole":           rootOnly,
	"UpdateRole":           rootOnly,
	"DeleteRole":           rootOnly,
	"CreateGroup":          rootOnly,
	"UpdateGroup":          rootOnly,
	"DeleteGroup":          rootOnly,
	"AssignRolesToGroup":   rootOnly,
	"RemoveRolesFromGroup": rootOnly,

	"GetMyProfile":             self,
	"UpdateMyProfile":          self,
	"GetMyProfileCompletion":   self,
	"FindUserByPhone":          agentOnly,
	"MarkUserOnboardedByAgent": agentOnly,
	"ListMyOnboardedUsers":     agentOnly,

	// Console leaderboard: staff read every agent's onboarding counts.
	"GetAgentOnboardingLeaderboard": read,
	"GetUsersByIds":                 read,
	// Console agent detail page: staff read one agent's customers.
	"ListAgentOnboardedUsers": read,
}

// Caller is what the policy needs to know about whoever is calling.
type Caller struct {
	Roles          []string
	ServiceAccount bool
}

func (c Caller) has(role string) bool { return slices.Contains(c.Roles, role) }

// method is the RPC name at the end of a procedure path ("/pkg.Service/Method").
func method(procedure string) string {
	return procedure[strings.LastIndex(procedure, "/")+1:]
}

// Decide returns nil if the caller may call the procedure with this message, or the error to return.
func Decide(procedure string, caller Caller, msg any) error {
	rule, ok := Policy[method(procedure)]
	if !ok {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("%s has no access rule", procedure))
	}
	if caller.has(RoleRoot) {
		return nil
	}
	if caller.ServiceAccount {
		if rule.ServiceAccounts {
			return nil
		}
		return connect.NewError(connect.CodePermissionDenied, errors.New("service accounts can't call this"))
	}
	if !rule.AnyUser && !slices.ContainsFunc(rule.Roles, caller.has) {
		if len(rule.Roles) == 0 {
			return connect.NewError(connect.CodePermissionDenied, errors.New("only a super admin can do this"))
		}
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("this needs one of these roles: %s", strings.Join(rule.Roles, ", ")))
	}
	if caller.has(RoleCampaignManager) {
		switch req := msg.(type) {
		case *identityv1.CreateUserRequest:
			if !isAgentAttributes(req.GetUser().GetAttributes()) {
				return connect.NewError(connect.CodePermissionDenied, errors.New("campaign managers may only create agent accounts"))
			}
		case *identityv1.UpdateUserRequest:
			if !isAgentAttributes(req.GetUser().GetAttributes()) {
				return connect.NewError(connect.CodePermissionDenied, errors.New("campaign managers may only update agent accounts"))
			}
		case *identityv1.AssignRolesToUserRequest:
			if len(req.GetRoleNames()) != 1 || req.GetRoleNames()[0] != "Agent" {
				return connect.NewError(connect.CodePermissionDenied, errors.New("campaign managers may only assign the Agent role"))
			}
		}
	}
	// Only Root hands out Root.
	if req, ok := msg.(*identityv1.AssignRolesToUserRequest); ok && slices.Contains(req.GetRoleNames(), RoleRoot) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("only a super admin can grant the Root role"))
	}
	return nil
}

func isAgentAttributes(attributes map[string]*identityv1.AttributeValues) bool {
	for _, key := range []string{"partner_type", "partnerType"} {
		if values := attributes[key].GetValues(); len(values) > 0 && strings.EqualFold(values[0], "agent") {
			return true
		}
	}
	return false
}

// Interceptor enforces Policy. It must run after the token interceptor, which puts the claims in
// the context.
func Interceptor() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			claims, _ := ctx.Value(nextools.ContextKeyUser).(*nextools.Claims)
			if claims == nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("not signed in"))
			}
			caller := Caller{Roles: claims.RealmAccess.Roles, ServiceAccount: claims.IsClientToken()}
			if err := Decide(req.Spec().Procedure, caller, req.Any()); err != nil {
				return nil, err
			}
			return next(ctx, req)
		}
	}
}
