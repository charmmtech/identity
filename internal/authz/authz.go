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
	"github.com/charmmtech/nextools/access"
)

// RoleRoot is the super admins' realm role, as Keycloak issues it.
const RoleRoot = "Root"

// Rule says who may call one RPC. Root may call everything and isn't listed.
type Rule struct {
	// Permissions let staff call it: they need any one of these.
	Permissions []string
	// Roles are the partners who may call it.
	Roles []string
	// AnyUser lets every signed-in user call it (the handler scopes it to the caller).
	AnyUser bool
	// ServiceAccounts lets other services (client-credentials tokens) call it.
	ServiceAccounts bool
}

var (
	agentOnly = Rule{Roles: []string{"Agent"}}

	// Reading accounts: the console's people pages, picking an existing person to make a partner,
	// and other services.
	read = Rule{Permissions: append([]string{access.UsersRead, access.StaffRead, access.AgentsRead}, managePartners...), ServiceAccounts: true}
	// Names for the ids that other pages show.
	readNames = Rule{Permissions: []string{
		access.UsersRead, access.StaffRead, access.SuppliersRead, access.InfluencersRead, access.AgentsRead, access.CampaignsRead, access.CampaignResultsRead,
		access.CampaignReviewsRead, access.CampaignOperationsRead, access.LeaderboardsRead, access.ActivityRead, access.PayoutsRead, access.InboxRead, access.PushRead,
	}, ServiceAccounts: true}
	readRoles = Rule{Permissions: []string{access.UsersRead, access.StaffRead, access.RolesRead}, ServiceAccounts: true}
	// Changing someone's account. The handlers check which of the two it takes: customers and staff
	// are managed separately.
	manageUsers = Rule{Permissions: []string{access.UsersManage, access.StaffManage}, ServiceAccounts: true}
	// Setting someone else's password, for accounts the caller may see.
	resetPasswords = Rule{Permissions: []string{access.PasswordsManage}, ServiceAccounts: true}
	// Making someone a partner. People who can't manage accounts may only do this for the kinds of
	// partner they manage: see checkPartner.
	managePeople = Rule{Permissions: append([]string{access.UsersManage, access.StaffManage}, managePartners...), ServiceAccounts: true}
	// Approving an agent marks their account approved, so whoever approves partners edits agents' too.
	editPeople = Rule{Permissions: append([]string{access.PartnerApprovalsManage}, managePeople.Permissions...), ServiceAccounts: true}
	// Defining roles and groups. The handlers check that nobody hands out more than they hold.
	manageRoles = Rule{Permissions: []string{access.RolesManage}}
	// The caller's own profile.
	self = Rule{AnyUser: true}
)

var managePartners = []string{access.SuppliersManage, access.InfluencersManage, access.AgentsManage}

// partnerPermissions is what it takes to give each partner role.
var partnerPermissions = map[string]string{
	"supplier":   access.SuppliersManage,
	"influencer": access.InfluencersManage,
	"agent":      access.AgentsManage,
}

// Policy maps each IdentityService method name to its rule. A method missing from here is refused.
var Policy = map[string]Rule{
	"GetUser":          read,
	"ListUsers":        read,
	"ListUserSessions": read,
	"GetUserMfa":       read,
	"GetRole":          readRoles,
	"ListRoles":        readRoles,
	"GetGroup":         readRoles,
	"ListGroups":       readRoles,

	"CreateUser":           managePeople,
	"UpdateUser":           editPeople,
	"DeleteUser":           manageUsers,
	"SetUserEnabled":       manageUsers,
	"SetUserPassword":      resetPasswords,
	"RevokeUserSession":    manageUsers,
	"UpdateUserMfa":        manageUsers,
	"AssignRolesToUser":    managePeople,
	"RemoveRolesFromUser":  manageUsers,
	"AddUserToGroups":      manageUsers,
	"RemoveUserFromGroups": manageUsers,

	"CreateRole":           manageRoles,
	"UpdateRole":           manageRoles,
	"DeleteRole":           manageRoles,
	"CreateGroup":          manageRoles,
	"UpdateGroup":          manageRoles,
	"DeleteGroup":          manageRoles,
	"AssignRolesToGroup":   manageRoles,
	"RemoveRolesFromGroup": manageRoles,

	"GetMyProfile":             self,
	"UpdateMyProfile":          self,
	"GetMyProfileCompletion":   self,
	"FindUserByPhone":          agentOnly,
	"MarkUserOnboardedByAgent": agentOnly,
	"ListMyOnboardedUsers":     agentOnly,

	// Console leaderboard: staff read every agent's onboarding counts.
	"GetAgentOnboardingLeaderboard": {Permissions: []string{access.LeaderboardsRead, access.AgentsRead}, ServiceAccounts: true},
	"GetUsersByIds":                 readNames,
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
func Decide(ctx context.Context, procedure string, caller Caller, msg any) error {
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
		if len(rule.Permissions) == 0 {
			return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("this needs one of these roles: %s", strings.Join(rule.Roles, ", ")))
		}
		if err := access.Require(ctx, rule.Permissions...); err != nil {
			return err
		}
	}
	if err := checkPartner(ctx, msg); err != nil {
		return err
	}
	// Only Root hands out Root.
	if req, ok := msg.(*identityv1.AssignRolesToUserRequest); ok && slices.Contains(req.GetRoleNames(), RoleRoot) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("only a super admin can grant the Root role"))
	}
	return nil
}

// checkPartner limits people who manage partners but not accounts: they may only add accounts for the
// kinds of partner they manage, give those accounts the matching role, and edit agents' accounts.
func checkPartner(ctx context.Context, msg any) error {
	// What it takes when the account isn't a partner's.
	accounts := []string{access.UsersManage}
	var kind string
	switch req := msg.(type) {
	case *identityv1.CreateUserRequest:
		// A new account has no role yet, so it can be for either.
		accounts = append(accounts, access.StaffManage)
		kind = partnerType(req.GetUser().GetAttributes())
	case *identityv1.UpdateUserRequest:
		if partnerType(req.GetUser().GetAttributes()) == "agent" {
			return access.Require(ctx, access.UsersManage, access.StaffManage, access.AgentsManage, access.PartnerApprovalsManage)
		}
		accounts = append(accounts, access.StaffManage)
	case *identityv1.AssignRolesToUserRequest:
		if slices.ContainsFunc(req.GetRoleNames(), nextools.IsStaffRole) {
			return access.Require(ctx, access.StaffManage)
		}
		if len(req.GetRoleNames()) == 1 {
			kind = strings.ToLower(req.GetRoleNames()[0])
		}
	default:
		return nil
	}
	if access.Can(ctx, accounts...) {
		return nil
	}
	permission, ok := partnerPermissions[kind]
	if !ok {
		return access.Require(ctx, accounts...)
	}
	return access.Require(ctx, permission)
}

func partnerType(attributes map[string]*identityv1.AttributeValues) string {
	for _, key := range []string{"partner_type", "partnerType"} {
		if values := attributes[key].GetValues(); len(values) > 0 {
			return strings.ToLower(values[0])
		}
	}
	return ""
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
			if err := Decide(ctx, req.Spec().Procedure, caller, req.Any()); err != nil {
				return nil, err
			}
			return next(ctx, req)
		}
	}
}
