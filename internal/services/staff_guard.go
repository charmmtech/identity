package services

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
	"github.com/charmmtech/nextools/access"
)

// The authz policy says which permission an RPC needs. The checks here say whose account the call may
// touch. Without them a manager could join the Root group, or reset a super admin's password and sign
// in as them. Nobody may hand out, or look after someone with, a role that allows more than their own:
// the access service decides that (access.RequireGrant).

func denied(message string) error {
	return connect.NewError(connect.CodePermissionDenied, errors.New(message))
}

// limitedManager returns the caller's claims when the limits here apply to them: everyone except
// Root and our own services.
func limitedManager(ctx context.Context) (*nextools.Claims, error) {
	claims, _ := ctx.Value(nextools.ContextKeyUser).(*nextools.Claims)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("not signed in"))
	}
	if claims.HasRole("Root") || claims.IsClientToken() {
		return nil, nil
	}
	if claims.Country == "" {
		return nil, denied("your account has no country assigned")
	}
	return claims, nil
}

func isStaffAccount(user *identityv1.User) bool {
	return slices.ContainsFunc(user.GetRoles(), nextools.IsStaffRole)
}

// toManage and toRead are the permissions for an account: customers and staff have their own.
func toManage(user *identityv1.User) []string {
	if isStaffAccount(user) {
		return []string{access.StaffManage}
	}
	return []string{access.UsersManage}
}

// Partner pages show the people behind partners, and customers who could become one.
func toRead(user *identityv1.User) []string {
	if isStaffAccount(user) {
		return []string{access.StaffRead}
	}
	return []string{access.UsersRead, access.AgentsRead, access.SuppliersManage, access.InfluencersManage, access.AgentsManage}
}

func toAddToStaff(*identityv1.User) []string { return []string{access.StaffManage} }

// requireManageable refuses changes to an account the caller isn't allowed to manage. needs says which
// permissions allow this change to it: any one is enough.
func (service *identityService) requireManageable(ctx context.Context, userID string, needs func(*identityv1.User) []string) error {
	claims, err := limitedManager(ctx)
	if claims == nil || err != nil {
		return err
	}
	if claims.Id == userID {
		return denied("you can't manage your own account here")
	}
	target, err := service.repository.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if err := access.Require(ctx, needs(target)...); err != nil {
		return err
	}
	return manageable(ctx, claims, target)
}

func manageable(ctx context.Context, claims *nextools.Claims, target *identityv1.User) error {
	if !inCountryOf(claims, target) {
		return denied("this account is outside your country")
	}
	return access.RequireGrant(ctx, target.GetRoles()...)
}

// requireOwnRole refuses changes to a role that allows more than the caller's own, and to the roles
// customers and partners have, which only Root changes.
func requireOwnRole(ctx context.Context, role string) error {
	claims, err := limitedManager(ctx)
	if claims == nil || err != nil {
		return err
	}
	if !nextools.IsStaffRole(role) {
		return denied(fmt.Sprintf("only a super admin can change the %s role", role))
	}
	return access.RequireGrant(ctx, role)
}

// becomePartner prepares someone's account for a partner role (Supplier, Influencer or Agent). It
// returns an error if the caller may not make them a partner.
func (service *identityService) becomePartner(ctx context.Context, claims *nextools.Claims, target *identityv1.User) error {
	if claims.Id == target.GetId() {
		return denied("you can't manage your own account here")
	}
	if isStaffAccount(target) && !access.Can(ctx, access.StaffManage) {
		return denied("this is a staff account: only someone who manages staff can make it a partner")
	}
	if !phoneInCountryOf(claims, target) {
		return manageable(ctx, claims, target)
	}
	if err := access.RequireGrant(ctx, target.GetRoles()...); err != nil {
		return err
	}
	// Customers who signed up by phone have no country saved. A partner needs one, and the number they
	// verified says which. An update replaces the whole account, so everything else is sent back as is.
	attributes := maps.Clone(target.GetAttributes())
	if attributes == nil {
		attributes = map[string]*identityv1.AttributeValues{}
	}
	attributes[attrCountry] = &identityv1.AttributeValues{Values: []string{strings.ToUpper(claims.Country)}}
	_, err := service.repository.UpdateUser(ctx, &identityv1.UpdateUserRequest{Id: target.GetId(), User: &identityv1.UserRequest{
		Username: target.GetUsername(), Email: target.GetEmail(), EmailVerified: target.GetEmailVerified(),
		FirstName: target.GetFirstName(), LastName: target.GetLastName(), Enabled: target.GetEnabled(),
		MfaEnabled: target.GetMfaEnabled(), RequiredActions: target.GetRequiredActions(), Attributes: attributes,
	}})
	return err
}

// requireGrantableGroups applies the same limit to groups, which hand their roles to every member.
func (service *identityService) requireGrantableGroups(ctx context.Context, groupIDs []string) error {
	claims, err := limitedManager(ctx)
	if claims == nil || err != nil {
		return err
	}
	for _, id := range groupIDs {
		group, err := service.repository.GetGroup(ctx, id)
		if err != nil {
			return err
		}
		// A subgroup also hands out its parents' roles, which GetGroup doesn't list.
		if strings.Contains(strings.Trim(group.GetPath(), "/"), "/") {
			return denied("only a super admin can add people to a subgroup")
		}
		if err := access.RequireGrant(ctx, group.GetRoles()...); err != nil {
			return err
		}
	}
	return nil
}

// pinCountry keeps an account in the caller's country. current is the country already stored: an
// update replaces every attribute, so one that is left out would otherwise be erased.
func pinCountry(ctx context.Context, user *identityv1.UserRequest, current string) error {
	claims, err := limitedManager(ctx)
	if claims == nil || err != nil || user == nil {
		return err
	}
	if values := user.GetAttributes()["country"].GetValues(); len(values) > 0 && values[0] != "" {
		if len(values) > 1 || !strings.EqualFold(values[0], claims.Country) {
			return denied("you can only set your own country on an account")
		}
		return nil
	}
	if current == "" {
		return nil
	}
	if user.Attributes == nil {
		user.Attributes = map[string]*identityv1.AttributeValues{}
	}
	user.Attributes["country"] = &identityv1.AttributeValues{Values: []string{current}}
	return nil
}
