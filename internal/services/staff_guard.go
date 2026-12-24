package services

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

// The authz policy says which roles may call an RPC. The checks here say whose account the call may
// touch. Without them a Country Manager could join the Root group, or reset a super admin's password
// and sign in as them. They are the same limits the console shows (platform app/features/hr/staff.ts).

// protectedRoles are only granted, removed or managed by Root.
var protectedRoles = []string{"Root", "Country Manager"}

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

// requireManageable refuses changes to an account the caller isn't allowed to manage.
func (service *identityService) requireManageable(ctx context.Context, userID string) error {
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
	return manageable(claims, target)
}

func manageable(claims *nextools.Claims, target *identityv1.User) error {
	for _, role := range protectedRoles {
		if containsRole(target.GetRoles(), role) {
			return denied(fmt.Sprintf("only a super admin can manage a %s account", role))
		}
	}
	if !inCountryOf(claims, target) {
		return denied("this account is outside your country")
	}
	return nil
}

// requireGrantable refuses roles only Root hands out.
func requireGrantable(ctx context.Context, roles []string) error {
	claims, err := limitedManager(ctx)
	if claims == nil || err != nil {
		return err
	}
	for _, role := range protectedRoles {
		if slices.ContainsFunc(roles, func(r string) bool { return strings.EqualFold(r, role) }) {
			return denied(fmt.Sprintf("only a super admin can grant the %s role", role))
		}
	}
	return nil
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
		if err := requireGrantable(ctx, group.GetRoles()); err != nil {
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
