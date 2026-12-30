package services

import (
	"context"
	"errors"
	"slices"
	"strings"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
	"github.com/charmmtech/nextools/access"
	"github.com/nyaruka/phonenumbers"
	"google.golang.org/protobuf/proto"
)

// Managers only ever see accounts in the country on their own token, never the one in a request
// header. Customers who sign up by phone have no country saved, so the number they verified decides
// who may see them. An account with neither can't be shown to be theirs, so only Root sees it.

func inCountryOf(claims *nextools.Claims, user *identityv1.User) bool {
	return claims.Country != "" && strings.EqualFold(userAttribute(user, "country"), claims.Country)
}

// phoneInCountryOf places an account with no saved country by its SMS-verified number (+233 is GH).
// It only opens reads: changing an account still needs a saved country (manageable).
func phoneInCountryOf(claims *nextools.Claims, user *identityv1.User) bool {
	if claims.Country == "" || strings.TrimSpace(userAttribute(user, attrCountry)) != "" ||
		!strings.EqualFold(userAttribute(user, "phoneNumberVerified"), "true") {
		return false
	}
	for _, name := range phoneAttributes {
		forms := phoneForms(userAttribute(user, name))
		if len(forms) == 0 {
			continue
		}
		number, err := phonenumbers.Parse(forms[0], "")
		return err == nil && strings.EqualFold(phonenumbers.GetRegionCodeForNumber(number), claims.Country)
	}
	return false
}

// canSee takes the claims limitedManager returned: nil means Root or one of our services.
func canSee(claims *nextools.Claims, user *identityv1.User) bool {
	return claims == nil || user.GetId() == claims.Id || inCountryOf(claims, user) || phoneInCountryOf(claims, user)
}

// maySee is canSee for one account, loaded with its roles: staff and everyone else take their own
// permission to read. People always see themselves.
func maySee(ctx context.Context, claims *nextools.Claims, user *identityv1.User) bool {
	return canSee(claims, user) && (claims == nil || user.GetId() == claims.Id || access.Can(ctx, toRead(user)...))
}

// readable returns a filter for accounts listed without their roles, which would cost a Keycloak call
// each. Someone who reads only staff, or everyone but staff, needs to know who the staff are.
func (service *identityService) readable(ctx context.Context) (func(*identityv1.User) bool, error) {
	staff, others := access.Can(ctx, access.StaffRead), access.Can(ctx, toRead(nil)...)
	if staff && others {
		return func(*identityv1.User) bool { return true }, nil
	}
	roles, err := service.repository.ListRoles(ctx, &identityv1.ListRolesRequest{})
	if err != nil {
		return nil, err
	}
	isStaff := map[string]bool{}
	for _, role := range roles {
		if !nextools.IsStaffRole(role.GetName()) {
			continue
		}
		holders, err := service.repository.ListUsers(ctx, &identityv1.ListUsersRequest{Role: role.GetName()})
		if err != nil {
			return nil, err
		}
		for _, user := range holders {
			isStaff[user.GetId()] = true
		}
	}
	return func(user *identityv1.User) bool {
		if isStaff[user.GetId()] {
			return staff
		}
		return others
	}, nil
}

// errUserNotFound is also the answer for an account abroad, so it doesn't reveal that it exists.
func errUserNotFound() error {
	return connect.NewError(connect.CodeNotFound, errors.New("user not found"))
}

// requireVisible refuses reads about an account the caller may not see.
func (service *identityService) requireVisible(ctx context.Context, userID string) error {
	claims, err := limitedManager(ctx)
	if claims == nil || err != nil {
		return err
	}
	user, err := service.repository.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if !maySee(ctx, claims, user) {
		return errUserNotFound()
	}
	return nil
}

// listUsersInCountry is ListUsers for a manager. Keycloak can't combine its search with a country,
// so accounts are filtered here, before paging: filtering a page afterwards would leave gaps.
func (service *identityService) listUsersInCountry(ctx context.Context, claims *nextools.Claims, req *identityv1.ListUsersRequest) ([]*identityv1.User, error) {
	byMembership := slices.ContainsFunc(append([]string{req.GetRole(), req.GetGroupId()}, append(req.GetRoles(), req.GetGroupIds()...)...),
		func(value string) bool { return strings.TrimSpace(value) != "" })

	skip, want := 0, 0 // want 0 means all of them
	if limit := int(req.GetPage().GetLimit()); limit > 0 {
		skip, want = max(int(req.GetPage().GetPage()), 0)*limit, limit
	} else if !byMembership {
		want = userPageSize // what Keycloak returns when no page is asked for
	}

	// Roles and groups cost extra Keycloak calls per account, so load them only for those returned.
	scan := proto.Clone(req).(*identityv1.ListUsersRequest)
	scan.IncludeRoles, scan.IncludeGroups, scan.Page = false, false, nil

	mayRead, err := service.readable(ctx)
	if err != nil {
		return nil, err
	}
	var found []*identityv1.User
	for page := int32(0); ; page++ {
		if !byMembership { // a role or group filter returns everyone at once
			scan.Page = &commonv1.PageRequest{Page: page, Limit: userPageSize}
		}
		users, err := service.repository.ListUsers(ctx, scan)
		if err != nil {
			return nil, err
		}
		for _, user := range users {
			if canSee(claims, user) && mayRead(user) {
				found = append(found, user)
			}
		}
		if byMembership || len(users) < userPageSize || (want > 0 && len(found) >= skip+want) {
			break
		}
	}
	found = found[min(skip, len(found)):]
	if want > 0 {
		found = found[:min(want, len(found))]
	}
	if !req.GetIncludeRoles() && !req.GetIncludeGroups() {
		return found, nil
	}

	full := make([]*identityv1.User, 0, len(found))
	for _, user := range found {
		loaded, err := service.repository.GetUser(ctx, user.GetId())
		if connect.CodeOf(err) == connect.CodeNotFound && err != nil {
			continue // deleted since the page was read
		}
		if err != nil {
			return nil, err
		}
		full = append(full, loaded)
	}
	return full, nil
}
