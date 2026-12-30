package services

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
	"github.com/charmmtech/nextools/access"
)

// rolesRepo filters by role, and lists accounts without their roles, as Keycloak does.
type rolesRepo struct{ fakeUsers }

func (r *rolesRepo) ListRoles(context.Context, *identityv1.ListRolesRequest) ([]*identityv1.Role, error) {
	return []*identityv1.Role{{Name: "User"}, {Name: "Campaign Manager"}, {Name: "Support"}}, nil
}

func (r *rolesRepo) ListUsers(_ context.Context, req *identityv1.ListUsersRequest) ([]*identityv1.User, error) {
	var out []*identityv1.User
	for _, u := range r.users {
		if req.GetRole() == "" || slices.Contains(u.GetRoles(), req.GetRole()) {
			out = append(out, &identityv1.User{Id: u.GetId(), Attributes: u.GetAttributes()})
		}
	}
	return out, nil
}

func TestStaffAndCustomersAreReadSeparately(t *testing.T) {
	repo := &rolesRepo{}
	for id, role := range map[string]string{"customer": "User", "manager": "Campaign Manager", "support": "Support"} {
		repo.users = append(repo.users, &identityv1.User{Id: id, Roles: []string{role}, Attributes: attrs("country", "GH")})
	}
	service := &identityService{repository: repo}
	for _, tc := range []struct {
		name        string
		permissions []string
		want        []string
	}{
		{"both", []string{access.UsersRead, access.StaffRead}, []string{"customer", "manager", "support"}},
		{"customers only", []string{access.UsersRead}, []string{"customer"}},
		{"staff only", []string{access.StaffRead}, []string{"manager", "support"}},
		{"suppliers' desk", []string{access.SuppliersManage}, []string{"customer"}},
	} {
		ctx := access.WithPermissions(context.WithValue(context.Background(), nextools.ContextKeyUser, &nextools.Claims{Id: "me", Name: "me", Country: "GH"}), tc.permissions...)
		res, err := service.ListUsers(ctx, connect.NewRequest(&identityv1.ListUsersRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		var listed, opened []string
		for _, u := range res.GetUsers() {
			listed = append(listed, u.GetId())
		}
		for _, id := range []string{"customer", "manager", "support"} {
			if _, err := service.GetUser(ctx, connect.NewRequest(&identityv1.GetUserRequest{Id: id})); err == nil {
				opened = append(opened, id)
			}
		}
		slices.Sort(listed)
		if !slices.Equal(listed, tc.want) || !slices.Equal(opened, tc.want) {
			t.Errorf("%s: listed %v, opened %v, want %v", tc.name, listed, opened, tc.want)
		}
	}
}
