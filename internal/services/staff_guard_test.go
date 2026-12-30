package services

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
	"github.com/charmmtech/nextools/access"
)

// guardRepo records the last write that got through.
type guardRepo struct {
	fakeUsers
	wrote string
	user  *identityv1.UserRequest
}

func (r *guardRepo) GetGroup(_ context.Context, id string) (*identityv1.Group, error) {
	return map[string]*identityv1.Group{
		"g-root":     {Id: id, Path: "/Root", Roles: []string{"Root"}},
		"g-cm":       {Id: id, Path: "/Country Managers", Roles: []string{"Country Manager"}},
		"g-campaign": {Id: id, Path: "/Campaign Managers", Roles: []string{"Campaign Manager"}},
		"g-nested":   {Id: id, Path: "/Root/Helpers"},
	}[id], nil
}
func (r *guardRepo) SetUserPassword(context.Context, *identityv1.SetUserPasswordRequest) error {
	r.wrote = "password"
	return nil
}
func (r *guardRepo) DeleteUser(context.Context, string) error { r.wrote = "delete"; return nil }
func (r *guardRepo) AddUserToGroups(context.Context, *identityv1.AddUserToGroupsRequest) ([]*identityv1.Group, error) {
	r.wrote = "groups"
	return nil, nil
}
func (r *guardRepo) AssignRolesToUser(context.Context, *identityv1.AssignRolesToUserRequest) ([]*identityv1.Role, error) {
	r.wrote = "roles"
	return nil, nil
}
func (r *guardRepo) CreateUser(_ context.Context, req *identityv1.CreateUserRequest) (*identityv1.User, error) {
	r.wrote, r.user = "create", req.GetUser()
	return &identityv1.User{}, nil
}
func (r *guardRepo) UpdateUser(_ context.Context, req *identityv1.UpdateUserRequest) (*identityv1.User, error) {
	r.wrote, r.user = "update", req.GetUser()
	return &identityv1.User{}, nil
}

func TestStaffGuard(t *testing.T) {
	attrs := func(country string) map[string]*identityv1.AttributeValues {
		if country == "" {
			return nil
		}
		return map[string]*identityv1.AttributeValues{"country": {Values: []string{country}}}
	}
	repo := &guardRepo{}
	for id, u := range map[string][2]string{
		"root": {"Root", "GH"}, "other-cm": {"Country Manager", "GH"}, "campaign-gh": {"Campaign Manager", "GH"},
		"campaign-ng": {"Campaign Manager", "NG"}, "campaign-none": {"Campaign Manager", ""},
		"customer-none": {"User", ""}, "customer-ng": {"User", "NG"}, "me": {"Country Manager", "GH"},
	} {
		repo.users = append(repo.users, &identityv1.User{Id: id, Roles: []string{u[0], "default-roles-gh-realm"}, Attributes: attrs(u[1])})
	}
	repo.users = append(repo.users,
		&identityv1.User{Id: "customer-gh", Roles: []string{"User"}, Attributes: attrs("GH")},
		&identityv1.User{Id: "customer-phone", Username: "233241234567", Enabled: true, Roles: []string{"User"}, Attributes: map[string]*identityv1.AttributeValues{
			"phoneNumber": {Values: []string{"+233241234567"}}, "phoneNumberVerified": {Values: []string{"true"}},
		}})
	service := &identityService{repository: repo}
	as := func(id, country string, roles ...string) context.Context {
		c := &nextools.Claims{Id: id, Name: id, Country: country}
		c.RealmAccess.Roles = roles
		// A Country Manager looks after accounts, and gives out Campaign Manager only. Others here
		// register suppliers.
		ctx := access.WithGrants(context.WithValue(context.Background(), nextools.ContextKeyUser, c), "Campaign Manager")
		if c.HasRole("Country Manager") {
			return access.WithPermissions(ctx, access.UsersRead, access.UsersManage, access.StaffRead, access.StaffManage, access.PasswordsManage)
		}
		return access.WithGrants(access.WithPermissions(ctx, access.SuppliersManage))
	}
	manager := as("me", "GH", "Country Manager")
	partners := as("p", "GH", "Partner desk")
	root := as("boss", "", "Root")
	with := func(permissions ...string) context.Context {
		return access.WithPermissions(as("w", "GH", "Desk"), permissions...)
	}
	customers := with(access.UsersRead, access.UsersManage, access.PasswordsManage)
	hr := with(access.StaffRead, access.StaffManage)
	hr = access.WithGrants(hr, "Campaign Manager")
	machine := context.WithValue(context.Background(), nextools.ContextKeyUser, &nextools.Claims{Id: "svc", PreferredUsername: "service-account-workflow"})

	password := func(ctx context.Context, id string) error {
		_, err := service.SetUserPassword(ctx, connect.NewRequest(&identityv1.SetUserPasswordRequest{Id: id}))
		return err
	}
	group := func(ctx context.Context, group string) error {
		_, err := service.AddUserToGroups(ctx, connect.NewRequest(&identityv1.AddUserToGroupsRequest{UserId: "campaign-gh", GroupIds: []string{group}}))
		return err
	}
	role := func(ctx context.Context, role string) error {
		_, err := service.AssignRolesToUser(ctx, connect.NewRequest(&identityv1.AssignRolesToUserRequest{UserId: "campaign-gh", RoleNames: []string{role}}))
		return err
	}
	supplier := func(ctx context.Context, id string) error {
		_, err := service.AssignRolesToUser(ctx, connect.NewRequest(&identityv1.AssignRolesToUserRequest{UserId: id, RoleNames: []string{"Supplier"}}))
		return err
	}
	createIn := func(ctx context.Context, country string) error {
		_, err := service.CreateUser(ctx, connect.NewRequest(&identityv1.CreateUserRequest{User: &identityv1.UserRequest{Attributes: attrs(country)}}))
		return err
	}
	update := func(ctx context.Context, id, country string) error {
		_, err := service.UpdateUser(ctx, connect.NewRequest(&identityv1.UpdateUserRequest{Id: id, User: &identityv1.UserRequest{Attributes: attrs(country)}}))
		return err
	}
	remove := func(ctx context.Context, id string) error {
		_, err := service.DeleteUser(ctx, connect.NewRequest(&identityv1.DeleteUserRequest{Id: id}))
		return err
	}

	for _, tc := range []struct {
		name string
		call func() error
		ok   bool
	}{
		{"manager resets Root's password", func() error { return password(manager, "root") }, false},
		{"manager resets another Country Manager's password", func() error { return password(manager, "other-cm") }, false},
		{"manager resets own password here", func() error { return password(manager, "me") }, false},
		{"manager resets own staff's password", func() error { return password(manager, "campaign-gh") }, true},
		{"manager resets staff abroad", func() error { return password(manager, "campaign-ng") }, false},
		{"manager resets staff without a country", func() error { return password(manager, "campaign-none") }, false},
		{"manager deletes Root", func() error { return remove(manager, "root") }, false},
		{"manager deletes a customer abroad", func() error { return remove(manager, "customer-ng") }, false},
		{"manager deletes a customer without a country", func() error { return remove(manager, "customer-none") }, false},
		{"manager without a country", func() error { return password(as("x", "", "Country Manager"), "campaign-gh") }, false},
		{"customer desk resets a customer's password", func() error { return password(customers, "customer-gh") }, true},
		{"customer desk resets staff's password", func() error { return password(customers, "campaign-gh") }, false},
		{"customer desk deletes a customer", func() error { return remove(customers, "customer-gh") }, true},
		{"customer desk deletes staff", func() error { return remove(customers, "campaign-gh") }, false},
		{"customer desk edits staff", func() error { return update(customers, "campaign-gh", "GH") }, false},
		{"customer desk adds staff to a group", func() error { return group(customers, "g-campaign") }, false},
		{"HR deletes staff", func() error { return remove(hr, "campaign-gh") }, true},
		{"HR deletes a customer", func() error { return remove(hr, "customer-gh") }, false},
		{"HR gives a staff role", func() error { return role(hr, "Campaign Manager") }, true},
		{"HR edits staff", func() error { return update(hr, "campaign-gh", "GH") }, true},
		{"HR sets a password through an edit", func() error {
			_, err := service.UpdateUser(hr, connect.NewRequest(&identityv1.UpdateUserRequest{Id: "campaign-gh", User: &identityv1.UserRequest{Password: "x"}}))
			return err
		}, false},
		{"root resets anyone", func() error { return password(root, "other-cm") }, true},
		{"service resets anyone", func() error { return password(machine, "campaign-ng") }, true},
		{"manager adds to the Root group", func() error { return group(manager, "g-root") }, false},
		{"manager adds to Country Managers", func() error { return group(manager, "g-cm") }, false},
		{"manager adds to a subgroup of Root", func() error { return group(manager, "g-nested") }, false},
		{"manager adds to Campaign Managers", func() error { return group(manager, "g-campaign") }, true},
		{"root adds to the Root group", func() error { return group(root, "g-root") }, true},
		{"manager grants Country Manager", func() error { return role(manager, "Country Manager") }, false},
		{"manager grants Campaign Manager", func() error { return role(manager, "Campaign Manager") }, true},
		{"partner desk makes a customer a supplier", func() error { return supplier(partners, "customer-gh") }, true},
		{"partner desk makes a phone customer a supplier", func() error { return supplier(partners, "customer-phone") }, true},
		{"partner desk makes a customer abroad a supplier", func() error { return supplier(partners, "customer-ng") }, false},
		{"partner desk makes someone from nowhere a supplier", func() error { return supplier(partners, "customer-none") }, false},
		{"partner desk makes staff a supplier", func() error { return supplier(partners, "campaign-gh") }, false},
		{"partner desk edits a customer", func() error { return update(partners, "customer-gh", "GH") }, false},
		{"manager makes a customer a supplier", func() error { return supplier(manager, "customer-gh") }, true},
		{"manager creates abroad", func() error { return createIn(manager, "NG") }, false},
		{"manager moves staff abroad", func() error { return update(manager, "campaign-gh", "NG") }, false},
	} {
		repo.wrote = ""
		err := tc.call()
		if tc.ok != (err == nil) || tc.ok != (repo.wrote != "") {
			t.Errorf("%s: err=%v wrote=%q, want allowed=%v", tc.name, err, repo.wrote, tc.ok)
		}
		if err != nil && connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v, want permission denied", tc.name, err)
		}
	}

	// Leaving the country out keeps the account in the manager's country.
	if err := createIn(manager, ""); err != nil || repo.user.GetAttributes()["country"].GetValues()[0] != "GH" {
		t.Errorf("created without a country: %v %v", repo.user, err)
	}
	if err := update(manager, "campaign-gh", ""); err != nil || repo.user.GetAttributes()["country"].GetValues()[0] != "GH" {
		t.Errorf("updated without a country: %v %v", repo.user, err)
	}

	// Making a phone customer a partner saves their country and keeps the rest of the account.
	if err := supplier(partners, "customer-phone"); err != nil || repo.user.GetAttributes()["country"].GetValues()[0] != "GH" ||
		repo.user.GetAttributes()["phoneNumber"].GetValues()[0] != "+233241234567" || repo.user.GetUsername() != "233241234567" || !repo.user.GetEnabled() {
		t.Errorf("phone customer: %v %v", repo.user, err)
	}
}
