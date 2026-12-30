package authz

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/gen/charmmtech/identity/v1/v1connect"
	"github.com/charmmtech/nextools"
	"github.com/charmmtech/nextools/access"
)

func proc(m string) string { return "/" + v1connect.IdentityServiceName + "/" + m }

func TestEveryRPCHasARule(t *testing.T) {
	methods := identityv1.File_charmmtech_identity_v1_service_proto.Services().ByName("IdentityService").Methods()
	for i := 0; i < methods.Len(); i++ {
		name := string(methods.Get(i).Name())
		if _, ok := Policy[name]; !ok {
			t.Errorf("%s has no rule in Policy", name)
		}
	}
}

func TestDecide(t *testing.T) {
	customer := Caller{Roles: []string{"User"}}
	// staff has a role of someone's own making, with these permissions.
	staff := func(permissions ...string) Caller {
		return Caller{Roles: append([]string{"Night shift"}, permissions...)}
	}
	account := func(kind string) *identityv1.UserRequest {
		return &identityv1.UserRequest{Attributes: map[string]*identityv1.AttributeValues{"partner_type": {Values: []string{kind}}}}
	}
	give := func(roles ...string) any { return &identityv1.AssignRolesToUserRequest{RoleNames: roles} }
	root := Caller{Roles: []string{RoleRoot}}
	service := Caller{ServiceAccount: true}

	cases := []struct {
		name   string
		method string
		caller Caller
		msg    any
		ok     bool
	}{
		{"customer can't list users", "ListUsers", customer, nil, false},
		{"customer can't read another user", "GetUser", customer, nil, false},
		{"customer can't change passwords", "SetUserPassword", customer, nil, false},
		{"customer reads own profile", "GetMyProfile", customer, nil, true},
		{"reading accounts lists users", "ListUsers", staff(access.UsersRead), nil, true},
		{"reading accounts doesn't disable them", "SetUserEnabled", staff(access.UsersRead), nil, false},
		{"managing staff disables them too", "SetUserEnabled", staff(access.StaffManage), nil, true},
		{"managing accounts doesn't reset passwords", "SetUserPassword", staff(access.UsersManage, access.StaffManage), nil, false},
		{"resetting passwords does", "SetUserPassword", staff(access.PasswordsManage), nil, true},
		{"managing customers disables users", "SetUserEnabled", staff(access.UsersManage), nil, true},
		{"managing accounts doesn't create roles", "CreateRole", staff(access.UsersManage), nil, false},
		{"managing roles does", "CreateRole", staff(access.RolesManage), nil, true},
		{"nobody else grants Root", "AssignRolesToUser", staff(access.StaffManage), give("Root"), false},
		{"managing staff grants staff roles", "AssignRolesToUser", staff(access.StaffManage), give("Campaign Manager"), true},
		{"managing customers doesn't", "AssignRolesToUser", staff(access.UsersManage), give("Campaign Manager"), false},
		{"managing suppliers creates a supplier's account", "CreateUser", staff(access.SuppliersManage), &identityv1.CreateUserRequest{User: account("supplier")}, true},
		{"but not an influencer's", "CreateUser", staff(access.SuppliersManage), &identityv1.CreateUserRequest{User: account("influencer")}, false},
		{"nor a plain one", "CreateUser", staff(access.SuppliersManage), &identityv1.CreateUserRequest{User: &identityv1.UserRequest{}}, false},
		{"reading suppliers doesn't", "CreateUser", staff(access.SuppliersRead), &identityv1.CreateUserRequest{User: account("supplier")}, false},
		{"managing suppliers gives the Supplier role", "AssignRolesToUser", staff(access.SuppliersManage), give("Supplier"), true},
		{"but no other", "AssignRolesToUser", staff(access.SuppliersManage), give("Supplier", "Campaign Manager"), false},
		{"nor a staff role", "AssignRolesToUser", staff(access.SuppliersManage), give("Campaign Manager"), false},
		{"managing suppliers doesn't edit accounts", "UpdateUser", staff(access.SuppliersManage), &identityv1.UpdateUserRequest{User: account("supplier")}, false},
		{"approving partners edits agents' accounts", "UpdateUser", staff(access.PartnerApprovalsManage), &identityv1.UpdateUserRequest{User: account("agent")}, true},
		{"but not suppliers'", "UpdateUser", staff(access.PartnerApprovalsManage), &identityv1.UpdateUserRequest{User: account("supplier")}, false},
		{"managing agents edits agents' accounts", "UpdateUser", staff(access.AgentsManage), &identityv1.UpdateUserRequest{User: account("agent")}, true},
		{"root grants Root", "AssignRolesToUser", root, &identityv1.AssignRolesToUserRequest{RoleNames: []string{"Root"}}, true},
		{"root creates roles", "CreateRole", root, nil, true},
		{"service reads users", "GetUser", service, nil, true},
		{"service can't create roles", "CreateRole", service, nil, false},
		{"unknown rpc is refused", "Unknown", root, nil, false},
	}
	for _, tc := range cases {
		err := Decide(ctxOf(tc.caller), proc(tc.method), tc.caller, tc.msg)
		if tc.ok && err != nil {
			t.Errorf("%s: got %v, want allowed", tc.name, err)
		}
		if !tc.ok && (err == nil || connect.CodeOf(err) != connect.CodePermissionDenied) {
			t.Errorf("%s: got %v, want permission denied", tc.name, err)
		}
	}
}

// ctxOf signs the caller in. Whatever they have as a role, they also hold as a permission.
func ctxOf(caller Caller) context.Context {
	claims := &nextools.Claims{Id: "u", Name: "Someone"}
	claims.RealmAccess.Roles = caller.Roles
	return access.WithPermissions(context.WithValue(context.Background(), nextools.ContextKeyUser, claims), caller.Roles...)
}
