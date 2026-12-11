package authz

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/gen/charmmtech/identity/v1/v1connect"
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
	campaignManager := Caller{Roles: []string{RoleCampaignManager}}
	countryManager := Caller{Roles: []string{RoleCountryManager}}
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
		{"campaign manager lists users", "ListUsers", campaignManager, nil, true},
		{"campaign manager can't disable users", "SetUserEnabled", campaignManager, nil, false},
		{"country manager disables users", "SetUserEnabled", countryManager, nil, true},
		{"country manager can't create roles", "CreateRole", countryManager, nil, false},
		{"country manager can't grant Root", "AssignRolesToUser", countryManager, &identityv1.AssignRolesToUserRequest{RoleNames: []string{"Root"}}, false},
		{"country manager grants Campaign Manager", "AssignRolesToUser", countryManager, &identityv1.AssignRolesToUserRequest{RoleNames: []string{"Campaign Manager"}}, true},
		{"root grants Root", "AssignRolesToUser", root, &identityv1.AssignRolesToUserRequest{RoleNames: []string{"Root"}}, true},
		{"root creates roles", "CreateRole", root, nil, true},
		{"service reads users", "GetUser", service, nil, true},
		{"service can't create roles", "CreateRole", service, nil, false},
		{"unknown rpc is refused", "Unknown", root, nil, false},
	}
	for _, tc := range cases {
		err := Decide(proc(tc.method), tc.caller, tc.msg)
		if tc.ok && err != nil {
			t.Errorf("%s: got %v, want allowed", tc.name, err)
		}
		if !tc.ok && (err == nil || connect.CodeOf(err) != connect.CodePermissionDenied) {
			t.Errorf("%s: got %v, want permission denied", tc.name, err)
		}
	}
	if !strings.Contains(Decide(proc("CreateRole"), countryManager, nil).Error(), "super admin") {
		t.Errorf("root-only message")
	}
}
