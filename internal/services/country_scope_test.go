package services

import (
	"context"
	"fmt"
	"slices"
	"testing"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
	"github.com/charmmtech/nextools/access"
)

type scopeRepo struct{ fakeUsers }

func (r *scopeRepo) ListUserSessions(context.Context, string) ([]*identityv1.Session, error) {
	return nil, nil
}
func (r *scopeRepo) GetUserMfa(context.Context, string) (*identityv1.MfaStatus, error) {
	return nil, nil
}

// ListUsers returns everyone at once for a role filter, as the Keycloak repository does.
func (r *scopeRepo) ListUsers(ctx context.Context, req *identityv1.ListUsersRequest) ([]*identityv1.User, error) {
	if req.GetRole() != "" {
		return r.users, nil
	}
	return r.fakeUsers.ListUsers(ctx, req)
}

func TestManagersOnlySeeTheirCountry(t *testing.T) {
	person := func(id, country string, more ...string) *identityv1.User {
		return &identityv1.User{Id: id, Enabled: true, Roles: []string{"User"}, Attributes: attrs(append([]string{"country", country}, more...)...)}
	}
	repo := &scopeRepo{}
	repo.users = []*identityv1.User{
		person("agent-gh", "GH"), person("agent-ng", "NG"), person("nowhere", ""),
		person("gh-by-gh", "gh", onboardedByAgentAttribute, "agent-gh"),
		person("ng-by-gh", "NG", onboardedByAgentAttribute, "agent-gh"),
		person("gh-by-ng", "GH", onboardedByAgentAttribute, "agent-ng"),
		person("nowhere-by-gh", "", onboardedByAgentAttribute, "agent-gh"),
		person("nowhere-by-ng", "", onboardedByAgentAttribute, "agent-ng"),
	}
	for i := range 250 { // accounts abroad fill whole Keycloak pages
		repo.users = append(repo.users, person(fmt.Sprintf("ng-%d", i), "NG"))
	}
	repo.users = append(repo.users, person("gh-last", "GH"))
	service := &identityService{repository: repo}

	as := func(role, country string) context.Context {
		claims := &nextools.Claims{Id: "me", Name: "me", Country: country}
		claims.RealmAccess.Roles = []string{role}
		return access.WithPermissions(context.WithValue(context.Background(), nextools.ContextKeyUser, claims), access.UsersRead, access.StaffRead)
	}
	machine := context.WithValue(context.Background(), nextools.ContextKeyUser, &nextools.Claims{Id: "svc", PreferredUsername: "service-account-workflow"})

	reads := map[string]func(context.Context, string) error{
		"GetUser": func(ctx context.Context, id string) error {
			_, err := service.GetUser(ctx, connect.NewRequest(&identityv1.GetUserRequest{Id: id}))
			return err
		},
		"ListUserSessions": func(ctx context.Context, id string) error {
			_, err := service.ListUserSessions(ctx, connect.NewRequest(&identityv1.ListUserSessionsRequest{UserId: id}))
			return err
		},
		"GetUserMfa": func(ctx context.Context, id string) error {
			_, err := service.GetUserMfa(ctx, connect.NewRequest(&identityv1.GetUserMfaRequest{UserId: id}))
			return err
		},
		"ListAgentOnboardedUsers": func(ctx context.Context, id string) error {
			_, err := service.ListAgentOnboardedUsers(ctx, connect.NewRequest(&identityv1.ListAgentOnboardedUsersRequest{AgentUserId: id}))
			return err
		},
	}
	for name, read := range reads {
		for _, role := range []string{"Country Manager", "Campaign Manager"} {
			if err := read(as(role, "GH"), "agent-gh"); err != nil {
				t.Errorf("%s: %s refused at home: %v", name, role, err)
			}
			for _, id := range []string{"agent-ng", "nowhere"} {
				if err := read(as(role, "GH"), id); connect.CodeOf(err) != connect.CodeNotFound {
					t.Errorf("%s: %s reading %s: %v, want not found", name, role, id, err)
				}
			}
			if err := read(as(role, ""), "nowhere"); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("%s: %s with no country: %v, want permission denied", name, role, err)
			}
		}
		for _, ctx := range []context.Context{as("Root", "GH"), machine} {
			if err := read(ctx, "agent-ng"); err != nil {
				t.Errorf("%s: Root or a service refused: %v", name, err)
			}
		}
		if err := read(context.Background(), "agent-gh"); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: no claims: %v", name, err)
		}
	}

	manager := as("Country Manager", "GH")
	list := func(ctx context.Context, req *identityv1.ListUsersRequest) []string {
		t.Helper()
		resp, err := service.ListUsers(ctx, connect.NewRequest(req))
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, user := range resp.GetUsers() {
			ids = append(ids, user.GetId())
		}
		return ids
	}
	home := []string{"agent-gh", "gh-by-gh", "gh-by-ng", "gh-last"}
	for name, req := range map[string]*identityv1.ListUsersRequest{
		"no filter":  {},
		"with roles": {IncludeRoles: true},
		"by role":    {Role: "User"},
	} {
		if got := list(manager, req); !slices.Equal(got, home) {
			t.Errorf("%s: %v", name, got)
		}
	}
	for _, role := range []string{"", "User"} {
		page := func(n int32) []string {
			return list(manager, &identityv1.ListUsersRequest{Role: role, Page: &commonv1.PageRequest{Page: n, Limit: 3}})
		}
		if first, second, third := page(0), page(1), page(2); !slices.Equal(first, home[:3]) || !slices.Equal(second, home[3:]) || len(third) != 0 {
			t.Errorf("pages with role %q: %v %v %v", role, first, second, third)
		}
	}
	if got := list(as("Root", "GH"), &identityv1.ListUsersRequest{Role: "User"}); len(got) != len(repo.users) {
		t.Errorf("Root sees %d of %d", len(got), len(repo.users))
	}

	customers, err := service.ListAgentOnboardedUsers(manager, connect.NewRequest(&identityv1.ListAgentOnboardedUsersRequest{AgentUserId: "agent-gh"}))
	if err != nil || len(customers.GetUsers()) != 1 || customers.GetUsers()[0].GetId() != "gh-by-gh" || customers.GetPagination().GetTotalItems() != 1 || customers.GetWithoutCountry() != 1 {
		t.Errorf("agent's customers: %v %v", customers, err)
	}
	board, err := service.GetAgentOnboardingLeaderboard(manager, connect.NewRequest(&identityv1.GetAgentOnboardingLeaderboardRequest{}))
	// The customer with no country counts, though the list above doesn't show them.
	if err != nil || board.GetTotalOnboarded() != 2 || len(board.GetEntries()) != 1 || board.GetEntries()[0].GetAgentId() != "agent-gh" {
		t.Errorf("leaderboard: %v %v", board, err)
	}
	if board, err = service.GetAgentOnboardingLeaderboard(as("Root", ""), connect.NewRequest(&identityv1.GetAgentOnboardingLeaderboardRequest{})); err != nil || board.GetTotalOnboarded() != 5 {
		t.Errorf("Root's leaderboard: %v %v", board, err)
	}
}

// Customers who sign up by phone have no country saved; their verified number places them.
func TestManagersSeePhoneCustomersFromTheirCountry(t *testing.T) {
	claims := &nextools.Claims{Id: "me", Country: "gh"}
	for _, c := range []struct {
		name       string
		attributes []string
		want       bool
	}{
		{"verified number at home", []string{"phoneNumber", "+233241234567", "phoneNumberVerified", "true"}, true},
		{"older attribute", []string{"phone_number", "233241234567", "phoneNumberVerified", "true"}, true},
		{"verified number abroad", []string{"phoneNumber", "+2348031234567", "phoneNumberVerified", "true"}, false},
		{"number not verified", []string{"phoneNumber", "+233241234567"}, false},
		{"saved country wins over the number", []string{"country", "NG", "phoneNumber", "+233241234567", "phoneNumberVerified", "true"}, false},
		{"not a real number", []string{"phoneNumber", "0241234567", "phoneNumberVerified", "true"}, false},
		{"no number", []string{"phoneNumberVerified", "true"}, false},
	} {
		user := &identityv1.User{Id: "c1", Enabled: true, Roles: []string{"User"}, Attributes: attrs(c.attributes...)}
		if got := canSee(claims, user); got != c.want {
			t.Errorf("%s: canSee = %v, want %v", c.name, got, c.want)
		}
		if err := manageable(t.Context(), claims, user); err == nil {
			t.Errorf("%s: a manager may change an account with no saved country", c.name)
		}
	}
	if canSee(&nextools.Claims{Id: "me"}, &identityv1.User{Id: "c1", Attributes: attrs("phoneNumber", "+233241234567", "phoneNumberVerified", "true")}) {
		t.Error("a manager with no country sees a customer")
	}
}
