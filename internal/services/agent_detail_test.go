package services

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/nextools"
)

func TestListAgentOnboardedUsersForStaff(t *testing.T) {
	customer := func(id, agent, at, verified string) *identityv1.User {
		return &identityv1.User{Id: id, Enabled: true, Roles: []string{"User"}, Attributes: attrs(onboardedByAgentAttribute, agent, "onboarded_at", at, "phoneNumberVerified", verified)}
	}
	// No partner profile: the agent's approval doesn't matter to staff reading the record.
	service, _, _ := newAgentTest(t, &fakePartners{},
		customer("old", "agent-1", "2026-12-01T10:00:00Z", "true"),
		customer("undated", "agent-1", "", "false"),
		customer("new", "agent-1", "2026-12-20T10:00:00Z", "true"),
		customer("theirs", "agent-2", "2026-12-21T10:00:00Z", "true"),
	)
	// Root sees every country; country_scope_test.go covers managers.
	claims := &nextools.Claims{Id: "boss"}
	claims.RealmAccess.Roles = []string{"Root"}
	root := context.WithValue(context.Background(), nextools.ContextKeyUser, claims)
	resp, err := service.ListAgentOnboardedUsers(root, connect.NewRequest(&identityv1.ListAgentOnboardedUsersRequest{AgentUserId: "agent-1"}))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, user := range resp.GetUsers() {
		ids = append(ids, user.GetId())
	}
	if len(ids) != 3 || ids[0] != "new" || ids[1] != "old" || ids[2] != "undated" {
		t.Errorf("users = %v", ids)
	}
	if resp.GetVerified() != 2 || resp.GetPagination().GetTotalItems() != 3 {
		t.Errorf("verified = %d, pagination = %v", resp.GetVerified(), resp.GetPagination())
	}
	if _, err := service.ListAgentOnboardedUsers(root, connect.NewRequest(&identityv1.ListAgentOnboardedUsersRequest{})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("missing agent id: err = %v", err)
	}
}
