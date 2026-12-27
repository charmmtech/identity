package services

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/data/models"
	"github.com/charmmtech/identity/internal/data/repositories"
	"github.com/charmmtech/nextools"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func leaderboardUsers(now time.Time) []*identityv1.User {
	day := func(days int) string { return now.AddDate(0, 0, -days).Format(time.RFC3339) }
	return []*identityv1.User{
		{Id: "agent-gh", Enabled: true, Attributes: attrs("country", "GH")},
		{Id: "agent-ng", Enabled: true, Attributes: attrs("country", "NG")},
		// Placed in Ghana by a verified +233 number.
		{Id: "agent-phone", Enabled: true, Attributes: map[string]*identityv1.AttributeValues{
			"phoneNumber": {Values: []string{"+233241234567"}}, "phoneNumberVerified": {Values: []string{"true"}}}},
		{Id: "c1", Enabled: true, Attributes: map[string]*identityv1.AttributeValues{onboardedByAgentAttribute: {Values: []string{"agent-gh"}}, "onboarded_at": {Values: []string{day(1)}}, "country": {Values: []string{"GH"}}}},
		{Id: "c2", Enabled: false, Attributes: map[string]*identityv1.AttributeValues{onboardedByAgentAttribute: {Values: []string{"agent-gh"}}, "onboarded_at": {Values: []string{day(2)}}}},
		{Id: "c3", Enabled: true, Attributes: map[string]*identityv1.AttributeValues{onboardedByAgentAttribute: {Values: []string{"agent-ng"}}, "onboarded_at": {Values: []string{day(1)}}, "country": {Values: []string{"NG"}}}},
		{Id: "c4", Enabled: true, Attributes: map[string]*identityv1.AttributeValues{onboardedByAgentAttribute: {Values: []string{"agent-phone"}}, "onboarded_at": {Values: []string{day(3)}}}},
		{Id: "c5", Enabled: true, Attributes: map[string]*identityv1.AttributeValues{onboardedByAgentAttribute: {Values: []string{"agent-phone"}}, "onboarded_at": {Values: []string{day(4)}}}},
		{Id: "c6", Enabled: true, Attributes: map[string]*identityv1.AttributeValues{onboardedByAgentAttribute: {Values: []string{"agent-phone"}}, "onboarded_at": {Values: []string{day(10)}}}},
		// Onboarded by a Ghana agent but saved in Nigeria: a Ghana manager doesn't count it.
		{Id: "c7", Enabled: true, Attributes: map[string]*identityv1.AttributeValues{onboardedByAgentAttribute: {Values: []string{"agent-gh"}}, "onboarded_at": {Values: []string{day(1)}}, "country": {Values: []string{"NG"}}}},
		// Old onboarding without a time: all time only.
		{Id: "c8", Enabled: true, Attributes: attrs(onboardedByAgentAttribute, "agent-ng")},
		{Id: "c9", Enabled: true, Attributes: attrs("country", "GH")},
	}
}

func onboardingDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.AgentOnboarding{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func staffContext(root bool) context.Context {
	claims := &nextools.Claims{Id: "staff-1", Country: "GH"}
	claims.RealmAccess.Roles = []string{"Country Manager"}
	if root {
		claims.RealmAccess.Roles = []string{"Root"}
	}
	return context.WithValue(context.Background(), nextools.ContextKeyUser, claims)
}

// The table must give the same board as reading every Keycloak account did.
func TestCountedAgentLeaderboardMatchesKeycloakScan(t *testing.T) {
	now := time.Now().UTC()
	repo := &fakeUsers{users: leaderboardUsers(now)}
	scanned := NewIdentityService(repo, nil)
	counted := NewIdentityService(repo, nil)
	SetOnboardingStore(counted, repositories.NewOnboardingStore(onboardingDB(t)))
	n, err := counted.(*identityService).SyncOnboardings(context.Background())
	if err != nil || n != 8 {
		t.Fatalf("sync = %d, %v", n, err)
	}

	week := timestamppb.New(now.AddDate(0, 0, -7))
	for name, ctx := range map[string]context.Context{"root": staffContext(true), "manager": staffContext(false)} {
		for period, from := range map[string]*timestamppb.Timestamp{"week": week, "all": nil} {
			req := connect.NewRequest(&identityv1.GetAgentOnboardingLeaderboardRequest{From: from, Limit: 10})
			want, err := scanned.GetAgentOnboardingLeaderboard(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := counted.GetAgentOnboardingLeaderboard(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(want, got) {
				t.Errorf("%s %s:\n scan    %v\n counted %v", name, period, want, got)
			}
		}
	}

	// The Ghana manager sees both Ghana agents, not the Nigerian one or the Nigerian customer.
	got, _ := counted.GetAgentOnboardingLeaderboard(staffContext(false), connect.NewRequest(&identityv1.GetAgentOnboardingLeaderboardRequest{From: week}))
	if got.GetTotalOnboarded() != 4 || got.GetAgents() != 2 || got.GetEntries()[0].GetAgentId() != "agent-phone" {
		t.Errorf("manager week = %v", got)
	}
}

func TestOnboardingSyncDropsUnlinkedAccounts(t *testing.T) {
	now := time.Now().UTC()
	repo := &fakeUsers{users: leaderboardUsers(now)}
	service := NewIdentityService(repo, nil)
	db := onboardingDB(t)
	SetOnboardingStore(service, repositories.NewOnboardingStore(db))
	if _, err := service.(*identityService).SyncOnboardings(context.Background()); err != nil {
		t.Fatal(err)
	}
	repo.users = repo.users[:len(repo.users)-3] // c7, c8 deleted; c9 never linked
	time.Sleep(5 * time.Millisecond)
	if _, err := service.(*identityService).SyncOnboardings(context.Background()); err != nil {
		t.Fatal(err)
	}
	var count int64
	db.Model(&models.AgentOnboarding{}).Count(&count)
	if count != 6 {
		t.Errorf("rows after sync = %d, want 6", count)
	}
}

func TestGetUsersByIdsSkipsMissingAndForeignAccounts(t *testing.T) {
	repo := &fakeUsers{users: leaderboardUsers(time.Now())}
	service := NewIdentityService(repo, nil)
	resp, err := service.GetUsersByIds(staffContext(false), connect.NewRequest(&identityv1.GetUsersByIdsRequest{
		Ids: []string{"c1", "c3", "nobody", "c1", "", "agent-phone"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, user := range resp.GetUsers() {
		ids = append(ids, user.GetId())
	}
	if len(ids) != 2 || ids[0] != "c1" || ids[1] != "agent-phone" {
		t.Errorf("ids = %v, want [c1 agent-phone]", ids)
	}
}
