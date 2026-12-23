package services

import (
	"testing"
	"time"
)

func TestRankAgentOnboardings(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	at := func(days int) *time.Time { v := now.AddDate(0, 0, -days); return &v }
	onboardings := []agentOnboarding{
		{agentID: "a", at: at(1), verified: true}, {agentID: "a", at: at(2), verified: false},
		{agentID: "b", at: at(3), verified: true}, {agentID: "b", at: at(5), verified: true}, {agentID: "b", at: at(6), verified: true},
		{agentID: "c", at: at(10), verified: true}, // previous week only
		{agentID: "a", at: at(9)}, {agentID: "a", at: at(12)},
		{agentID: "d", at: nil, verified: true}, // no time: all time only
	}
	from := now.AddDate(0, 0, -7)
	week := rankAgentOnboardings(onboardings, &from, nil, now, 10)
	if week.GetTotalOnboarded() != 5 || week.GetAgents() != 2 {
		t.Fatalf("week = %v", week)
	}
	first, second := week.GetEntries()[0], week.GetEntries()[1]
	if first.GetAgentId() != "b" || first.GetOnboarded() != 3 || first.GetPreviousRank() != 0 {
		t.Fatalf("first = %v", first)
	}
	if second.GetAgentId() != "a" || second.GetVerified() != 1 || second.GetPreviousRank() != 1 {
		t.Fatalf("second = %v", second)
	}
	all := rankAgentOnboardings(onboardings, nil, nil, now, 1)
	if all.GetTotalOnboarded() != 9 || len(all.GetEntries()) != 1 || all.GetEntries()[0].GetAgentId() != "a" || all.GetAgents() != 4 {
		t.Fatalf("all = %v", all)
	}
}
