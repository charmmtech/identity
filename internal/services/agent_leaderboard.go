package services

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"time"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
)

const (
	defaultAgentLeaderboardLimit = 50
	maxAgentLeaderboardLimit     = 200
)

// agentOnboarding is one customer an agent onboarded.
type agentOnboarding struct {
	agentID  string
	at       *time.Time
	verified bool
}

// GetAgentOnboardingLeaderboard ranks agents by the customers they onboarded in a period. The link
// lives on the customer's Keycloak account (onboarded_by_agent_id, onboarded_at), so it reads every
// account once. Staff only (authz).
func (service *identityService) GetAgentOnboardingLeaderboard(ctx context.Context, in *connect.Request[identityv1.GetAgentOnboardingLeaderboardRequest]) (*identityv1.GetAgentOnboardingLeaderboardResponse, error) {
	claims, err := limitedManager(ctx)
	if err != nil {
		return nil, err
	}
	var from, to *time.Time
	if in.Msg.GetFrom() != nil {
		t := in.Msg.GetFrom().AsTime()
		from = &t
	}
	if in.Msg.GetTo() != nil {
		t := in.Msg.GetTo().AsTime()
		to = &t
	}
	limit := int(in.Msg.GetLimit())
	if limit <= 0 {
		limit = defaultAgentLeaderboardLimit
	}
	if limit > maxAgentLeaderboardLimit {
		limit = maxAgentLeaderboardLimit
	}

	onboardings := make([]agentOnboarding, 0)
	visible := map[string]bool{} // accounts the caller may see, agents among them
	for page := int32(0); ; page++ {
		users, err := service.repository.ListUsers(ctx, &identityv1.ListUsersRequest{Page: &commonv1.PageRequest{Page: page, Limit: userPageSize}})
		if err != nil {
			return nil, err
		}
		for _, user := range users {
			if canSee(claims, user) {
				visible[user.GetId()] = true
			} else if userAttribute(user, "country") != "" {
				continue
			}
			// Some customers have no country saved. A manager may not be able to open those accounts, but
			// they still count for the agent: the board only returns numbers.
			agentID := userAttribute(user, onboardedByAgentAttribute)
			if agentID == "" {
				continue
			}
			onboardings = append(onboardings, agentOnboarding{agentID: agentID, at: parseOnboardedAt(userAttribute(user, "onboarded_at")), verified: user.GetEnabled()})
		}
		if len(users) < userPageSize {
			break
		}
	}
	if claims != nil {
		onboardings = slices.DeleteFunc(onboardings, func(o agentOnboarding) bool { return !visible[o.agentID] })
	}
	return rankAgentOnboardings(onboardings, from, to, time.Now(), limit), nil
}

func parseOnboardedAt(value string) *time.Time {
	if value == "" {
		return nil
	}
	if millis, err := strconv.ParseInt(value, 10, 64); err == nil {
		t := time.UnixMilli(millis).UTC()
		return &t
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return &t
	}
	return nil
}

type agentCount struct {
	agentID   string
	onboarded int64
	verified  int64
	last      time.Time
}

// countAgentOnboardings ranks agents in [from, to): most onboardings first, ties to whoever got
// there first. Onboardings with no time only count when the period has no start.
func countAgentOnboardings(onboardings []agentOnboarding, from, to *time.Time) []*agentCount {
	byAgent := map[string]*agentCount{}
	for _, o := range onboardings {
		if o.at == nil && from != nil {
			continue
		}
		if o.at != nil && ((from != nil && o.at.Before(*from)) || (to != nil && !o.at.Before(*to))) {
			continue
		}
		count := byAgent[o.agentID]
		if count == nil {
			count = &agentCount{agentID: o.agentID}
			byAgent[o.agentID] = count
		}
		count.onboarded++
		if o.verified {
			count.verified++
		}
		if o.at != nil && o.at.After(count.last) {
			count.last = *o.at
		}
	}
	counts := make([]*agentCount, 0, len(byAgent))
	for _, count := range byAgent {
		counts = append(counts, count)
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].onboarded != counts[j].onboarded {
			return counts[i].onboarded > counts[j].onboarded
		}
		if !counts[i].last.Equal(counts[j].last) {
			return counts[i].last.Before(counts[j].last)
		}
		return counts[i].agentID < counts[j].agentID
	})
	return counts
}

func rankAgentOnboardings(onboardings []agentOnboarding, from, to *time.Time, now time.Time, limit int) *identityv1.GetAgentOnboardingLeaderboardResponse {
	counts := countAgentOnboardings(onboardings, from, to)
	previous := map[string]int32{}
	if from != nil {
		end := now
		if to != nil {
			end = *to
		}
		if length := end.Sub(*from); length > 0 {
			prevFrom := from.Add(-length)
			for i, count := range countAgentOnboardings(onboardings, &prevFrom, from) {
				previous[count.agentID] = int32(i + 1)
			}
		}
	}
	response := &identityv1.GetAgentOnboardingLeaderboardResponse{Agents: int64(len(counts))}
	for i, count := range counts {
		response.TotalOnboarded += count.onboarded
		if i >= limit {
			continue
		}
		response.Entries = append(response.Entries, &identityv1.AgentOnboardingEntry{
			AgentId: count.agentID, Rank: int32(i + 1), PreviousRank: previous[count.agentID],
			Onboarded: count.onboarded, Verified: count.verified,
		})
	}
	return response
}
