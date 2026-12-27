package services

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	commonv1 "buf.build/gen/go/charmmtech/common/protocolbuffers/go/charmmtech/common/v1"
	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/data/models"
	"github.com/charmmtech/identity/internal/types"
	"github.com/charmmtech/nextools"
	"github.com/nyaruka/phonenumbers"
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
// lives on the customer's Keycloak account (onboarded_by_agent_id, onboarded_at); the agent_onboardings
// table mirrors it so the board is one query. Until that table is ready it reads every account.
// Staff only (authz).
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

	if service.onboardings != nil && service.onboardingsReady.Load() {
		return service.countedAgentLeaderboard(ctx, claims, from, to, time.Now(), limit)
	}

	// No onboarding table yet (no database, or the first sync is still running): read Keycloak.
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
	sortAgentCounts(counts)
	return counts
}

// sortAgentCounts puts the most onboardings first; ties go to whoever got there first.
func sortAgentCounts(counts []*agentCount) {
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].onboarded != counts[j].onboarded {
			return counts[i].onboarded > counts[j].onboarded
		}
		if !counts[i].last.Equal(counts[j].last) {
			return counts[i].last.Before(counts[j].last)
		}
		return counts[i].agentID < counts[j].agentID
	})
}

func rankAgentOnboardings(onboardings []agentOnboarding, from, to *time.Time, now time.Time, limit int) *identityv1.GetAgentOnboardingLeaderboardResponse {
	counts := countAgentOnboardings(onboardings, from, to)
	var previousCounts []*agentCount
	if prevFrom, ok := previousAgentPeriod(from, to, now); ok {
		previousCounts = countAgentOnboardings(onboardings, &prevFrom, from)
	}
	return agentLeaderboardResponse(counts, previousCounts, limit)
}

// previousAgentPeriod is the stretch of the same length just before from.
func previousAgentPeriod(from, to *time.Time, now time.Time) (time.Time, bool) {
	if from == nil {
		return time.Time{}, false
	}
	end := now
	if to != nil {
		end = *to
	}
	length := end.Sub(*from)
	if length <= 0 {
		return time.Time{}, false
	}
	return from.Add(-length), true
}

// agentLeaderboardResponse takes counts already sorted best first.
func agentLeaderboardResponse(counts, previousCounts []*agentCount, limit int) *identityv1.GetAgentOnboardingLeaderboardResponse {
	previous := map[string]int32{}
	for i, count := range previousCounts {
		previous[count.agentID] = int32(i + 1)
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

// countedAgentLeaderboard ranks agents from the agent_onboardings table.
func (service *identityService) countedAgentLeaderboard(ctx context.Context, claims *nextools.Claims, from, to *time.Time, now time.Time, limit int) (*identityv1.GetAgentOnboardingLeaderboardResponse, error) {
	query := types.OnboardingCountQuery{From: from, To: to}
	if claims != nil {
		query.Country, query.AgentId = strings.ToUpper(claims.Country), claims.Id
	}
	counts, err := service.loadAgentCounts(ctx, query)
	if err != nil {
		return nil, err
	}
	var previousCounts []*agentCount
	if prevFrom, ok := previousAgentPeriod(from, to, now); ok {
		prevQuery := query
		prevQuery.From, prevQuery.To = &prevFrom, from
		if previousCounts, err = service.loadAgentCounts(ctx, prevQuery); err != nil {
			return nil, err
		}
	}
	return agentLeaderboardResponse(counts, previousCounts, limit), nil
}

func (service *identityService) loadAgentCounts(ctx context.Context, query types.OnboardingCountQuery) ([]*agentCount, error) {
	rows, err := service.onboardings.CountOnboardings(ctx, query)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("failed to count onboardings: %w", err))
	}
	counts := make([]*agentCount, 0, len(rows))
	for _, row := range rows {
		count := &agentCount{agentID: row.AgentId, onboarded: row.Onboarded, verified: row.Verified}
		if row.Last != nil {
			count.last = *row.Last
		}
		counts = append(counts, count)
	}
	sortAgentCounts(counts)
	return counts, nil
}

// SetOnboardingStore gives the service the agent_onboardings table. The leaderboard keeps reading
// Keycloak until SyncOnboardings has filled it once.
func SetOnboardingStore(service types.IdentityService, store types.OnboardingStore) {
	if s, ok := service.(*identityService); ok {
		s.onboardings = store
	}
}

// RunOnboardingSync fills the agent_onboardings table from Keycloak now and then every interval,
// until ctx ends. A failed first sync is retried sooner, since Keycloak may still be starting.
func RunOnboardingSync(ctx context.Context, service types.IdentityService, interval time.Duration) {
	s, ok := service.(*identityService)
	if !ok || s.onboardings == nil {
		return
	}
	logger := slog.Default()
	for attempt := 1; ; attempt++ {
		started := time.Now()
		n, err := s.SyncOnboardings(ctx)
		wait := interval
		if err != nil {
			logger.Warn("agent onboarding sync failed", "error", err, "attempt", attempt)
			if !s.onboardingsReady.Load() {
				wait = min(time.Duration(attempt)*30*time.Second, interval)
			}
		} else {
			logger.Info("agent onboarding sync done", "onboardings", n, "took", time.Since(started).String())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// SyncOnboardings rewrites the agent_onboardings table from every Keycloak account and returns how
// many onboardings it found.
func (service *identityService) SyncOnboardings(ctx context.Context) (int, error) {
	started := time.Now().UTC()
	var linked []*identityv1.User
	places := map[string]string{} // account id -> country it belongs to
	for page := int32(0); ; page++ {
		users, err := service.repository.ListUsers(ctx, &identityv1.ListUsersRequest{Page: &commonv1.PageRequest{Page: page, Limit: userPageSize}})
		if err != nil {
			return 0, err
		}
		for _, user := range users {
			if place := accountCountry(user); place != "" {
				places[user.GetId()] = place
			}
			if userAttribute(user, onboardedByAgentAttribute) != "" {
				linked = append(linked, user)
			}
		}
		if len(users) < userPageSize {
			break
		}
	}
	rows := make([]models.AgentOnboarding, 0, len(linked))
	for _, user := range linked {
		agentID := userAttribute(user, onboardedByAgentAttribute)
		rows = append(rows, onboardingRow(user, agentID, places[agentID], started))
	}
	if err := service.onboardings.SaveOnboardings(ctx, rows); err != nil {
		return 0, err
	}
	if err := service.onboardings.DeleteOnboardingsSyncedBefore(ctx, started); err != nil {
		return 0, err
	}
	service.onboardingsReady.Store(true)
	return len(rows), nil
}

// recordOnboarding writes one customer's row as soon as an agent links them, so the board doesn't
// wait for the next sync. A failure is only logged: the next sync writes it.
func (service *identityService) recordOnboarding(ctx context.Context, user *identityv1.User, agentID, agentCountry string) {
	if service.onboardings == nil || user == nil {
		return
	}
	row := onboardingRow(user, agentID, strings.ToUpper(strings.TrimSpace(agentCountry)), time.Now().UTC())
	if err := service.onboardings.SaveOnboardings(ctx, []models.AgentOnboarding{row}); err != nil {
		slog.Default().Warn("could not record agent onboarding", "user", user.GetId(), "error", err)
	}
}

func onboardingRow(user *identityv1.User, agentID, agentCountry string, synced time.Time) models.AgentOnboarding {
	return models.AgentOnboarding{
		UserId:       user.GetId(),
		AgentId:      agentID,
		UserCountry:  strings.ToUpper(strings.TrimSpace(userAttribute(user, attrCountry))),
		AgentCountry: agentCountry,
		OnboardedAt:  parseOnboardedAt(userAttribute(user, "onboarded_at")),
		Enabled:      user.GetEnabled(),
		SyncedAt:     synced,
	}
}

// accountCountry is where canSee places an account: its saved country, else the region of its
// SMS-verified number.
func accountCountry(user *identityv1.User) string {
	if country := strings.ToUpper(strings.TrimSpace(userAttribute(user, attrCountry))); country != "" {
		return country
	}
	if !strings.EqualFold(userAttribute(user, "phoneNumberVerified"), "true") {
		return ""
	}
	for _, name := range phoneAttributes {
		forms := phoneForms(userAttribute(user, name))
		if len(forms) == 0 {
			continue
		}
		number, err := phonenumbers.Parse(forms[0], "")
		if err != nil {
			return ""
		}
		return strings.ToUpper(phonenumbers.GetRegionCodeForNumber(number))
	}
	return ""
}
