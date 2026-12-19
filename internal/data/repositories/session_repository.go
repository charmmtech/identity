package repositories

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/Nerzal/gocloak/v13"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/utils"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// A user's Keycloak sessions for the console.
//
// The mobile apps stay signed in with refresh tokens (offline_access), which Keycloak keeps as
// offline sessions. The admin API's GET /users/{id}/sessions leaves those out and has no session
// notes, so the apps' sign-ins and their device details never showed. The charmm-phone SPI
// (keycloak/charmm-phone-authenticator) serves both at
// /realms/{realm}/charmm-phone/admin/users/{id}/sessions, checking view-users/manage-users for the
// identity service's token. Where that jar isn't deployed yet (404) we fall back to the admin API:
// online sessions plus offline sessions of the app clients, without device details.

var errSPIUnavailable = errors.New("charmm-phone admin sessions endpoint not deployed")

// spiSession is one row of the SPI's session list (DeviceSessions.toJson).
type spiSession struct {
	ID         string   `json:"id"`
	DeviceID   string   `json:"deviceId"`
	DeviceName string   `json:"deviceName"`
	OS         string   `json:"os"`
	OSVersion  string   `json:"osVersion"`
	AppVersion string   `json:"appVersion"`
	IPAddress  string   `json:"ipAddress"`
	Started    int64    `json:"started"`    // seconds
	LastAccess int64    `json:"lastAccess"` // seconds
	Offline    bool     `json:"offline"`
	Clients    []string `json:"clients"`
}

var sessionHTTP = &http.Client{Timeout: 15 * time.Second}

func (repository *keycloakRepository) ListUserSessions(ctx context.Context, userID string) ([]*identityv1.Session, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("user_id is required"))
	}
	token, err := repository.loginAdmin(ctx)
	if err != nil {
		return nil, repository.internal(err)
	}

	sessions, err := repository.spiUserSessions(ctx, token, userID)
	if err == nil {
		return sessions, nil
	}
	if !errors.Is(err, errSPIUnavailable) {
		return nil, err
	}
	return repository.adminUserSessions(ctx, token, userID)
}

func (repository *keycloakRepository) RevokeUserSession(ctx context.Context, req *identityv1.RevokeUserSessionRequest) error {
	if strings.TrimSpace(req.GetUserId()) == "" || strings.TrimSpace(req.GetSessionId()) == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("user_id and session_id are required"))
	}
	token, err := repository.loginAdmin(ctx)
	if err != nil {
		return repository.internal(err)
	}

	endpoint := repository.spiURL("admin", "users", req.GetUserId(), "sessions", req.GetSessionId())
	status, body, err := repository.spiDo(ctx, http.MethodDelete, endpoint, token)
	if err != nil {
		return repository.internal(err)
	}
	switch {
	case status == http.StatusNoContent || status == http.StatusOK:
		return nil
	case status == http.StatusNotFound && isSPIError(body):
		return connect.NewError(connect.CodeNotFound, errors.New("session not found for this user"))
	case status == http.StatusForbidden:
		return connect.NewError(connect.CodePermissionDenied, errors.New("the identity service account lacks manage-users in Keycloak"))
	case status != http.StatusNotFound:
		return repository.internal(fmt.Errorf("charmm-phone sessions: HTTP %d: %s", status, truncate(body)))
	}

	// Older Keycloak image without the admin endpoints: only revoke a session that belongs to the user.
	sessions, err := repository.adminUserSessions(ctx, token, req.GetUserId())
	if err != nil {
		return err
	}
	var target *identityv1.Session
	for _, s := range sessions {
		if s.GetId() == req.GetSessionId() {
			target = s
			break
		}
	}
	if target == nil {
		return connect.NewError(connect.CodeNotFound, errors.New("session not found for this user"))
	}
	endpoint = fmt.Sprintf("%s/admin/realms/%s/sessions/%s", repository.keycloakURL(), url.PathEscape(repository.realm), url.PathEscape(target.GetId()))
	if target.GetOffline() {
		endpoint += "?isOffline=true"
	}
	status, body, err = repository.spiDo(ctx, http.MethodDelete, endpoint, token)
	if err != nil {
		return repository.internal(err)
	}
	if status >= 300 {
		return repository.internal(fmt.Errorf("revoke session: HTTP %d: %s", status, truncate(body)))
	}
	return nil
}

func (repository *keycloakRepository) spiUserSessions(ctx context.Context, token, userID string) ([]*identityv1.Session, error) {
	status, body, err := repository.spiDo(ctx, http.MethodGet, repository.spiURL("admin", "users", userID, "sessions"), token)
	if err != nil {
		return nil, repository.internal(err)
	}
	switch {
	case status == http.StatusOK:
	case status == http.StatusNotFound && isSPIError(body):
		return nil, connect.NewError(connect.CodeNotFound, errors.New("user not found"))
	case status == http.StatusNotFound:
		return nil, errSPIUnavailable
	case status == http.StatusForbidden:
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the identity service account lacks view-users in Keycloak"))
	default:
		return nil, repository.internal(fmt.Errorf("charmm-phone sessions: HTTP %d: %s", status, truncate(body)))
	}

	var payload struct {
		Sessions []spiSession `json:"sessions"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, repository.internal(fmt.Errorf("charmm-phone sessions: %w", err))
	}
	out := make([]*identityv1.Session, 0, len(payload.Sessions))
	for _, s := range payload.Sessions {
		session := &identityv1.Session{
			Id:         s.ID,
			UserId:     userID,
			IpAddress:  s.IPAddress,
			DeviceId:   s.DeviceID,
			DeviceName: s.DeviceName,
			Os:         s.OS,
			OsVersion:  s.OSVersion,
			AppVersion: s.AppVersion,
			Offline:    s.Offline,
			Clients:    map[string]string{},
		}
		for _, c := range s.Clients {
			session.Clients[c] = c
		}
		if s.Started > 0 {
			session.StartedAt = timestamppb.New(time.Unix(s.Started, 0))
		}
		if s.LastAccess > 0 {
			session.LastAccessedAt = timestamppb.New(time.Unix(s.LastAccess, 0))
		}
		out = append(out, session)
	}
	return out, nil
}

// adminUserSessions uses only the stock admin API: online sessions, plus offline sessions of the
// clients in KEYCLOAK.SESSION_CLIENTS (default "customer,partner"), newest activity first.
func (repository *keycloakRepository) adminUserSessions(ctx context.Context, token, userID string) ([]*identityv1.Session, error) {
	online, err := repository.client.GetUserSessions(ctx, token, repository.realm, userID)
	if err != nil {
		return nil, repository.internal(err)
	}
	byID := map[string]*identityv1.Session{}
	order := []string{}
	add := func(s *gocloak.UserSessionRepresentation, offline bool) {
		session := utils.SessionFromKeycloak(s)
		if session == nil || session.GetId() == "" {
			return
		}
		session.Offline = offline
		if existing, ok := byID[session.GetId()]; ok {
			for k, v := range session.GetClients() {
				if existing.Clients == nil {
					existing.Clients = map[string]string{}
				}
				existing.Clients[k] = v
			}
			return
		}
		byID[session.GetId()] = session
		order = append(order, session.GetId())
	}
	for _, s := range online {
		add(s, false)
	}

	// Offline sessions are listed per client (by its internal id). Look the app clients up by
	// clientId (needs view-clients), and also take the client ids the online sessions mention.
	clientUUIDs := map[string]bool{}
	for _, s := range online {
		if s.Clients != nil {
			for uuid := range *s.Clients {
				clientUUIDs[uuid] = true
			}
		}
	}
	for _, clientID := range sessionClients() {
		clients, err := repository.client.GetClients(ctx, token, repository.realm, gocloak.GetClientsParams{ClientID: gocloak.StringP(clientID)})
		if err == nil && len(clients) > 0 && clients[0].ID != nil {
			clientUUIDs[*clients[0].ID] = true
		}
	}
	for uuid := range clientUUIDs {
		offline, err := repository.client.GetUserOfflineSessionsForClient(ctx, token, repository.realm, userID, uuid)
		if err != nil {
			continue
		}
		for _, s := range offline {
			add(s, true)
		}
	}

	out := make([]*identityv1.Session, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	sortSessionsNewestFirst(out)
	return out, nil
}

func sortSessionsNewestFirst(sessions []*identityv1.Session) {
	last := func(s *identityv1.Session) int64 { return s.GetLastAccessedAt().GetSeconds() }
	for i := 1; i < len(sessions); i++ {
		for j := i; j > 0 && last(sessions[j]) > last(sessions[j-1]); j-- {
			sessions[j], sessions[j-1] = sessions[j-1], sessions[j]
		}
	}
}

func sessionClients() []string {
	raw := os.Getenv("KEYCLOAK.SESSION_CLIENTS")
	if strings.TrimSpace(raw) == "" {
		raw = "customer,partner"
	}
	var out []string
	for _, c := range strings.Split(raw, ",") {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func (repository *keycloakRepository) keycloakURL() string {
	return strings.TrimRight(repository.baseURL, "/")
}

func (repository *keycloakRepository) spiURL(parts ...string) string {
	escaped := make([]string, len(parts))
	for i, p := range parts {
		escaped[i] = url.PathEscape(p)
	}
	return fmt.Sprintf("%s/realms/%s/charmm-phone/%s", repository.keycloakURL(), url.PathEscape(repository.realm), strings.Join(escaped, "/"))
}

func (repository *keycloakRepository) spiDo(ctx context.Context, method, endpoint, token string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := sessionHTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, err
}

// isSPIError tells the SPI's own 404 ({"error":"not_found"}) from Keycloak's "no such path".
func isSPIError(body []byte) bool {
	var e struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(body, &e) == nil && e.Error == "not_found"
}

func truncate(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
