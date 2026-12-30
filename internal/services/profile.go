package services

import (
	"context"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
	"github.com/charmmtech/identity/internal/types"
	"github.com/charmmtech/nextools"
)

// Keycloak user attributes the profile reads. phoneNumber is written by the phone sign-in SPI;
// country and state are mapped into tokens by the realm's country/state scopes.
const (
	attrPhoneNumber = "phoneNumber"
	attrDateOfBirth = "dateOfBirth"
	attrCountry     = "country"
	attrState       = "state"
)

var profileContext = nextools.NewContextHelperBuilder().Build()

// callerID is the signed-in user's Keycloak id (the token subject).
func callerID(ctx context.Context) (id string, err error) {
	defer func() {
		if recover() != nil { // nextools panics when no claims are set
			id, err = "", connect.NewError(connect.CodeUnauthenticated, errors.New("missing user claims"))
		}
	}()
	claims := profileContext.GetUserClaims(ctx)
	if claims == nil || claims.Id == "" || claims.IsClientToken() {
		return "", connect.NewError(connect.CodeUnauthenticated, errors.New("sign in as a user to see your profile"))
	}
	return claims.Id, nil
}

func (service *identityService) GetMyProfile(ctx context.Context, _ *connect.Request[identityv1.GetMyProfileRequest]) (*identityv1.GetMyProfileResponse, error) {
	id, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	user, err := service.repository.GetUser(ctx, id)
	if err != nil {
		return nil, err
	}
	return profileResponse(user), nil
}

func (service *identityService) UpdateMyProfile(ctx context.Context, req *connect.Request[identityv1.UpdateMyProfileRequest]) (*identityv1.UpdateMyProfileResponse, error) {
	id, err := callerID(ctx)
	if err != nil {
		return nil, err
	}

	change := types.ProfileChange{Attributes: map[string]string{}}
	if req.Msg.FirstName != nil {
		if err := checkName(req.Msg.GetFirstName()); err != nil {
			return nil, err
		}
		change.FirstName = req.Msg.FirstName
	}
	if req.Msg.LastName != nil {
		if err := checkName(req.Msg.GetLastName()); err != nil {
			return nil, err
		}
		change.LastName = req.Msg.LastName
	}
	// req.Msg.Email is ignored: only staff accounts use email, and staff emails are managed in the
	// console. Older app versions still send the field.
	if req.Msg.DateOfBirth != nil {
		dob := strings.TrimSpace(req.Msg.GetDateOfBirth())
		if dob != "" {
			if err := checkDateOfBirth(dob, time.Now()); err != nil {
				return nil, err
			}
		}
		change.Attributes[attrDateOfBirth] = dob
	}

	user, err := service.repository.UpdateOwnProfile(ctx, id, change)
	if err != nil {
		return nil, err
	}
	return &identityv1.UpdateMyProfileResponse{Profile: profileResponse(user)}, nil
}

func (service *identityService) GetMyProfileCompletion(ctx context.Context, _ *connect.Request[identityv1.GetMyProfileCompletionRequest]) (*identityv1.GetMyProfileCompletionResponse, error) {
	id, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	user, err := service.repository.GetUser(ctx, id)
	if err != nil {
		return nil, err
	}
	return profileCompletion(user), nil
}

func checkName(name string) error {
	if len([]rune(strings.TrimSpace(name))) > 60 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("names can be at most 60 characters"))
	}
	return nil
}

// checkDateOfBirth accepts YYYY-MM-DD for someone between 13 and 120 years old.
func checkDateOfBirth(dob string, now time.Time) error {
	born, err := time.Parse(time.DateOnly, dob)
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("date of birth must be YYYY-MM-DD"))
	}
	if born.After(now.AddDate(-13, 0, 0)) || born.Before(now.AddDate(-120, 0, 0)) {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("enter your real date of birth"))
	}
	return nil
}

func attribute(user *identityv1.User, key string) string {
	if values := user.GetAttributes()[key].GetValues(); len(values) > 0 {
		return strings.TrimSpace(values[0])
	}
	return ""
}

func profileResponse(user *identityv1.User) *identityv1.GetMyProfileResponse {
	return &identityv1.GetMyProfileResponse{
		User:        user,
		PhoneNumber: attribute(user, attrPhoneNumber),
		DateOfBirth: attribute(user, attrDateOfBirth),
		Country:     attribute(user, attrCountry),
		State:       attribute(user, attrState),
	}
}

// profileCompletion scores the profile. Weights add up to 100.
func profileCompletion(user *identityv1.User) *identityv1.GetMyProfileCompletionResponse {
	items := []*identityv1.ProfileCompletionItem{
		{Key: "phone", Label: "Verified phone number", Hint: "Sign in with your phone number", Weight: 25,
			Done: attribute(user, attrPhoneNumber) != ""},
		{Key: "name", Label: "Full name", Hint: "Add your first and last name", Weight: 30,
			Done: strings.TrimSpace(user.GetFirstName()) != "" && strings.TrimSpace(user.GetLastName()) != ""},
		{Key: "date_of_birth", Label: "Date of birth", Hint: "Add your date of birth", Weight: 20,
			Done: attribute(user, attrDateOfBirth) != ""},
		{Key: "location", Label: "Location", Hint: "Set your country and state", Weight: 25,
			Done: attribute(user, attrCountry) != "" && attribute(user, attrState) != ""},
	}

	response := &identityv1.GetMyProfileCompletionResponse{Items: items}
	for _, item := range items {
		if item.Done {
			response.Percent += item.Weight
		} else if response.NextKey == "" {
			response.NextKey = item.Key
		}
	}
	return response
}
