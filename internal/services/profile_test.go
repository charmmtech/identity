package services

import (
	"testing"
	"time"

	identityv1 "github.com/charmmtech/identity/gen/charmmtech/identity/v1"
)

func attrs(kv ...string) map[string]*identityv1.AttributeValues {
	m := map[string]*identityv1.AttributeValues{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = &identityv1.AttributeValues{Values: []string{kv[i+1]}}
	}
	return m
}

func TestProfileCompletion(t *testing.T) {
	phoneOnly := &identityv1.User{Attributes: attrs(attrPhoneNumber, "+233201234567")}
	got := profileCompletion(phoneOnly)
	if got.Percent != 20 || got.NextKey != "name" {
		t.Errorf("phone-only = %d%% next %q", got.Percent, got.NextKey)
	}

	full := &identityv1.User{FirstName: "Ama", LastName: "Mensah", Email: "ama@example.com", EmailVerified: true,
		Attributes: attrs(attrPhoneNumber, "+233201234567", attrDateOfBirth, "1995-04-02", attrCountry, "GH", attrState, "AA")}
	got = profileCompletion(full)
	if got.Percent != 100 || got.NextKey != "" {
		t.Errorf("full = %d%% next %q", got.Percent, got.NextKey)
	}

	// An unverified email counts for the email item only.
	full.EmailVerified = false
	if got = profileCompletion(full); got.Percent != 90 || got.NextKey != "email_verified" {
		t.Errorf("unverified email = %d%% next %q", got.Percent, got.NextKey)
	}
}

func TestCheckDateOfBirth(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	for dob, ok := range map[string]bool{"1995-04-02": true, "2020-01-01": false, "1890-01-01": false, "02/04/1995": false} {
		if err := checkDateOfBirth(dob, now); (err == nil) != ok {
			t.Errorf("%s: err = %v", dob, err)
		}
	}
}
