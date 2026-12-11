package models

import (
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// UserReference gives a Keycloak user a human-friendly, sequential reference code
// (for example USR-000123 or AGT-000007). Users live in Keycloak, which has no
// counters, so the identity service keeps the codes in its own table.
type UserReference struct {
	UserId    string `gorm:"primaryKey;size:64"`
	Reference string `gorm:"size:32;uniqueIndex;not null"`
	Prefix    string `gorm:"size:8;index;not null"`
	CreatedAt time.Time
}

// Reference prefixes, chosen from the user's realm roles when the code is assigned.
const (
	PrefixAgent    = "AGT" // Agent
	PrefixCustomer = "USR" // User (customers)
	PrefixPartner  = "PTN" // Supplier or Influencer login accounts
	PrefixStaff    = "STF" // Campaign Manager, Country Manager, Root
)

// AllReferencePrefixes lists every prefix a sequence is created for.
var AllReferencePrefixes = []string{PrefixAgent, PrefixCustomer, PrefixPartner, PrefixStaff}

// ReferencePrefixForRoles picks a user's prefix from their effective realm roles.
// It returns "" while the user has none of the known roles yet (for example a
// staff account created a moment before its roles are granted), so the code is
// assigned later, once the account's kind is known.
func ReferencePrefixForRoles(roles []string) string {
	has := map[string]bool{}
	for _, r := range roles {
		has[r] = true
	}
	switch {
	case has["Agent"]:
		return PrefixAgent
	case has["User"]:
		return PrefixCustomer
	case has["Supplier"], has["Influencer"]:
		return PrefixPartner
	case has["Campaign Manager"], has["Country Manager"], has["Root"]:
		return PrefixStaff
	}
	return ""
}

// ReferenceSequence is the Postgres sequence that numbers one prefix.
func ReferenceSequence(prefix string) string {
	return fmt.Sprintf("user_%s_reference_seq", toLowerASCII(prefix))
}

// FormatReference renders a code: prefix, dash, number zero-padded to 6 digits.
func FormatReference(prefix string, n int64) string {
	return fmt.Sprintf("%s-%06d", prefix, n)
}

// ParseReferenceNumber returns the number part of a code with the given prefix.
func ParseReferenceNumber(prefix, reference string) (int64, bool) {
	m := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `-([0-9]+)$`).FindStringSubmatch(reference)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	return n, err == nil
}

func toLowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
