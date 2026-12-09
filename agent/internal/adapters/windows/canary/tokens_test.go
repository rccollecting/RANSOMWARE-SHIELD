package canary

import (
	"reflect"
	"testing"

	"ransomware-shield/contracts/policyguard"
)

func TestExpandTokenMapsEachPolicyTokenToHostPaths(t *testing.T) {
	h := HostInfo{
		Profiles:   []string{`C:\Users\ana`, `C:\Users\bob`},
		Public:     `C:\Users\Public`,
		FixedRoots: []string{`D:\`, `E:\`},
		Shares:     []string{`D:\Data`},
	}
	cases := []struct {
		token string
		want  []Location
	}{
		{"{USER_DOCUMENTS}", []Location{
			{Token: "{USER_DOCUMENTS}", Path: `C:\Users\ana\Documents`, ProfileRoot: `C:\Users\ana`},
			{Token: "{USER_DOCUMENTS}", Path: `C:\Users\bob\Documents`, ProfileRoot: `C:\Users\bob`}}},
		{"{USER_DESKTOP}", []Location{
			{Token: "{USER_DESKTOP}", Path: `C:\Users\ana\Desktop`, ProfileRoot: `C:\Users\ana`},
			{Token: "{USER_DESKTOP}", Path: `C:\Users\bob\Desktop`, ProfileRoot: `C:\Users\bob`}}},
		{"{USER_PICTURES}", []Location{
			{Token: "{USER_PICTURES}", Path: `C:\Users\ana\Pictures`, ProfileRoot: `C:\Users\ana`},
			{Token: "{USER_PICTURES}", Path: `C:\Users\bob\Pictures`, ProfileRoot: `C:\Users\bob`}}},
		{"{PUBLIC_DOCUMENTS}", []Location{{Token: "{PUBLIC_DOCUMENTS}", Path: `C:\Users\Public\Documents`}}},
		{"{FIXED_DRIVE_ROOTS}", []Location{{Token: "{FIXED_DRIVE_ROOTS}", Path: `D:\`}, {Token: "{FIXED_DRIVE_ROOTS}", Path: `E:\`}}},
		{"{SMB_SHARES}", []Location{{Token: "{SMB_SHARES}", Path: `D:\Data`}}},
		{"{UNKNOWN}", nil},
	}
	for _, tc := range cases {
		if got := h.Expand(tc.token); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v want %+v", tc.token, got, tc.want)
		}
	}
}

func TestEveryPolicyTokenIsHandled(t *testing.T) {
	h := HostInfo{Profiles: []string{`C:\Users\a`}, Public: `C:\Users\Public`, FixedRoots: []string{`D:\`}, Shares: []string{`D:\S`}}
	for _, tok := range policyguard.CanaryTokens() {
		if len(h.Expand(tok)) == 0 {
			t.Errorf("token %s resolves to nothing even with a full host", tok)
		}
	}
}

func TestParseSharePath(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
		ok   bool
	}{
		{"plain disk share", []string{"CSCFlags=0", "Path=D:\\Data", "Type=0", "Permissions=0"}, `D:\Data`, true},
		{"admin share type", []string{"Path=C:\\Windows", "Type=2147483648"}, "", false},
		{"printer share", []string{"Path=C:\\spool", "Type=1"}, "", false},
		{"no path", []string{"Type=0"}, "", false},
	}
	for _, tc := range cases {
		got, ok := parseSharePath(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q,%v want %q,%v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}
