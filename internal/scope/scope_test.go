// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		token string
		want  Class
	}{
		// Private: every allowed range class, inner prefixes and bare hosts.
		{"10.0.0.0/8", Private},
		{"10.255.255.255/32", Private},
		{"10.1.2.3", Private},
		{"172.16.0.0/12", Private},
		{"172.31.255.0/24", Private},
		{"192.168.0.0/16", Private},
		{"192.168.1.0/24", Private},
		{"100.64.0.0/10", Private},
		{"100.127.255.255/32", Private},
		{"169.254.0.0/16", Private},
		{"127.0.0.0/8", Private},
		{"127.0.0.1", Private},
		{"fc00::/7", Private},
		{"fd12:3456::/48", Private},
		{"fe80::/10", Private},
		{"fe80::1/128", Private},
		{"::1/128", Private},
		{"::1", Private},
		{"::ffff:10.0.0.1/128", Private},
		{"::ffff:192.168.1.1", Private},
		// Public: outside every range, or a prefix wider than its range.
		{"10.0.0.0/7", Public},
		{"11.0.0.0/8", Public},
		{"172.15.255.255/32", Public},
		{"172.32.0.0/16", Public},
		{"172.16.0.0/11", Public},
		{"192.169.0.0/16", Public},
		{"192.168.0.0/15", Public},
		{"100.63.255.255/32", Public},
		{"100.128.0.0/10", Public},
		{"100.64.0.0/9", Public},
		{"169.255.0.0/16", Public},
		{"8.8.8.8", Public},
		{"192.0.2.1/32", Public},
		{"224.0.0.0/4", Public},
		{"255.255.255.255/32", Public},
		{"0.0.0.0/0", Public},
		{"::/0", Public},
		{"fec0::/10", Public},
		{"2001:db8::/32", Public},
		{"2000::/3", Public},
		{"fe00::/7", Public},
		{"::ffff:8.8.8.8/128", Public},
		{"::ffff:0:0/96", Public},
		{"::ffff:0:0/80", Public},
		// Invalid: cannot be scanned, so neither private nor refused.
		{"", Invalid},
		{"10.0.0.0/33", Invalid},
		{"not-a-cidr", Invalid},
		{"example.org", Invalid},
		{"fe80::1%en0", Invalid},
	}
	for _, tc := range cases {
		t.Run(tc.token, func(t *testing.T) {
			if _, got := Classify(tc.token); got != tc.want {
				t.Errorf("Classify(%q) = %v, want %v", tc.token, got, tc.want)
			}
		})
	}
}

func TestClassifyCanonicalPrefix(t *testing.T) {
	cases := map[string]string{
		"10.1.2.3/8":          "10.0.0.0/8",
		"10.1.2.3":            "10.1.2.3/32",
		"::ffff:10.0.0.1/128": "10.0.0.1/32",
		"::ffff:192.168.1.1":  "192.168.1.1/32",
		"::1":                 "::1/128",
	}
	for in, want := range cases {
		p, _ := Classify(in)
		if p.String() != want {
			t.Errorf("Classify(%q) prefix = %s, want %s", in, p, want)
		}
	}
}

func TestCheck(t *testing.T) {
	cases := []struct {
		name        string
		tokens      []string
		allowPublic bool
		wantErr     []string // refused entries; nil means no error
		want        Decision
	}{
		{
			name:   "all private",
			tokens: []string{"10.1.2.3/24", "192.168.1.0/24", "10.1.2.0/24"},
			want:   Decision{Authorised: []string{"10.1.2.0/24", "192.168.1.0/24"}},
		},
		{
			name:    "mixed refused whole",
			tokens:  []string{"10.0.0.0/24", "8.8.8.0/24"},
			wantErr: []string{"8.8.8.0/24"},
		},
		{
			name:        "mixed with override",
			tokens:      []string{"10.0.0.0/24", "8.8.8.0/24"},
			allowPublic: true,
			want: Decision{
				Authorised:   []string{"10.0.0.0/24", "8.8.8.0/24"},
				Public:       []string{"8.8.8.0/24"},
				OverrideUsed: true,
			},
		},
		{
			name:        "private with override flag not used",
			tokens:      []string{"10.0.0.0/24"},
			allowPublic: true,
			want:        Decision{Authorised: []string{"10.0.0.0/24"}},
		},
		{
			name:   "invalid tokens skipped",
			tokens: []string{"10.0.0.0/33", "192.168.1.0/24", "not-a-cidr"},
			want:   Decision{Authorised: []string{"192.168.1.0/24"}},
		},
		{
			name: "empty list",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Check(tc.tokens, tc.allowPublic)
			if tc.wantErr != nil {
				var re *RefusedError
				if !errors.As(err, &re) {
					t.Fatalf("Check err = %v, want *RefusedError", err)
				}
				if !reflect.DeepEqual(re.Refused, tc.wantErr) {
					t.Errorf("Refused = %v, want %v", re.Refused, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr[0]) {
					t.Errorf("error %q does not name %q", err, tc.wantErr[0])
				}
				if !reflect.DeepEqual(got, Decision{}) {
					t.Errorf("Decision on refusal = %+v, want zero", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Check err = %v, want nil", err)
			}
			if len(got.Authorised) == 0 && len(tc.want.Authorised) == 0 {
				got.Authorised, tc.want.Authorised = nil, nil
			}
			if len(got.Public) == 0 && len(tc.want.Public) == 0 {
				got.Public, tc.want.Public = nil, nil
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Decision = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestIsPrivateAndContains(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fe80::/64")}
	for _, tc := range []struct {
		addr              string
		private, contains bool
	}{
		{"10.0.0.5", true, true},
		{"::ffff:10.0.0.5", true, true},
		{"10.0.1.5", true, false},
		{"8.8.8.8", false, false},
		{"::ffff:8.8.8.8", false, false},
		{"fe80::1", true, true},
		{"fe80::1%eth0", true, false},
		{"2001:db8::1%eth0", false, false},
	} {
		a := netip.MustParseAddr(tc.addr)
		if got := IsPrivate(a); got != tc.private {
			t.Errorf("IsPrivate(%s) = %t, want %t", tc.addr, got, tc.private)
		}
		if got := Contains(prefixes, a); got != tc.contains {
			t.Errorf("Contains(%s) = %t, want %t", tc.addr, got, tc.contains)
		}
	}
	if IsPrivate(netip.Addr{}) || Contains(prefixes, netip.Addr{}) {
		t.Error("the zero address is private or contained")
	}
}
