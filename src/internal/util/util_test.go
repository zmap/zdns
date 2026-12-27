/*
 * ZDNS Copyright 2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

package util

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsStringValidDomainName(t *testing.T) {
	tests := []struct {
		domain   string
		expected bool
	}{
		// Valid domain names
		{"example.com", true},
		{"sub-domain.example.com", true},
		{"example.co.uk", true},
		{"a.com", true},
		{"0-0.com", true},
		{"example-domain.com", true},
		{"EXAMPLE.COM", true},
		{"subdomain.example.com", true},
		{"subdomain1.subdomain0.zdns-testing.com", true},
		{"subdomain4.subdomain3.subdomain2.subdomain1.zdns-testing.com", true},
		{"example.xn--p1ai", true},      // Punycode TLD (.рф)
		{"xn--e1afmkfd.xn--p1ai", true}, // Punycode label and TLD
		{"example.com.", true},          // Fully-qualified name with trailing dot
		{"example.xn--p1ai.", true},     // Punycode TLD with trailing dot

		// Invalid domain names
		{"example", false},      // No TLD
		{"ex@mple.com", false},  // Invalid character
		{".example.com", false}, // Starts with dot
		{"-example.com", false}, // Starts with hyphen
		{"example-.com", false}, // Ends with hyphen
		{"example..com", false}, // Consecutive dots
		{"example.com-", false}, // Ends with hyphen
		{"example..", false},    // Ends with dot
		{"", false},             // Empty string
		{"exa mple.com", false}, // Contains space
		{"example.123", false},  // TLD with digits only
		{"example.com/", false}, // Contains slash
		{"example-.com", false}, // Hyphen at end of label
		{"-example.com", false}, // Hyphen at start of label
		{"example..com", false}, // Double dot
		{"example.c", false},    // Single letter TLD
		{"example.helloThisTLDIsOverThe63CharacterLimithelloThisTLDIsOverThe63Char", false}, // TLD too long, max 63 chars
		{"exa$mple.com", false},                       // Invalid character
		{"example.xn--", false},                       // Empty punycode TLD
		{"example.1com", false},                       // TLD starting with a digit
		{"example." + strings.Repeat("a", 64), false}, // TLD over 63 chars
		// Each label is within 63 chars, but the whole name exceeds 253.
		{strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
			strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + ".com", false},
		{"a-very-long-domain-name-that-exceeds-the-maximum-length-of-253-characters-because-it-is-designed-to-" +
			"test-the-upper-boundary-conditions-of-domain-name-validation-functionality-in-golang." +
			"example.com", false}, // Domain too long, max domain name length is 253 characters
	}

	for _, test := range tests {
		t.Run(test.domain, func(t *testing.T) {
			result := IsStringValidDomainName(test.domain)
			if test.expected {
				require.True(t, result, "For domain %s, expected domain to be valid but got invalid", test.domain)
			} else {
				require.False(t, result, "For domain %s, expected domain to be invalid but got valid", test.domain)
			}
		})
	}
}

func TestSplitHostPort(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		ip, port, err := SplitHostPort("1.1.1.1:5353")
		require.NoError(t, err)
		require.Equal(t, "1.1.1.1", ip.String())
		require.Equal(t, 5353, port)
	})
	t.Run("valid IPv6", func(t *testing.T) {
		ip, port, err := SplitHostPort("[2606:4700:4700::1111]:65535")
		require.NoError(t, err)
		require.Equal(t, "2606:4700:4700::1111", ip.String())
		require.Equal(t, 65535, port)
	})
	for _, in := range []string{"one.one.one.one:53", "1.1.1.556:53"} {
		t.Run("host is not an IP: "+in, func(t *testing.T) {
			ip, _, err := SplitHostPort(in)
			require.Error(t, err)
			require.Nil(t, ip)
		})
	}
	for _, in := range []string{"1.1.1.1:65536", "1.1.1.1:70000", "1.1.1.1:-1", "1.1.1.1:abc", "1.1.1.1:"} {
		t.Run("invalid port: "+in, func(t *testing.T) {
			_, _, err := SplitHostPort(in)
			require.Error(t, err)
		})
	}
}
