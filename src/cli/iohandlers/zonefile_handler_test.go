/*
 * ZDNS Copyright 2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */
package iohandlers

import (
	"reflect"
	"testing"
)

func TestParseZoneLine(t *testing.T) {
	h := NewZoneFileInputHandler("", true)
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"example.com. 3600 IN NS ns1.example.com.", []string{"example.com", "ns1.example.com"}},
		// TTLs may carry unit suffixes in master files (e.g. 1h, 1d12h).
		{"example.com. 1h IN NS ns1.example.com.", []string{"example.com", "ns1.example.com"}},
		{"example.com. IN 1d12h MX 10 mail.example.com.", []string{"example.com", "mail.example.com"}},
		// Non-IN classes must be skipped like IN.
		{"example.com. 3600 CH NS ns1.example.com.", []string{"example.com", "ns1.example.com"}},
		// A leading blank means the owner name is omitted (same as the
		// previous record); the TTL/class/type must not be queried as a name.
		{" 3600 IN MX 10 mail.example.com.", []string{"mail.example.com"}},
		{" IN NS ns1.example.com.", []string{"ns1.example.com"}},
		{" NS ns1.example.com.", []string{"ns1.example.com"}},
		// An indented record may still include its owner name.
		{"  example.com. 3600 IN NS ns1.example.com.", []string{"example.com", "ns1.example.com"}},
		{"\texample.com. NS ns1.example.com.", []string{"example.com", "ns1.example.com"}},
		// Continuation lines of a multi-line record are not records.
		{"    2024010101 ; serial", []string{}},
		{"    ns1.example.com. admin.example.com. (", []string{}},
		// Directives are not records.
		{"$TTL 3600", nil},
		{"$ORIGIN example.com.", nil},
	} {
		if got := h.parseZoneLine(tc.line); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseZoneLine(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}
