/*
* ZDNS Copyright 2026 Regents of the University of Michigan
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
package cli

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zmap/dns"

	"github.com/zmap/zdns/v2/src/zdns"
)

// edeResponse is a response from Google Public DNS to an A query for dnssec-failed.org, captured 2026-12-22 from
// https://dns.google/dns-query. The query ID is 0.
const edeResponse = "\x00\x00\x81\x82\x00\x01\x00\x00\x00\x00\x00\x01" + // header: SERVFAIL, 1 question, 1 additional
	"\x0ddnssec-failed\x03org\x00\x00\x01\x00\x01" + // question: dnssec-failed.org IN A
	"\x00\x00\x29\x02\x00\x00\x00\x00\x00\x00\x33" + // OPT record: UDP size 512, 51 bytes of options
	"\x00\x0f\x00\x2f\x00\x09" + // option 15 (EDE), 47 bytes, info code 9 (DNSKEY Missing)
	"No DNSKEY matches DS RRs of dnssec-failed.org"

// TestExtendedDNSError checks that an Extended DNS Error (RFC 8914) in a response reaches the JSON output. It replays
// a captured response since public resolvers don't include an EDE in every SERVFAIL response. Replaying raw bytes also
// means the response isn't encoded by the same DNS library that ZDNS decodes it with.
func TestExtendedDNSError(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	go func() {
		query := make([]byte, 512)
		for {
			n, addr, readErr := conn.ReadFrom(query)
			if readErr != nil {
				return // the test closed the connection
			}
			if n < 2 {
				continue
			}
			resp := []byte(edeResponse)
			copy(resp, query[:2]) // the response must have the query's ID
			_, _ = conn.WriteTo(resp, addr)
		}
	}()

	nses, err := convertNameServerStringToNameServer(conn.LocalAddr().String(), zdns.IPv4Only, false, false)
	require.NoError(t, err)
	rc := zdns.NewResolverConfig()
	rc.IPVersionMode = zdns.IPv4Only
	rc.TransportMode = zdns.UDPOnly
	rc.NetworkTimeout = time.Second
	rc.Timeout = 2 * time.Second
	rc.Retries = 0
	rc.LocalAddrsV4 = []net.IP{net.ParseIP("127.0.0.1")}
	rc.RootNameServersV4, rc.ExternalNameServersV4 = nses, nses
	resolver, err := zdns.InitResolver(rc)
	require.NoError(t, err)
	t.Cleanup(resolver.Close)

	gc := &CLIConf{
		InputOutputOptions: InputOutputOptions{QuietStatusUpdates: true},
		OutputGroups:       []string{"normal"},
		TimeFormat:         time.RFC3339,
		Class:              dns.ClassINET,
		ActiveModules:      map[string]LookupModule{"A": &BasicLookupModule{DNSType: dns.TypeA, DNSClass: dns.ClassINET}},
	}
	metadata := &routineMetadata{Status: make(map[zdns.Status]int)}
	output := make(chan string, 1)
	handleWorkerInput(context.Background(), gc, rc, "dnssec-failed.org", resolver, metadata, output, nil)

	var result struct {
		Results map[string]struct {
			Status string `json:"status"`
			Data   struct {
				Additionals []struct {
					EDE json.RawMessage `json:"ede"`
				} `json:"additionals"`
			} `json:"data"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal([]byte(<-output), &result))
	res := result.Results["A"]
	require.Equal(t, "SERVFAIL", res.Status)
	require.Len(t, res.Data.Additionals, 1)
	require.JSONEq(t,
		`[{"info_code": 9, "error_text": "DNSKEY Missing", "extra_text": "No DNSKEY matches DS RRs of dnssec-failed.org"}]`,
		string(res.Data.Additionals[0].EDE))
}
