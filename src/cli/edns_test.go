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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zmap/dns"

	"github.com/zmap/zdns/v2/src/zdns"
)

// TestExtendedDNSError checks that an Extended DNS Error (RFC 8914) in a response reaches the JSON output. It uses a
// local server since public resolvers don't include an EDE in every SERVFAIL response.
func TestExtendedDNSError(t *testing.T) {
	const extraText = "No DNSKEY matches DS RRs of dnssec-failed.org"
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeServerFailure)
		resp.RecursionAvailable = true
		resp.SetEdns0(1232, false)
		opt := resp.IsEdns0()
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeDNSKEYMissing, ExtraText: extraText})
		assert.NoError(t, w.WriteMsg(resp))
	})
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: conn, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	go func() { assert.NoError(t, server.ActivateAndServe()) }()
	<-ready
	t.Cleanup(func() { require.NoError(t, server.Shutdown()) })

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
	require.JSONEq(t, `[{"info_code": 9, "error_text": "DNSKEY Missing", "extra_text": "`+extraText+`"}]`,
		string(res.Data.Additionals[0].EDE))
}
