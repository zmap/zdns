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

package zdns

import (
	"net"
	"sync"
	"testing"

	"golang.org/x/time/rate"
)

// Concurrent first uses of a nameserver must share a single limiter:
// with burst 1 and a negligible rate, exactly one reservation is
// immediate and the rest are delayed.
func TestRateLimiterConcurrentFirstUseSharesLimiter(t *testing.T) {
	limiter := NewNameServerRateLimiter(rate.Limit(0.001), rate.Limit(0.001))
	ns := NameServer{IP: net.ParseIP("192.0.2.1"), Port: 53, DomainName: "ns1.example.com"}

	const workers = 64
	start := make(chan struct{})
	delays := make(chan [2]bool, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ipRes, nameRes, err := limiter.getReservations(ns)
			if err != nil {
				t.Error(err)
				return
			}
			delays <- [2]bool{ipRes.Delay() == 0, nameRes.Delay() == 0}
		}()
	}
	close(start)
	wg.Wait()
	close(delays)

	immediateIP, immediateName := 0, 0
	for d := range delays {
		if d[0] {
			immediateIP++
		}
		if d[1] {
			immediateName++
		}
	}
	if immediateIP != 1 || immediateName != 1 {
		t.Errorf("immediate reservations: per-IP %d, per-name %d; want 1 each", immediateIP, immediateName)
	}
}

// DNS names are case-insensitive and may carry a trailing dot, so
// spellings of the same nameserver must share the per-name limiter.
func TestRateLimiterDomainNameSpellingsShareLimiter(t *testing.T) {
	limiter := NewNameServerRateLimiter(rate.Inf, rate.Limit(0.001))
	first := NameServer{IP: net.ParseIP("192.0.2.1"), Port: 53, DomainName: "ns1.example.com"}
	second := NameServer{IP: net.ParseIP("192.0.2.2"), Port: 53, DomainName: "NS1.Example.COM."}

	_, firstRes, err := limiter.getReservations(first)
	if err != nil {
		t.Fatal(err)
	}
	if firstRes.Delay() != 0 {
		t.Fatalf("first reservation delayed by %v, want immediate", firstRes.Delay())
	}
	_, secondRes, err := limiter.getReservations(second)
	if err != nil {
		t.Fatal(err)
	}
	if secondRes.Delay() == 0 {
		t.Error("second spelling got a fresh limiter, want a delayed reservation")
	}
}
