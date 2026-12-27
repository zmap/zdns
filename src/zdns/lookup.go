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
package zdns

import (
	"context"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/zmap/dns"
	"github.com/zmap/zcrypto/tls"
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zgrab2/lib/http"
	"github.com/zmap/zgrab2/lib/output"

	"github.com/zmap/zdns/v2/src/internal/util"
)

var ErrorContextExpired = errors.New("context expired")

func GetDNSServers(path string) (ipv4, ipv6 []string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("error opening DNS config file (%s): %w", path, err)
	}
	defer func(file *os.File) {
		err := file.Close()
		if err != nil {
			log.Errorf("error closing DNS config file (%s): %s", path, err)
		}
	}(file)
	return getDNSServersFromReader(file)
}

// getDNSServersFromReader returns a list of IPv4, IPv6 DNS servers from an io.Reader, or an error if one occurs
func getDNSServersFromReader(resolvReader io.Reader) (ipv4, ipv6 []string, err error) {
	c, err := dns.ClientConfigFromReader(resolvReader)
	if err != nil {
		return []string{}, []string{}, fmt.Errorf("error parsing DNS config file: %v", err)
	}
	servers := make([]string, 0, len(c.Servers))
	ipv4 = make([]string, 0, len(servers))
	ipv6 = make([]string, 0, len(servers))
	for _, s := range c.Servers {
		// We don't support specifying link-local IPv6 addresses with %interface or domain names with #domain
		// See https://man7.org/linux/man-pages/man1/resolvectl.1.html
		if strings.Contains(s, "%") {
			return []string{}, []string{}, fmt.Errorf("could not parse IP address (%s) from config. We do not support specifying link-local IPv6 addresses or per-interface nameservers", s)
		}
		if strings.Contains(s, "#") {
			return []string{}, []string{}, fmt.Errorf("could not parse IP address (%s) from config. We do not support specifying domain names for nameservers", s)
		}
		// We need to check if there is a port specified, and add the default if not
		ipStr, _, err := net.SplitHostPort(s)
		if err == nil {
			// port specified, determine IP type
			ip := net.ParseIP(ipStr)
			if ip != nil && ip.To4() != nil {
				ipv4 = append(ipv4, s)
			} else if ip != nil {
				ipv6 = append(ipv6, s)
			}
			continue
		}
		// no port specified, check if s is an IP
		ip := net.ParseIP(s)
		if ip == nil {
			return []string{}, []string{}, fmt.Errorf("could not parse IP address (%s) from config", s)
		} else if ip.To4() != nil {
			// IPv4, use default port
			ipv4 = append(ipv4, strings.Join([]string{s, c.Port}, ":"))
		} else {
			// IPv6, use default port
			s = "[" + s + "]"
			ipv6 = append(ipv6, strings.Join([]string{s, c.Port}, ":"))
		}
	}
	return ipv4, ipv6, nil
}

// Lookup client interface for help in mocking
type Lookuper interface {
	DoDstServersLookup(ctx context.Context, r *Resolver, q Question, nameServer []NameServer, isIterative bool) (*SingleQueryResult, Trace, Status, error)
}

type LookupClient struct{}

// DoDstServersLookup performs a DNS lookup for a given question against a list of interchangeable nameservers
func (lc LookupClient) DoDstServersLookup(ctx context.Context, r *Resolver, q Question, nameServers []NameServer, isIterative bool) (*SingleQueryResult, Trace, Status, error) {
	return r.doDstServersLookup(ctx, q, nameServers, isIterative)
}

func (r *Resolver) doDstServersLookup(ctx context.Context, q Question, nameServers []NameServer, isIterative bool) (*SingleQueryResult, Trace, Status, error) {
	if util.HasCtxExpired(ctx) {
		return nil, nil, StatusTimeout, ErrorContextExpired
	}
	var err error
	// nameserver is required
	if len(nameServers) == 0 {
		return nil, nil, StatusIllegalInput, errors.New("no nameserver specified")
	}

	if q.Type == dns.TypePTR {
		var qname string
		qname, err = dns.ReverseAddr(q.Name)
		// might be an actual DNS name instead of an IP address
		// if that looks likely, use it as is
		if err != nil && !util.IsStringValidDomainName(q.Name) {
			return nil, nil, StatusIllegalInput, err
		} else if len(qname) > 0 && qname[len(qname)-1] == '.' {
			// remove trailing "." added by dns.ReverseAddr
			q.Name = qname[:len(qname)-1]
		}
	}
	if r.shouldValidateDNSSEC {
		r.validator = makeDNSSECValidator(r, ctx, isIterative)
	}
	r.retriesRemaining = r.retries

	questionWithMeta := QuestionWithMetadata{
		Q:                q,
		RetriesRemaining: &r.retriesRemaining,
	}

	if r.followCNAMEs {
		return r.followingLookup(ctx, &questionWithMeta, nameServers, isIterative)
	}

	var trace Trace
	res, trace, status, err := r.lookup(ctx, &questionWithMeta, nameServers, isIterative, trace)
	if err != nil {
		return res, nil, status, fmt.Errorf("could not perform retrying lookup for name %v: %w", q.Name, err)
	}

	return res, trace, status, err
}

// lookup performs a DNS lookup for a given question against a slice of interchangeable nameservers, taking care of iterative and external lookups
func (r *Resolver) lookup(ctx context.Context, qWithMeta *QuestionWithMetadata, nameServers []NameServer, isIterative bool, trace Trace) (*SingleQueryResult, Trace, Status, error) {
	var res *SingleQueryResult
	var isCached IsCached
	var status Status
	var err error
	if util.HasCtxExpired(ctx) {
		return res, trace, StatusTimeout, nil
	}
	if isIterative {
		r.verboseLog(1, "MIEKG-IN: following iterative lookup for ", qWithMeta.Q.Name, " (", qWithMeta.Q.Type, ")")
		res, trace, status, err = r.iterativeLookup(ctx, qWithMeta, nameServers, 1, ".", trace)
		r.verboseLog(1, "MIEKG-OUT: following iterative lookup for ", qWithMeta.Q.Name, " (", qWithMeta.Q.Type, "): status: ", status, " , err: ", err)
	} else {
		tries := 0
		// external lookup
		r.verboseLog(1, "MIEKG-IN: following external lookup for ", qWithMeta.Q.Name, " (", qWithMeta.Q.Type, ")")
		res, isCached, status, trace, err = r.cyclingLookup(ctx, qWithMeta, nameServers, qWithMeta.Q.Name, 1, true, trace)
		r.verboseLog(1, "MIEKG-OUT: following external lookup for ", qWithMeta.Q.Name, " (", qWithMeta.Q.Type, ") with ", tries, " attempts: status: ", status, " , err: ", err)
		var t TraceStep
		// TODO check for null res
		if res != nil {
			t.Result = *res
			t.NameServer = res.Resolver
		} else {
			t.Result = SingleQueryResult{}
		}
		t.DNSType = qWithMeta.Q.Type
		t.DNSClass = qWithMeta.Q.Class
		t.Name = qWithMeta.Q.Name
		t.Layer = qWithMeta.Q.Name
		t.Depth = 1
		t.Cached = isCached
		t.Try = tries
		trace = append(trace, t)
	}
	return res, trace, status, err
}

// followingLoopup follows CNAMEs and DNAMEs in a DNS lookup for either an iterative or external lookup
// A lookup of a name has a certain number of retries where it will re-attempt with another nameserver if one times out.
// Those retries are per-name, so all subsequent iterative lookups for that name can use the single pool of retries.
// If an error occurs during the lookup, the last good result/status is returned along with the error and a full trace
// If an error occurs on the first lookup, the bad result/status is returned along with the error and a full trace
func (r *Resolver) followingLookup(ctx context.Context, qWithMeta *QuestionWithMetadata, nameServers []NameServer, isIterative bool) (*SingleQueryResult, Trace, Status, error) {
	var res *SingleQueryResult
	var trace Trace
	var status Status

	candidateSet := make(map[string][]Answer)
	cnameSet := make(map[string][]Answer)
	garbage := make(map[string][]Answer)
	allAnswerSet := make([]any, 0)
	dnameSet := make(map[string][]Answer)

	originalName := qWithMeta.Q.Name // in case this is a CNAME, this keeps track of the original name while we change the question
	currName := qWithMeta.Q.Name     // this is the current name we are looking up
	r.verboseLog(0, "MIEKG-IN: starting a C/DNAME following lookup for ", originalName, " (", qWithMeta.Q.Type, ")")
	for i := 0; i < r.maxDepth; i++ {
		if util.HasCtxExpired(ctx) {
			return nil, trace, StatusTimeout, nil
		}
		qWithMeta.Q.Name = currName // update the question with the current name, this allows following CNAMEs
		iterRes, newTrace, iterStatus, lookupErr := r.lookup(ctx, qWithMeta, nameServers, isIterative, trace)
		trace = newTrace
		if iterStatus != StatusNoError || lookupErr != nil {
			if i == 0 {
				// only have 1 result to return
				return iterRes, trace, iterStatus, lookupErr
			}
			// return the last good result/status if we're traversing CNAMEs
			return res, trace, status, errors.Wrapf(lookupErr, "iterative lookup failed for name %v at depth %d", qWithMeta.Q.Name, i)
		}
		// update the result with the latest iteration since there's no error
		// We'll return the latest good result if we're traversing CNAMEs
		res = iterRes
		status = iterStatus

		if qWithMeta.Q.Type == dns.TypeMX {
			// MX records have a special lookup format, so we won't attempt to follow CNAMES here
			return res, trace, status, nil
		}

		// populateResults will parse the Answers and update the candidateSet, cnameSet, and garbage caching maps
		populateResults(res.Answers, qWithMeta.Q.Type, candidateSet, cnameSet, dnameSet, garbage)
		allAnswerSet = append(allAnswerSet, res.Answers...)

		if isLookupComplete(originalName, candidateSet, cnameSet, dnameSet) {
			copiedRes := *res
			copiedRes.Answers = allAnswerSet
			return &copiedRes, trace, StatusNoError, nil
		}

		if candidates, ok := cnameSet[currName]; ok && len(candidates) > 0 {
			// we have a CNAME and need to further recurse to find IPs
			currName = strings.ToLower(strings.TrimSuffix(candidates[0].Answer, "."))
			continue
		} else if candidates, ok = garbage[currName]; ok && len(candidates) > 0 {
			return nil, trace, StatusError, errors.New("unexpected record type received")
		}
		// for each key in DNAMESet, check if the current name has a substring that matches the key.
		// if so, replace that substring
		foundDNameMatch := false
		for k, v := range dnameSet {
			if strings.Contains(currName, k) {
				currName = strings.Replace(currName, k, strings.TrimSuffix(v[0].Answer, "."), 1)
				foundDNameMatch = true
				break
			}
		}
		if foundDNameMatch {
			continue
		} else {
			// we have no data whatsoever about this name. return an empty recordset to the user
			return iterRes, trace, StatusNoError, nil
		}
	}
	log.Debugf("MIEKG-IN: max recursion depth reached for %s lookup", originalName)
	return nil, trace, StatusServFail, errors.New("max recursion depth reached")
}

// isLookupComplete checks if there's a valid answer using the originalName and following CNAMES
// An illustrative example of why this fn is needed, say we're doing an A lookup for foo.com. There exists a CNAME from
// foo.com -> bar.com. Therefore, the candidate set will contain an A record for bar.com, and we need to ensure there's
// a complete path from foo.com -> bar.com -> bar.com's A record following the maps. This fn checks that path.
func isLookupComplete(originalName string, candidateSet map[string][]Answer, cNameSet map[string][]Answer, dNameSet map[string][]Answer) bool {
	maxDepth := len(cNameSet) + len(dNameSet) + 1
	currName := originalName
	for i := 0; i < maxDepth; i++ {
		if currName == originalName && i != 0 {
			// we're in a loop
			return true
		}
		if candidates, ok := candidateSet[currName]; ok && len(candidates) > 0 {
			return true
		}
		if candidates, ok := cNameSet[currName]; ok && len(candidates) > 0 {
			// CNAME found, update currName
			currName = strings.ToLower(strings.TrimSuffix(candidates[0].Answer, "."))
			continue
		}
		// for each key in DNAMESet, check if the current name has a substring that matches the key.
		// if so, replace that substring
		for k, v := range dNameSet {
			if strings.Contains(currName, k) {
				currName = strings.Replace(currName, k, strings.TrimSuffix(v[0].Answer, "."), 1)
				break
			}
		}
	}
	return false
}

// LookupAllNameserversExternal will query all nameServers with the given question and return the results
// If nameServers is empty, it will use the externalNameServers from the resolver
func (r *Resolver) LookupAllNameserversExternal(ctx context.Context, q *Question, nameServers []NameServer) ([]SingleQueryResult, Trace, Status, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	retv := make([]SingleQueryResult, 0)
	var trace Trace
	if len(nameServers) == 0 && len(r.externalNameServers) == 0 {
		return retv, trace, StatusIllegalInput, errors.New("no external nameservers specified")
	}
	if len(nameServers) == 0 {
		nameServers = r.externalNameServers
	}

	for _, ns := range nameServers {
		if util.HasCtxExpired(ctx) {
			return retv, trace, StatusTimeout, ErrorContextExpired
		}
		result, currTrace, status, err := r.ExternalLookup(ctx, q, &ns)
		trace = append(trace, currTrace...)
		if err != nil {
			log.Errorf("LookupAllNameserversExternal of name %s errored for %s/%s: %v", q.Name, ns.DomainName, ns.IP.String(), err)
			continue
		}
		if status == StatusNoError {
			retv = append(retv, *result)
			log.Debugf("LookupAllNameserversExternal of name %s succeeded for %s/%s", q.Name, ns.DomainName, ns.IP.String())
		}
	}
	return retv, trace, StatusNoError, nil
}

// filterNameServersForUniqueNames will filter out duplicate nameservers based on the name.
// Usually we'll have duplicates if a nameserver has both an IPv4 and IPv6 address. We'll use r.ipVersionMode and r.iterationIPPreference to determine which to keep.
// When r.lookupAllNameServersAllIPs is true, all unique (name, IP) pairs are kept instead of one per name.
func (r *Resolver) filterNameServersForUniqueNames(nameServers []NameServer) []NameServer {
	if r.lookupAllNameServersAllIPs {
		seen := make(map[string]NameServer, len(nameServers))
		nsWithIPs := make(map[string]struct{})
		for _, ns := range nameServers {
			var key string
			if ns.IP != nil {
				if ns.IP.To4() != nil && r.ipVersionMode == IPv6Only {
					continue
				}
				if util.IsIPv6(&ns.IP) && r.ipVersionMode == IPv4Only {
					continue
				}
				key = ns.DomainName + "\x00" + ns.IP.String()
				if _, ok := seen[key]; !ok {
					seen[key] = ns
					nsWithIPs[ns.DomainName] = struct{}{}
				}
			}
		}
		// Now populate any NSes for which we don't have an IP
		for _, ns := range nameServers {
			if _, ok := nsWithIPs[ns.DomainName]; !ok {
				// missing this NS, adding
				seen[ns.DomainName] = ns
			}
		}
		return slices.Collect(maps.Values(seen))
	}
	uniqNameServersSet := make(map[string][]NameServer)
	for _, ns := range nameServers {
		if _, ok := uniqNameServersSet[ns.DomainName]; !ok {
			// no slice, add one
			uniqNameServersSet[ns.DomainName] = make([]NameServer, 0, 1)
		}
		uniqNameServersSet[ns.DomainName] = append(uniqNameServersSet[ns.DomainName], ns)
	}
	// nameservers not grouped by name
	filteredNameServersSet := make([]NameServer, 0, len(uniqNameServersSet))
	for _, nsSlice := range uniqNameServersSet {
		var ipv4NS, ipv6NS *NameServer
		for _, ns := range nsSlice {
			if ns.IP.To4() != nil {
				ipv4NS = &ns
			} else if util.IsIPv6(&ns.IP) {
				ipv6NS = &ns
			}
		}
		if ipv4NS == nil && ipv6NS == nil {
			// can be the case that nameservers don't have IPs (like if we have an authority but no additional)
			// use the first NS if so
			if len(nsSlice) > 0 {
				filteredNameServersSet = append(filteredNameServersSet, nsSlice[0])
				continue
			}
		}
		// If we only have one IP version, we'll keep that
		if ipv4NS == nil {
			filteredNameServersSet = append(filteredNameServersSet, *ipv6NS)
			continue
		}
		if ipv6NS == nil {
			filteredNameServersSet = append(filteredNameServersSet, *ipv4NS)
			continue
		}
		// If we have both, we'll use the resolver's settings to determine which to keep
		if r.ipVersionMode == IPv4Only {
			filteredNameServersSet = append(filteredNameServersSet, *ipv4NS)
		} else if r.ipVersionMode == IPv6Only {
			filteredNameServersSet = append(filteredNameServersSet, *ipv6NS)
		} else if r.iterationIPPreference == PreferIPv4 {
			filteredNameServersSet = append(filteredNameServersSet, *ipv4NS)
		} else if r.iterationIPPreference == PreferIPv6 {
			filteredNameServersSet = append(filteredNameServersSet, *ipv6NS)
		} else if r.iterationIPPreference == NoPreference {
			// dual-stack and no preference. we'll use both
			filteredNameServersSet = append(filteredNameServersSet, *ipv4NS, *ipv6NS)
		}
	}
	return filteredNameServersSet
}

// LookupAllNameserversIterative will send a query to all name servers at each level of DNS resolution.
// It starts at either the provided rootNameServers or r.rootNameServers if none are provided as arguments and queries all.
// If the responses contain an authoritative answer, the function will return the result and a trace for each queried nameserver.
// If the responses do not contain an authoritative answer, the function will continue to the next layer of nameservers.
// At each layer, we'll de-duplicate the referral nameservers from the previous layer and query them. For example, if all
// root nameservers return a-m.gtld-servers.net, we'll only query each gtld-server once.
//
// Additionally, we'll query each layer for NS records, and once we have the set of authoritative nameservers, we'll query with
// the original question type. This helps find sibling nameservers that aren't listed with the TLD.
func (r *Resolver) LookupAllNameserversIterative(ctx context.Context, q *Question, rootNameServers []NameServer) (*AllNameServersResult, Trace, Status, error) {
	perNameServerRetriesLimit := 1
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	retv := AllNameServersResult{
		LayeredResponses: make(map[string][]ExtendedResult),
	}
	var trace Trace
	currentLayer := "."
	var err error
	currentLayerNameServers := rootNameServers
	if len(currentLayerNameServers) == 0 {
		// no root nameservers provided, use the resolver's root nameservers
		currentLayerNameServers = r.rootNameServers
	}
	// Shadow q with a local copy so we don't mutate the caller's Question.
	// Early-return paths would otherwise leave q.Type as dns.TypeNS.
	originalQuestionType := q.Type
	qLocal := *q
	q = &qLocal
	q.Type = dns.TypeNS
	var layerResults []ExtendedResult
	var currTrace Trace
	for {
		currentLayerNameServers = r.filterNameServersForUniqueNames(currentLayerNameServers)
		// Getting the NameServers
		layerResults, currTrace, _, err = r.queryAllNameServersInLayer(ctx, perNameServerRetriesLimit, q, currentLayerNameServers)
		trace = append(trace, currTrace...)
		if err != nil && errors.Is(err, ErrorContextExpired) {
			return &retv, trace, StatusTimeout, err
		} else if err != nil {
			return &retv, trace, StatusError, errors.Wrapf(err, "error encountered on layer %s", currentLayer)
		} else if len(retv.LayeredResponses[currentLayer]) == 0 {
			retv.LayeredResponses[currentLayer] = layerResults
		} else {
			retv.LayeredResponses[currentLayer] = append(retv.LayeredResponses[currentLayer], layerResults...)
		}
		var newNameServers []NameServer
		newNameServers, err = extractNameServersFromLayerResults(layerResults, r.ipVersionMode, r.lookupAllNameServersAllIPs)
		if err != nil {
			return &retv, trace, StatusError, errors.Wrapf(err, "error extracting nameservers from layer %s", currentLayer)
		}
		// Set the next layer to query
		var newLayer string
		newLayer, err = nextAuthority(q.Name, currentLayer)
		if err != nil {
			return &retv, trace, StatusError, errors.Wrapf(err, "error determining next authority for layer %s", currentLayer)
		}
		if newLayer == currentLayer {
			// we've reached the final layer
			currentLayerNameServers = append(currentLayerNameServers, newNameServers...)
			break
		}
		log.Debugf("About to query level %s with nameservers: %v", newLayer, newNameServers)
		if len(newNameServers) == 0 {
			// check if we have no referral nameservers because we've hit a CNAME or DNAME
			foundReferral := false
			for _, res := range layerResults {
				for _, ans := range res.Res.Answers {
					if a, ok := ans.(Answer); ok {
						if a.RrType == dns.TypeCNAME || a.RrType == dns.TypeDNAME {
							foundReferral = true
							break
						}
					}
				}
			}
			if foundReferral {
				// we don't handle iterative all-nameservers lookups with C/DNAMEs, returning the results we've collected
				// thus far
				return &retv, trace, StatusNoError, nil
			}
			// we have no more nameservers to query, error
			return &retv, trace, StatusError, errors.Errorf("no nameservers found for layer %s", currentLayer)
		}
		currentLayerNameServers = newNameServers
		currentLayer = newLayer
	}
	// de-dupe nameservers
	uniqNameServers := r.filterNameServersForUniqueNames(currentLayerNameServers)
	// Now that we have an exhaustive list of leaf NSes, we'll query the original NSes
	q.Type = originalQuestionType
	layerResults, currTrace, _, err = r.queryAllNameServersInLayer(ctx, perNameServerRetriesLimit, q, uniqNameServers)
	trace = append(trace, currTrace...)
	if err != nil {
		return &retv, trace, StatusError, errors.Wrapf(err, "error encountered on layer %s", currentLayer)
	} else if len(retv.LayeredResponses[currentLayer]) == 0 {
		retv.LayeredResponses[currentLayer] = layerResults
	} else {
		retv.LayeredResponses[currentLayer] = append(retv.LayeredResponses[currentLayer], layerResults...)
	}

	return &retv, trace, StatusNoError, nil
}

func (r *Resolver) populateNameServerIP(ctx context.Context, nameServer *NameServer) (Trace, error) {
	if nameServer.IP != nil {
		// already have an IP
		return nil, nil
	}
	retries := r.retries
	var q Question
	if r.ipVersionMode == IPv4Only {
		q = Question{dns.TypeA, dns.ClassINET, nameServer.DomainName}
	} else if r.ipVersionMode == IPv6Only {
		q = Question{dns.TypeAAAA, dns.ClassINET, nameServer.DomainName}
	} else if r.iterationIPPreference == PreferIPv4 {
		q = Question{dns.TypeA, dns.ClassINET, nameServer.DomainName}
	} else {
		// Dual-stack and no IP preference, flip a coin
		q = Question{dns.TypeAAAA, dns.ClassINET, nameServer.DomainName}
		if rand.Intn(2) == 0 {
			q.Type = dns.TypeA
		}
	}
	res, nsTrace, status, err := r.followingLookup(ctx, &QuestionWithMetadata{
		Q:                q,
		RetriesRemaining: &retries,
	}, r.rootNameServers, true)
	if err == nil && status == StatusNoError {
		for _, ans := range res.Answers {
			if a, ok := ans.(Answer); ok {
				if a.RrType == q.Type {
					nameServer.IP = net.ParseIP(a.Answer)
					return nsTrace, nil
				}
			}
		}
	}
	// if we get here, we couldn't find an IP for the nameserver, let's try with the other A/AAAA if we can
	if r.ipVersionMode == IPv4OrIPv6 {
		if q.Type == dns.TypeA {
			q.Type = dns.TypeAAAA
		} else {
			q.Type = dns.TypeA
		}
		res, nsTrace, status, err = r.followingLookup(ctx, &QuestionWithMetadata{
			Q:                q,
			RetriesRemaining: &retries,
		}, r.rootNameServers, true)
		if err == nil && status == StatusNoError {
			for _, ans := range res.Answers {
				if a, ok := ans.(Answer); ok {
					if a.RrType == q.Type {
						nameServer.IP = net.ParseIP(a.Answer)
						return nsTrace, nil
					}
				}
			}
		}
	}
	if err != nil {
		return nil, errors.Wrapf(err, "could not find IP for nameserver: %s", nameServer.DomainName)
	}
	return nil, errors.Errorf("could not find IP for nameserver: %s", nameServer.DomainName)
}

// queryAllNameServersInLayer queries all nameservers in a given layer
// Returns a slice of ExtendedResults from each NS, a Trace, whether any answer is authoritative, and an error if one occurs
func (r *Resolver) queryAllNameServersInLayer(ctx context.Context, perNameServerRetriesLimit int, q *Question, currentNameServers []NameServer) ([]ExtendedResult, Trace, bool, error) {
	trace := make([]TraceStep, 0)
	currentLayerResults := make([]ExtendedResult, 0, len(currentNameServers))
	isAuthoritative := false
	for _, nameServer := range currentNameServers {
		var extResult *ExtendedResult
		for retry := 0; retry < perNameServerRetriesLimit; retry++ {
			if util.HasCtxExpired(ctx) {
				return currentLayerResults, trace, false, ErrorContextExpired
			}
			if nameServer.IP == nil {
				nsTrace, err := r.populateNameServerIP(ctx, &nameServer)
				if err != nil {
					log.Debugf("LookupAllNameserversIterative of name %s errored for %s: %v", q.Name, nameServer.DomainName, err)
					continue
				}
				trace = append(trace, nsTrace...)
				// we've populated NS IP, we can proceed
			}
			result, currTrace, status, err := r.ExternalLookup(ctx, q, &nameServer)
			trace = append(trace, currTrace...)
			extResult = &ExtendedResult{Status: status, Nameserver: nameServer.DomainName, Type: dns.TypeToString[q.Type]}
			if result != nil {
				extResult.Res = *result
			}
			if err == nil && status == StatusNoError && result != nil {
				if result.Flags.Authoritative {
					isAuthoritative = true
				}
				// successful result, continue to next nameserver
				break
			}
			if err != nil {
				log.Debugf("LookupAllNameserversIterative of name %s errored for %s: %v", q.Name, nameServer.IP.String(), err)
			} else {
				log.Debugf("LookupAllNameserversIterative of name %s failed for %s: %v", q.Name, nameServer.IP.String(), status)
			}
		}
		if extResult == nil {
			log.Debugf("LookupAllNameserversIterative of name %s against nameserver %s ran out of retries, continuing to next nameserver", q.Name, nameServer.IP.String())
		} else {
			currentLayerResults = append(currentLayerResults, *extResult)
		}
	}
	return currentLayerResults, trace, isAuthoritative, nil
}

func (r *Resolver) iterativeLookup(ctx context.Context, qWithMeta *QuestionWithMetadata, nameServers []NameServer,
	depth int, layer string, trace Trace) (*SingleQueryResult, Trace, Status, error) {
	if depth > r.maxDepth {
		r.verboseLog(depth+1, "-> Max recursion depth reached")
		return nil, trace, StatusError, errors.New("max recursion depth reached")
	}
	// check that context hasn't expired
	if util.HasCtxExpired(ctx) {
		r.verboseLog(depth+1, "-> Context expired")
		return nil, trace, StatusTimeout, nil
	}
	// create iteration context for this iteration step
	iterationStepCtx, cancel := context.WithTimeout(ctx, r.iterativeTimeout)
	defer cancel()
	result, isCached, status, trace, err := r.cyclingLookup(iterationStepCtx, qWithMeta, nameServers, layer, depth, false, trace)
	if status == StatusNoError && result != nil {
		var t TraceStep
		t.Result = *result
		t.NameServer = result.Resolver
		t.DNSType = qWithMeta.Q.Type
		t.DNSClass = qWithMeta.Q.Class
		t.Name = qWithMeta.Q.Name
		t.Layer = layer
		t.Depth = depth
		t.Cached = isCached
		t.Try = getTryNumber(r.retries, *qWithMeta.RetriesRemaining)
		trace = append(trace, t)
	}
	if status == StatusTimeout && util.HasCtxExpired(iterationStepCtx) && !util.HasCtxExpired(ctx) {
		// ctx's have a deadline of the minimum of their deadline and their parent's
		// retryingLookup doesn't disambiguate of whether the timeout was caused by the iteration timeout or the global timeout
		// we'll disambiguate here by checking if the iteration context has expired but the global context hasn't
		r.verboseLog(depth+2, "ITERATIVE_TIMEOUT ", qWithMeta, ", Layer: ", layer)
		status = StatusIterTimeout
	}
	if status != StatusNoError || err != nil {
		r.verboseLog((depth + 1), "-> error occurred during lookup")
		return result, trace, status, err
	} else if len(result.Answers) != 0 || result.Flags.Authoritative {
		// DS records are authoritative from parent NS and will be in Authority section. Avoid dropping them.
		if len(result.Answers) != 0 && qWithMeta.Q.Type != dns.TypeDS {
			r.verboseLog((depth + 1), "-> answers found")
			if len(result.Authorities) > 0 {
				r.verboseLog((depth + 2), "Dropping ", len(result.Authorities), " authority answers from output")
				result.Authorities = make([]any, 0)
			}
			if len(result.Additionals) > 0 {
				r.verboseLog((depth + 2), "Dropping ", len(result.Additionals), " additional answers from output")
				result.Additionals = make([]any, 0)
			}
		} else {
			r.verboseLog((depth + 1), "-> authoritative response found")
		}
		return result, trace, status, err
	} else if len(result.Authorities) != 0 {
		r.verboseLog((depth + 1), "-> Authority found, iterating")
		return r.iterateOnAuthorities(ctx, qWithMeta, depth, result, layer, trace)
	} else {
		r.verboseLog((depth + 1), "-> No Authority found, error")
		return result, trace, StatusError, errors.New("NOERROR record without any answers or authorities")
	}
}

// cyclingLookup performs a DNS lookup against a slice of nameservers, cycling through them until a valid response is received.
// If the number of retries in QuestionWithMetadata is 0, the function will return an error.
func (r *Resolver) cyclingLookup(ctx context.Context, qWithMeta *QuestionWithMetadata, nameServers []NameServer, layer string, depth int, recursionDesired bool, trace Trace) (*SingleQueryResult, IsCached, Status, Trace, error) {
	var cacheBasedOnNameServer bool
	var cacheNonAuthoritative bool
	if recursionDesired || r.lookupAllNameServers {
		// we're doing an external or all-nameservers lookup and need to set the recursionDesired bit
		// Additionally, in external mode we may perform the same lookup against multiple nameservers, so the cache should be based on the nameserver as well
		cacheBasedOnNameServer = true
		cacheNonAuthoritative = true
	} else {
		// we're doing an iterative lookup, so we'll cache a response for any nameserver that's authoritative
		cacheBasedOnNameServer = false
		cacheNonAuthoritative = false
	}
	var result *SingleQueryResult
	var isCached IsCached
	var status Status
	var err error
	queriedNameServers := make(map[string]struct{}, len(nameServers))
	var nameServer *NameServer

	for *qWithMeta.RetriesRemaining >= 0 {
		if util.HasCtxExpired(ctx) {
			return &SingleQueryResult{}, false, StatusTimeout, trace, nil
		}
		// get unqueried nameserver, preferring responsive ones if health tracking is enabled
		nameServer, queriedNameServers = selectNameServer(nameServers, queriedNameServers, r.nsHealth, nil)
		if r.nsHealth != nil && log.GetLevel() >= log.DebugLevel {
			r.verboseLog(depth+1, "Selected nameserver ", nameServer, " with failure score ", nameServerScore(r.nsHealth, nameServer))
		}
		// perform the lookup
		result, isCached, status, trace, err = r.cachedLookup(ctx, qWithMeta.Q, nameServer, layer, depth, recursionDesired, cacheBasedOnNameServer, cacheNonAuthoritative, trace)
		if status == StatusNoError {
			r.verboseLog(depth+1, "Cycling lookup successful. Name: ", qWithMeta.Q.Name, ", Layer: ", layer, ", Nameserver: ", nameServer)
			return result, isCached, status, trace, err
		} else if *qWithMeta.RetriesRemaining == 0 && errors.Is(err, ErrRateLimitExceeded) {
			r.verboseLog(depth+1, "Cycling lookup failed - rate limit exceeded and out of retries. Name: ", qWithMeta.Q.Name, ", Layer: ", layer, ", Nameserver: ", nameServer)
			return result, isCached, status, trace, errors.New("cycling lookup failed - rate limit exceeded and out of retries")
		} else if *qWithMeta.RetriesRemaining == 0 {
			if err != nil {
				r.verboseLog(depth+1, "Cycling lookup failed - out of retries. Name: ", qWithMeta.Q.Name, ", Layer: ", layer, ", Nameserver: ", nameServer, ", Error: ", err)
			} else {
				r.verboseLog(depth+1, "Cycling lookup failed - out of retries. Name: ", qWithMeta.Q.Name, ", Layer: ", layer, ", Nameserver: ", nameServer)
			}
			return result, isCached, status, trace, fmt.Errorf("cycling lookup failed - out of retries. Last error: %w", err)
		} else if util.HasCtxExpired(ctx) {
			r.verboseLog(depth+1, "Cycling lookup failed - context expired. Name: ", qWithMeta.Q.Name, ", Layer: ", layer, ", Nameserver: ", nameServer)
			return result, isCached, status, trace, errors.New("cycling lookup failed - context expired")
		} else if !isStatusRetryable(status) {
			r.verboseLog(depth+1, "Cycling lookup failed - unretryable status:", status, "Name: ", qWithMeta.Q.Name, ", Layer: ", layer, ", Nameserver: ", nameServer)
			return result, isCached, status, trace, err
		}

		r.verboseLog(depth+1, "Cycling lookup failed with status:", status, "err: ", err, ", using a retry. Retries remaining: ", *qWithMeta.RetriesRemaining, " , Name: ", qWithMeta.Q.Name, ", Layer: ", layer, ", Nameserver: ", nameServer)
		*qWithMeta.RetriesRemaining--
	}
	return &SingleQueryResult{}, false, StatusError, trace, errors.New("cycling lookup function did not exit properly")
}

// selectNameServer returns a name server from the list of name servers that has not been queried yet
// If all have been queried, it resets the queriedNameServers map and selects again
// With no health tracker, the choice is uniformly random. With one, it uses power-of-two random choices: two unqueried
// name servers are drawn at random and the one with the lower failure score is returned, ties going to the first drawn.
// Equal scores (e.g. no health data yet) therefore still give a uniformly random choice.
// rng may be nil to use the global random source.
func selectNameServer(nameServers []NameServer, queriedNameServers map[string]struct{}, health NameServerHealthTracker, rng *rand.Rand) (*NameServer, map[string]struct{}) {
	perm := rand.Perm
	if rng != nil {
		perm = rng.Perm
	}
	// the first two unqueried name servers in a random permutation are two distinct uniform random draws
	var first, second *NameServer
	for _, i := range perm(len(nameServers)) {
		if _, ok := queriedNameServers[nameServers[i].String()]; ok {
			continue
		}
		if first == nil {
			first = &nameServers[i]
			if health == nil {
				break
			}
			continue
		}
		second = &nameServers[i]
		break
	}
	if first == nil {
		// all have been queried, reset queriedNameServers
		queriedNameServers = make(map[string]struct{}, len(nameServers))
		return selectNameServer(nameServers, queriedNameServers, health, rng)
	}
	chosen := first
	if second != nil && nameServerScore(health, second) < nameServerScore(health, first) {
		chosen = second
	}
	// set the nameserver as queried
	queriedNameServers[chosen.String()] = struct{}{}
	return chosen, queriedNameServers
}

// nameServerAddr returns the name server's IP as a netip.Addr, for keying health state
func nameServerAddr(ns *NameServer) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ns.IP)
	return addr.Unmap(), ok
}

// nameServerScore returns the name server's failure score, 0 if it has no usable IP
func nameServerScore(health NameServerHealthTracker, ns *NameServer) float64 {
	addr, ok := nameServerAddr(ns)
	if !ok {
		return 0
	}
	return health.score(addr)
}

// wireOutcome classifies an on-the-wire attempt for name server health tracking
type wireOutcome int

const (
	wireOutcomeNone    wireOutcome = iota // the attempt didn't test the name server, record nothing
	wireOutcomeSuccess                    // the name server responded, whatever the RCODE
	wireOutcomeFailure                    // the name server didn't respond
)

// classifyWireOutcome classifies the result of performWireLookup. callerCtxExpired reports whether the caller's
// budget (not the per-attempt network timeout) had run out, in which case the attempt was cut short by us.
func classifyWireOutcome(callerCtxExpired bool, status Status, err error) wireOutcome {
	if callerCtxExpired {
		return wireOutcomeNone
	}
	if status == StatusTimeout || (status == StatusError && err != nil) {
		return wireOutcomeFailure
	}
	return wireOutcomeSuccess
}

// isCallerBudgetSpent reports whether ctx is done or past its deadline. The deadline is checked against the clock
// because a socket deadline taken from ctx can fire before ctx's own timer marks it done, which would make an attempt
// cut short by the caller's budget look like a name server timeout.
func isCallerBudgetSpent(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// recordWireOutcome records an on-the-wire attempt against nameServer with the health tracker, if one is configured
func (r *Resolver) recordWireOutcome(ctx context.Context, nameServer *NameServer, status Status, err error) {
	if r.nsHealth == nil {
		return
	}
	outcome := classifyWireOutcome(isCallerBudgetSpent(ctx), status, err)
	if outcome == wireOutcomeNone {
		return
	}
	if addr, ok := nameServerAddr(nameServer); ok {
		r.nsHealth.record(addr, outcome == wireOutcomeFailure)
	}
}

// cachedLookup performs a DNS lookup with caching
// returns the result, whether it was cached, the status, and an error if one occurred
// layer is the name layer we're currently querying ex: ".", "com.", "example.com."
// depth is the current depth of the lookup, used for iterative lookups
// requestIteration is whether to set the "recursion desired" bit in the DNS query
// cacheBasedOnNameServer is whether to consider a cache hit based on DNS question and nameserver, or just question
// cacheNonAuthoritative is whether to cache non-authoritative answers, usually used for lookups using an external resolver
func (r *Resolver) cachedLookup(ctx context.Context, q Question, nameServer *NameServer, layer string, depth int, requestIteration, cacheBasedOnNameServer, cacheNonAuthoritative bool, trace Trace) (*SingleQueryResult, IsCached, Status, Trace, error) {
	if util.HasCtxExpired(ctx) {
		return &SingleQueryResult{}, false, StatusTimeout, trace, ErrorContextExpired
	}
	// check for circular queries. This may be problematic if NS has circular references and we're trying to perform a DNSSEC validation
	if _, ok := r.pendingQueries[q]; ok {
		return &SingleQueryResult{}, false, StatusCircular, trace, errors.New("circular query detected")
	}
	r.pendingQueries[q] = true
	defer func() {
		delete(r.pendingQueries, q)
	}()

	var isCached IsCached
	isCached = false
	r.verboseLog(depth+1, "Cached retrying lookup. Name: ", q, ", Layer: ", layer, ", Nameserver: ", nameServer)
	if isValid, reason := nameServer.IsValid(); !isValid {
		return &SingleQueryResult{}, false, StatusIllegalInput, trace, fmt.Errorf("invalid nameserver (%s): %s", nameServer.String(), reason)
	}
	// create a context for this network lookup
	lookupCtx, cancel := context.WithTimeout(ctx, r.networkTimeout)
	defer cancel()

	// For some lookups, we want them to be nameserver specific, ie. if cacheBasedOnNameServer is true
	// Else, we don't care which nameserver returned it
	cacheNameServer := nameServer
	if !cacheBasedOnNameServer {
		cacheNameServer = nil
	}
	// The cache does not include ECS prefixes or response scopes in its keys.
	// Bypass both reads and writes for ECS queries to avoid mixing client views.
	useCache := !r.hasClientSubnet()
	var cachedResult *SingleQueryResult
	var ok bool
	if useCache {
		cachedResult, ok = r.cache.GetCachedResults(q, cacheNameServer, depth+1)
	}
	if ok {
		isCached = true
		// set protocol on the result
		if r.dnsOverHTTPSEnabled {
			cachedResult.Protocol = DoHProtocol
		} else if r.dnsOverTLSEnabled {
			cachedResult.Protocol = DoTProtocol
		} else if r.transportMode == TCPOnly {
			cachedResult.Protocol = TCPProtocol
		} else {
			// default to UDP
			cachedResult.Protocol = UDPProtocol
		}
		return cachedResult, isCached, StatusNoError, trace, nil
	}

	// Stop if we hit a nameserver we don't want to hit
	if r.blacklist != nil {
		if blacklisted, isBlacklistedErr := r.blacklist.IsBlacklisted(nameServer.IP.String()); isBlacklistedErr != nil {
			return nil, isCached, StatusError, trace, errors.Wrapf(isBlacklistedErr, "could not check blacklist for nameserver IP: %s", nameServer.IP.String())
		} else if blacklisted {
			return &SingleQueryResult{}, isCached, StatusBlacklist, trace, nil
		}
	}
	var authName string
	if !requestIteration {
		// We're performing our own iteration, let's try checking the cache for the next authority
		// For example, if we query yahoo.com and google.com, we don't need to go to the root servers for the gTLD
		// servers twice, they'll be identical
		name := strings.ToLower(q.Name)
		layer = strings.ToLower(layer)
		var err error
		// get the next authority to query
		authName, err = nextAuthority(name, layer)
		if err != nil {
			r.verboseLog(depth+2, err)
			return &SingleQueryResult{}, isCached, StatusAuthFail, trace, errors.Wrap(err, "could not get next authority with name: "+name+" and layer: "+layer)
		}
		// DS records are special, we need to query the parent zone and therefore cannot use the cache
		if useCache && name != layer && authName != layer && q.Type != dns.TypeDS {
			// we have a valid authority to check the cache for
			if authName == "" {
				r.verboseLog(depth+2, "Can't parse name to authority properly. name: ", name, ", layer: ", layer)
				return &SingleQueryResult{}, isCached, StatusAuthFail, trace, nil
			}
			r.verboseLog(depth+2, "Cache auth check for ", authName)
			// TODO - this will need to be changed for AllNameServers
			cachedResult, ok = r.cache.GetCachedAuthority(authName, nil, depth+2)
			if ok {
				r.verboseLog(depth+2, "Cache auth hit for ", authName)
				// only want to return if we actually have additionals and authorities from the cache for the caller
				if len(cachedResult.Additionals) > 0 && len(cachedResult.Authorities) > 0 {
					return cachedResult, true, StatusNoError, trace, nil
				}
				// unsuccessful in retrieving from the cache, we'll continue to the wire
			}
		}
	}

	// Alright, we're not sure what to do, go to the wire.
	r.verboseLog(depth+2, "Cache miss for ", q, ", Layer: ", layer, ", Nameserver: ", nameServer, " going to the wire in retryingLookup")
	connInfo, err := r.getConnectionInfo(nameServer)
	if err != nil {
		return &SingleQueryResult{}, false, StatusError, trace, fmt.Errorf("could not get a connection info to query nameserver %s: %w", nameServer, err)
	}
	// check that our connection info is valid
	if connInfo == nil {
		return &SingleQueryResult{}, false, StatusError, trace, fmt.Errorf("no connection info for nameserver: %s", nameServer)
	}
	// Check Rate Limits
	err = r.rateLimit.wait(lookupCtx, *nameServer)
	if err != nil {
		return &SingleQueryResult{}, false, StatusError, trace, fmt.Errorf("rate limiter error for nameserver %s: %w", nameServer, err)
	}
	var result *SingleQueryResult
	var rawResp *dns.Msg
	var status Status
	result, rawResp, status, err = r.performWireLookup(lookupCtx, connInfo, q, nameServer, requestIteration, depth, true)
	if err == nil && shouldRetryWithoutEDNS(rawResp, r.ednsOptions, r.dnsSecEnabled) {
		fallbackCtx, fallbackCancel := context.WithTimeout(ctx, r.networkTimeout)
		defer fallbackCancel()

		if rateLimitErr := r.rateLimit.wait(fallbackCtx, *nameServer); rateLimitErr != nil {
			return &SingleQueryResult{}, false, StatusError, trace, fmt.Errorf("rate limiter error for EDNS fallback against nameserver %s: %w", nameServer, rateLimitErr)
		}
		result, rawResp, status, err = r.performWireLookup(fallbackCtx, connInfo, q, nameServer, requestIteration, depth, false)
	}
	r.recordWireOutcome(ctx, nameServer, status, err)

	if err != nil {
		return &SingleQueryResult{}, isCached, status, trace, errors.Wrap(err, "could not perform lookup")
	}
	if result != nil {
		r.verboseLog(depth+2, "Results from wire for name: ", q, ", Layer: ", layer, ", Nameserver: ", nameServer, " status: ", status, " , err: ", err, " result: ", *result)
	}

	if status == StatusNoError && result != nil {
		if r.shouldValidateDNSSEC {
			result.DNSSECResult, trace = r.validator.validate(layer, rawResp, nameServer, depth+2, trace)
			r.verboseLog(depth+2, "DNSSEC validation status:", result.DNSSECResult.Status)
		}

		// only cache answers that don't have errors and pass DNSSEC validation
		if useCache && (!r.shouldValidateDNSSEC || result.DNSSECResult.Status != DNSSECBogus) {
			if !requestIteration && strings.ToLower(q.Name) != layer && authName != layer && !result.Flags.Authoritative { // TODO - how to detect if we've retrieved an authority record or a answer record? maybe add q.Name != authName
				r.verboseLog(depth+2, "Cache auth upsert for ", authName)
				r.cache.SafeAddCachedAuthority(result, cacheNameServer, depth+2, layer)
			} else {
				r.cache.SafeAddCachedAnswer(q, result, cacheNameServer, layer, depth+2, cacheNonAuthoritative)
			}
		} else if useCache {
			r.verboseLog(depth+2, "skipping cache for domain", q.Name, "and type", dns.TypeToString[q.Type], "due to DNSSEC bogus status")
		}
	} else if r.shouldValidateDNSSEC {
		result.DNSSECResult = makeDNSSECResult()
	}

	return result, isCached, status, trace, err
}

func (r *Resolver) performWireLookup(ctx context.Context, connInfo *ConnectionInfo, q Question, nameServer *NameServer, recursive bool, depth int, useEDNS bool) (*SingleQueryResult, *dns.Msg, Status, error) {
	logPrefix := "****WIRE LOOKUP*** "
	if !useEDNS {
		logPrefix = "****WIRE LOOKUP WITHOUT EDNS*** "
	}

	if r.dnsOverHTTPSEnabled {
		r.verboseLog(depth, logPrefix, DoHProtocol, " ", dns.TypeToString[q.Type], " ", q.Name, " ", nameServer)
		return doDoHLookup(ctx, connInfo.httpsClient, q, nameServer, recursive, r.ednsOptions, r.dnsSecEnabled, r.checkingDisabledBit, r.authenticatedDataBit, useEDNS)
	}
	if r.dnsOverTLSEnabled {
		r.verboseLog(depth, logPrefix, DoTProtocol, " ", dns.TypeToString[q.Type], " ", q.Name, " ", nameServer)
		return doDoTLookup(ctx, connInfo, q, nameServer, r.rootCAs, r.verifyServerCert, recursive, r.ednsOptions, r.dnsSecEnabled, r.checkingDisabledBit, r.authenticatedDataBit, useEDNS)
	}
	if connInfo.udpClient != nil {
		r.verboseLog(depth, logPrefix, UDPProtocol, " ", dns.TypeToString[q.Type], " ", q.Name, " ", nameServer)
		result, rawResp, status, err := wireLookupUDP(ctx, connInfo, q, nameServer, r.ednsOptions, recursive, r.dnsSecEnabled, r.checkingDisabledBit, r.authenticatedDataBit, useEDNS)
		if status == StatusTruncated && connInfo.tcpClient != nil {
			// result truncated, try again with TCP
			r.verboseLog(depth, logPrefix, TCPProtocol, " ", dns.TypeToString[q.Type], " ", q.Name, " ", nameServer)
			return wireLookupTCP(ctx, connInfo, q, nameServer, r.ednsOptions, recursive, r.dnsSecEnabled, r.checkingDisabledBit, r.authenticatedDataBit, useEDNS)
		}
		return result, rawResp, status, err
	}
	if connInfo.tcpClient != nil {
		r.verboseLog(depth, logPrefix, TCPProtocol, " ", dns.TypeToString[q.Type], " ", q.Name, " ", nameServer)
		return wireLookupTCP(ctx, connInfo, q, nameServer, r.ednsOptions, recursive, r.dnsSecEnabled, r.checkingDisabledBit, r.authenticatedDataBit, useEDNS)
	}
	return &SingleQueryResult{}, nil, StatusError, errors.New("no connection info for nameserver")
}

func doDoTLookup(ctx context.Context, connInfo *ConnectionInfo, q Question, nameServer *NameServer, rootCAs *x509.CertPool, shouldVerifyServerCert, recursive bool, ednsOptions []dns.EDNS0, dnssec, checkingDisabled, authenticatedData, useEDNS bool) (*SingleQueryResult, *dns.Msg, Status, error) {
	if util.HasCtxExpired(ctx) {
		return nil, nil, StatusTimeout, errors.New("context expired")
	}
	m := makeWireQuery(q, recursive, ednsOptions, dnssec, checkingDisabled, authenticatedData, useEDNS)
	// only a retry may use a late reply, so another question or client subnet gets a new ID
	if query := fmt.Sprint(q, ednsOptions); query != connInfo.tlsQuery {
		connInfo.tlsQuery = query
		connInfo.tlsQueryID++
	}
	m.Id = connInfo.tlsQueryID

	// if tlsConn is nil or if this is a new nameserver, create a new connection
	var isConnNew bool
	if connInfo.tlsConn != nil {
		newRemoteAddr := net.TCPAddr{IP: nameServer.IP, Port: int(nameServer.Port)}
		prevRemoteAddr := connInfo.tlsConn.Conn.RemoteAddr().String()
		if prevRemoteAddr != newRemoteAddr.String() {
			isConnNew = true
		}
	}
	if connInfo.tlsConn == nil || isConnNew {
		// new connection
		// Custom dialer with local address binding
		tcpConn, err := connInfo.dialer.DialContext(ctx, "tcp", connInfo.localAddr, nameServer.String())
		if err != nil {
			return nil, nil, StatusError, errors.Wrap(err, "could not connect to server")
		}
		// Now wrap the connection with TLS
		tlsConn := tls.Client(tcpConn, &tls.Config{
			InsecureSkipVerify: true,
		})
		if shouldVerifyServerCert {
			// if we're verifying the server cert, we need to pass in the root CAs
			tlsConn = tls.Client(tcpConn, &tls.Config{
				RootCAs:            rootCAs,
				InsecureSkipVerify: false,
				ServerName:         nameServer.DomainName,
			})
		}
		err = tlsConn.HandshakeContext(ctx)
		if err != nil {
			closeErr := tlsConn.Close()
			if closeErr != nil {
				log.Errorf("error closing TLS connection: %v", err)
			}
			return nil, nil, StatusError, errors.Wrap(err, "could not perform TLS handshake")
		}
		connInfo.tlsHandshake = tlsConn.GetHandshakeLog()
		connInfo.tlsConn = &dns.Conn{Conn: tlsConn}
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := connInfo.tlsConn.SetDeadline(deadline); err != nil {
			return nil, nil, StatusError, errors.Wrap(err, "could not set DoT connection deadline")
		}
	}
	err := connInfo.tlsConn.WriteMsg(m)
	if err != nil {
		// a query that can't be packed leaves the connection usable
		if _, ok := err.(*dns.Error); !ok {
			connInfo.tlsConn.Close()
			connInfo.tlsConn = nil
		}
		return nil, nil, StatusError, errors.Wrap(err, "could not write query over DoT to server")
	}
	responseMsg, err := connInfo.tlsConn.ReadMsg()
	for err == nil && responseMsg.Id != m.Id {
		// late reply to an earlier query that timed out
		responseMsg, err = connInfo.tlsConn.ReadMsg()
	}
	if err != nil {
		status := StatusError
		if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
			status = StatusTimeout
		} else if responseMsg == nil {
			// a reply that can't be unpacked leaves the connection usable, any other error doesn't
			connInfo.tlsConn.Close()
			connInfo.tlsConn = nil
		}
		return nil, nil, status, errors.Wrap(err, "could not unpack DNS message from DoT server")
	}
	res := SingleQueryResult{
		Resolver:    connInfo.tlsConn.Conn.RemoteAddr().String(),
		Protocol:    DoTProtocol,
		Answers:     []any{},
		Authorities: []any{},
		Additionals: []any{},
	}
	// if we have it, add the TLS handshake info
	if connInfo.tlsHandshake != nil {
		processor := output.Processor{Verbose: false}
		strippedOutput, stripErr := processor.Process(connInfo.tlsHandshake)
		if stripErr != nil {
			log.Warnf("Error stripping TLS log: %v", stripErr)
		} else {
			res.TLSServerHandshake = strippedOutput
		}
	}
	return constructSingleQueryResultFromDNSMsg(&res, responseMsg)
}

func doDoHLookup(ctx context.Context, httpClient *http.Client, q Question, nameServer *NameServer, recursive bool, ednsOptions []dns.EDNS0, dnssec, checkingDisabled, authenticatedData, useEDNS bool) (*SingleQueryResult, *dns.Msg, Status, error) {
	m := makeWireQuery(q, recursive, ednsOptions, dnssec, checkingDisabled, authenticatedData, useEDNS)
	bytes, err := m.Pack()
	if err != nil {
		return nil, nil, StatusError, errors.Wrap(err, "could not pack DNS message")
	}
	if strings.Contains(nameServer.DomainName, "http://") {
		return nil, nil, StatusError, errors.New("DoH name server must use HTTPS")
	}
	httpsDomain := nameServer.DomainName
	if !strings.HasPrefix(httpsDomain, "https://") {
		httpsDomain = "https://" + httpsDomain
	}
	if !strings.HasSuffix(httpsDomain, "/dns-query") {
		httpsDomain += "/dns-query"
	}
	req, err := http.NewRequest("POST", httpsDomain, strings.NewReader(string(bytes)))
	if err != nil {
		return nil, nil, StatusError, errors.Wrap(err, "could not create HTTP request")
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req = req.WithContext(ctx)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, nil, StatusError, errors.Wrap(err, "could not perform HTTP request")
	}
	defer func(Body io.ReadCloser) {
		err = Body.Close()
		if err != nil {
			log.Errorf("error closing DoH response body: %v", err)
		}
	}(resp.Body)
	bytes, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, StatusError, errors.Wrap(err, "could not read HTTP response")
	}

	r := new(dns.Msg)
	err = r.Unpack(bytes)
	if err != nil {
		return nil, nil, StatusError, errors.Wrap(err, "could not unpack DNS message")
	}
	res := SingleQueryResult{
		Resolver:    nameServer.DomainName,
		Protocol:    DoHProtocol,
		Answers:     []any{},
		Authorities: []any{},
		Additionals: []any{},
	}
	if resp.Request != nil && resp.Request.TLSLog != nil {
		processor := output.Processor{Verbose: false}
		strippedOutput, stripErr := processor.Process(resp.Request.TLSLog)
		if stripErr != nil {
			log.Warnf("Error stripping TLS log: %v", stripErr)
		} else {
			res.TLSServerHandshake = strippedOutput
		}
	}
	return constructSingleQueryResultFromDNSMsg(&res, r)
}

// wireLookupTCP performs a DNS lookup on-the-wire over TCP with the given parameters
func wireLookupTCP(ctx context.Context, connInfo *ConnectionInfo, q Question, nameServer *NameServer, ednsOptions []dns.EDNS0, recursive, dnssec, checkingDisabled, authenticatedData, useEDNS bool) (*SingleQueryResult, *dns.Msg, Status, error) {
	res := SingleQueryResult{Answers: []any{}, Authorities: []any{}, Additionals: []any{}}
	res.Resolver = nameServer.String()

	m := makeWireQuery(q, recursive, ednsOptions, dnssec, checkingDisabled, authenticatedData, useEDNS)

	var r *dns.Msg
	var err error
	if connInfo.tcpConn != nil && connInfo.tcpConn.RemoteAddr != nil && connInfo.tcpConn.RemoteAddr.String() == nameServer.String() {
		// we have a connection to this nameserver, use it
		res.Protocol = "tcp"
		var addr *net.TCPAddr
		addr, err = net.ResolveTCPAddr("tcp", nameServer.String())
		if err != nil {
			return nil, nil, StatusError, fmt.Errorf("could not resolve TCP address %s: %v", nameServer.String(), err)
		}
		r, _, err = connInfo.tcpClient.ExchangeWithConnToContext(ctx, m, connInfo.tcpConn, addr)
		if err != nil && err.Error() == "EOF" {
			// EOF error means the connection was closed, we'll remove the connection (it'll be recreated on the next iteration)
			// and try again
			err = connInfo.tcpConn.Close()
			if err != nil {
				log.Errorf("error closing TCP connection: %v", err)
			}
			connInfo.tcpConn = nil
			r, err = exchangeWithNewConn(ctx, connInfo, connInfo.tcpClient, "tcp", m, nameServer)
		}
	} else {
		// no pre-existing connection, create an ephemeral one
		res.Protocol = "tcp"
		r, err = exchangeWithNewConn(ctx, connInfo, connInfo.tcpClient, "tcp", m, nameServer)
	}
	if err != nil || r == nil {
		if nerr, ok := err.(net.Error); ok {
			// Close the TCP connection on Error to prevent latent replies poisoning the connection.
			// See github.com/zmap/zdns/issues/602
			if connInfo != nil && connInfo.tcpConn != nil {
				connInfo.tcpConn.Close()
				connInfo.tcpConn = nil
			}
			if nerr.Timeout() {
				return &res, r, StatusTimeout, nil
			}
		}
		return &res, r, StatusError, err
	}

	return constructSingleQueryResultFromDNSMsg(&res, r)
}

// wireLookupUDP performs a DNS lookup on-the-wire over UDP with the given parameters
func wireLookupUDP(ctx context.Context, connInfo *ConnectionInfo, q Question, nameServer *NameServer, ednsOptions []dns.EDNS0, recursive, dnssec, checkingDisabled, authenticatedData, useEDNS bool) (*SingleQueryResult, *dns.Msg, Status, error) {
	res := SingleQueryResult{Answers: []any{}, Authorities: []any{}, Additionals: []any{}}
	res.Resolver = nameServer.String()
	res.Protocol = "udp"

	m := makeWireQuery(q, recursive, ednsOptions, dnssec, checkingDisabled, authenticatedData, useEDNS)

	var r *dns.Msg
	var err error

	if connInfo.udpConn != nil {
		var dst *net.UDPAddr
		dst, err = net.ResolveUDPAddr("udp", nameServer.String())
		if err != nil {
			return nil, nil, StatusError, errors.Wrapf(err, "could not resolve UDP address %s", nameServer.String())
		}
		r, _, err = connInfo.udpClient.ExchangeWithConnToContext(ctx, m, connInfo.udpConn, dst)
	} else {
		r, err = exchangeWithNewConn(ctx, connInfo, connInfo.udpClient, "udp", m, nameServer)
	}

	if r != nil && (r.Truncated || r.Rcode == dns.RcodeBadTrunc) {
		return &res, r, StatusTruncated, err
	}
	if err != nil || r == nil {
		if nerr, ok := err.(net.Error); ok {
			if nerr.Timeout() {
				return &res, r, StatusTimeout, nil
			}
		}
		return &res, r, StatusError, err
	}

	return constructSingleQueryResultFromDNSMsg(&res, r)
}

func makeWireQuery(q Question, recursive bool, ednsOptions []dns.EDNS0, dnssec, checkingDisabled, authenticatedData, useEDNS bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dotName(q.Name), q.Type)
	m.Question[0].Qclass = q.Class
	m.RecursionDesired = recursive
	m.CheckingDisabled = checkingDisabled
	m.AuthenticatedData = authenticatedData

	if useEDNS {
		m.SetEdns0(1232, dnssec)
		if ednsOpt := m.IsEdns0(); ednsOpt != nil {
			ednsOpt.Option = append(ednsOpt.Option, ednsOptions...)
		}
	}
	return m
}

func shouldRetryWithoutEDNS(response *dns.Msg, ednsOptions []dns.EDNS0, dnssec bool) bool {
	// RFC 6891 section 7 specifies FORMERR without an OPT record as the response
	// from a server that does not implement EDNS. Queries that require an EDNS
	// feature cannot be retried without changing their requested semantics.
	return response != nil &&
		response.Rcode == dns.RcodeFormatError &&
		response.IsEdns0() == nil &&
		!dnssec &&
		len(ednsOptions) == 0
}

// fills out all the fields in a SingleQueryResult from a dns.Msg directly.
func constructSingleQueryResultFromDNSMsg(res *SingleQueryResult, r *dns.Msg) (*SingleQueryResult, *dns.Msg, Status, error) {
	if r.Rcode != dns.RcodeSuccess {
		for _, ans := range r.Extra {
			inner := ParseAnswer(ans)
			if inner != nil {
				res.Additionals = append(res.Additionals, inner)
			}
		}
		return res, r, TranslateDNSErrorCode(r.Rcode), nil
	}

	res.Flags.Response = r.Response
	res.Flags.Opcode = r.Opcode
	res.Flags.Authoritative = r.Authoritative
	res.Flags.Truncated = r.Truncated
	res.Flags.RecursionDesired = r.RecursionDesired
	res.Flags.RecursionAvailable = r.RecursionAvailable
	res.Flags.Authenticated = r.AuthenticatedData
	res.Flags.CheckingDisabled = r.CheckingDisabled
	res.Flags.ErrorCode = r.Rcode

	for _, ans := range r.Answer {
		inner := ParseAnswer(ans)
		if inner != nil {
			res.Answers = append(res.Answers, inner)
		}
	}
	for _, ans := range r.Extra {
		inner := ParseAnswer(ans)
		if inner != nil {
			res.Additionals = append(res.Additionals, inner)
		}
	}
	for _, ans := range r.Ns {
		inner := ParseAnswer(ans)
		if inner != nil {
			res.Authorities = append(res.Authorities, inner)
		}
	}
	return res, r, StatusNoError, nil
}

// iterateOnAuthorities takes the authorities from the referrals of a nameserver, shuffles them, and iteratively tries to do a lookup against them.
// If one succeeds, we return without trying the others. If one fails, we iterate to the next.
func (r *Resolver) iterateOnAuthorities(ctx context.Context, qWithMeta *QuestionWithMetadata, depth int, result *SingleQueryResult, layer string, trace Trace) (*SingleQueryResult, Trace, Status, error) {
	if len(result.Authorities) == 0 {
		return nil, trace, StatusNoAuth, nil
	}

	// Shuffle authorities to try them in random order
	authorities := make([]any, len(result.Authorities))
	copy(authorities, result.Authorities)
	rand.Shuffle(len(authorities), func(i, j int) {
		authorities[i], authorities[j] = authorities[j], authorities[i]
	})

	for _, elem := range authorities {
		// Skip DNSSEC records
		switch elem.(type) {
		case DSAnswer, RRSIGAnswer, NSECAnswer, NSEC3Answer:
			continue
		}

		if util.HasCtxExpired(ctx) {
			return &SingleQueryResult{}, trace, StatusTimeout, nil
		}

		r.verboseLog(depth+1, "Trying Authority: ", elem)

		// Extract authority details
		ns, nsStatus, nextLayer, newTrace := r.extractAuthority(ctx, elem, layer, depth, result, trace)
		trace = newTrace
		r.verboseLog(depth+1, "Output from extract authorities: ", ns.String())

		if nsStatus == StatusIterTimeout {
			r.verboseLog(depth+2, "--> Hit iterative timeout")
			return &SingleQueryResult{}, trace, StatusIterTimeout, nil
		}

		if nsStatus != StatusNoError {
			newStatus, err := handleStatus(nsStatus, nil)
			if err != nil {
				r.verboseLog(depth+2, "--> Auth find failed for name ", qWithMeta.Q.Name, " with status: ", newStatus, " and error: ", err)
			} else {
				r.verboseLog(depth+2, "--> Auth find failed for name ", qWithMeta.Q.Name, " with status: ", newStatus)
			}
			continue
		}

		// Try iterative lookup immediately with this nameserver
		iterateResult, newTrace, status, err := r.iterativeLookup(ctx, qWithMeta, []NameServer{*ns}, depth+1, nextLayer, trace)
		trace = newTrace

		if status == StatusNoNeededGlue {
			r.verboseLog(depth+2, "--> Auth resolution of ", ns, " was unsuccessful. No glue to follow")
			continue
		}

		if isStatusAnswer(status) {
			r.verboseLog(depth+1, "--> Auth Resolution of ", ns, " success: ", status)
			return iterateResult, trace, status, err
		}

		r.verboseLog(depth+2, "--> Iterative resolution of ", qWithMeta.Q.Name, " at ", ns, " Failed: ", status)
	}

	// If we get here, all authorities failed
	r.verboseLog(depth+2, "--> No more authorities to try for name ", qWithMeta.Q.Name, ", terminating")
	return &SingleQueryResult{}, trace, StatusServFail, errors.New("no valid nameservers found or all lookups failed")
}

func (r *Resolver) extractAuthority(ctx context.Context, authority any, layer string, depth int, result *SingleQueryResult, trace Trace) (*NameServer, Status, string, Trace) {
	// Is it an answer
	ans, ok := authority.(Answer)
	if !ok {
		return nil, StatusFormErr, layer, trace
	}

	// Is the layering correct
	ok, layer = nameIsBeneath(ans.Name, layer)
	if !ok {
		return nil, StatusAuthFail, layer, trace
	}

	server := strings.TrimSuffix(ans.Answer, ".")

	// Short circuit a lookup from the glue
	// Normally this would be handled by caching, but we want to support following glue
	// that would normally be cache poison. Because it's "ok" and quite common
	res, status := checkGlue(server, result, r.ipVersionMode, r.iterationIPPreference)
	if status != StatusNoError {
		// Fall through to normal query
		var q QuestionWithMetadata
		q.Q.Name = server
		q.Q.Class = dns.ClassINET
		if r.ipVersionMode == IPv6Only {
			q.Q.Type = dns.TypeAAAA
		} else if r.ipVersionMode == IPv4OrIPv6 && r.iterationIPPreference == PreferIPv6 {
			q.Q.Type = dns.TypeAAAA
		} else if r.ipVersionMode == IPv4OrIPv6 && r.iterationIPPreference == NoPreference {
			// flip a coin to decide, user has no pref
			q.Q.Type = dns.TypeA
			if rand.Intn(2) == 0 {
				q.Q.Type = dns.TypeAAAA
			}
		} else {
			q.Q.Type = dns.TypeA
		}
		q.RetriesRemaining = &r.retriesRemaining

		// A/AAAA records for NSes are not on the chain of trust, so we don't need to validate DNSSEC
		// Doing this to save us some time (this can propagate A LOT of queries in certain cases)
		prevSecValue := r.shouldValidateDNSSEC
		r.shouldValidateDNSSEC = false
		res, trace, status, _ = r.iterativeLookup(ctx, &q, r.rootNameServers, depth+1, ".", trace)
		// If we're preferring A/AAAA iteration and got a failure, retry with the other
		canRetry := r.ipVersionMode == IPv4OrIPv6
		statusUnsuccessfulAndHaveTime := status != StatusNoError && !util.HasCtxExpired(ctx)
		if canRetry && statusUnsuccessfulAndHaveTime {
			// flip the query type
			if q.Q.Type == dns.TypeA {
				q.Q.Type = dns.TypeAAAA
			} else {
				q.Q.Type = dns.TypeA
			}
			q.RetriesRemaining = &r.retriesRemaining
			res, trace, status, _ = r.iterativeLookup(ctx, &q, r.rootNameServers, depth+1, ".", trace)
		}
		r.shouldValidateDNSSEC = prevSecValue
	}
	if status == StatusIterTimeout || status == StatusNoNeededGlue {
		return nil, status, "", trace
	}
	if status == StatusNoError {
		// XXX we don't actually check the question here
		for _, innerA := range res.Answers {
			innerAns, ok := innerA.(Answer)
			if !ok {
				continue
			}
			aRecordAndIPv4Ok := r.ipVersionMode != IPv6Only && innerAns.Type == "A"
			aaaaRecordAndIPv6Ok := r.ipVersionMode != IPv4Only && innerAns.Type == "AAAA"
			if aRecordAndIPv4Ok || aaaaRecordAndIPv6Ok {
				ns := new(NameServer)
				parsedIPString := strings.TrimSuffix(innerAns.Answer, ".")
				ns.IP = net.ParseIP(parsedIPString)
				ns.PopulateDefaultPort(r.dnsOverTLSEnabled, r.dnsOverHTTPSEnabled)
				ns.DomainName = server
				return ns, StatusNoError, layer, trace
			}
		}
	}
	return nil, StatusServFail, layer, trace
}

// CheckTxtRecords common function for all modules based on search in TXT record
func CheckTxtRecords(res *SingleQueryResult, status Status, regex *regexp.Regexp, err error) (string, Status, error) {
	if status != StatusNoError {
		return "", status, err
	}
	resString, err := FindTxtRecord(res, regex)
	if err != nil {
		status = StatusNoRecord
	} else {
		status = StatusNoError
	}
	return resString, status, err
}

func FindTxtRecord(res *SingleQueryResult, regex *regexp.Regexp) (string, error) {

	for _, a := range res.Answers {
		ans, _ := a.(Answer)
		if regex == nil || regex.MatchString(ans.Answer) {
			return ans.Answer, nil
		}
	}
	return "", errors.New("no such TXT record found")
}

// populateResults is a helper function to populate the candidateSet, cnameSet, and garbage maps to follow CNAMES
// These maps are keyed by the name and contain the relevant answers for that name
// candidateSet is a map of Answers that have a type matching the requested type.
// cnameSet is a map of Answers that are CNAME records
// dnameSet is a map of Answers that are DNAME records
// garbage is a map of Answers that are not of the requested type or CNAME records
// follows CNAME/DNAME and A/AAAA records to get all IPs for a given name
func populateResults(records []any, dnsType uint16, candidateSet map[string][]Answer, cnameSet map[string][]Answer, dnameSet map[string][]Answer, garbage map[string][]Answer) {
	var ans Answer
	var ok bool
	for _, a := range records {
		// filter only valid answers of requested type or CNAME (#163)
		if ans, ok = a.(Answer); !ok {
			continue
		}
		lowerCaseName := strings.ToLower(strings.TrimSuffix(ans.Name, "."))
		// Verify that the answer type matches requested type
		if VerifyAddress(ans.Type, ans.Answer) {
			ansType := dns.StringToType[ans.Type]
			// Either this record is the type we're looking for, or we're performing an ANY lookup and this isn't a
			// CNAME or DNAME (we'll need to follow those)
			if dnsType == ansType || (dns.TypeANY == dnsType && ansType != dns.TypeCNAME && ansType != dns.TypeDNAME) {
				candidateSet[lowerCaseName] = append(candidateSet[lowerCaseName], ans)
			} else if dns.TypeCNAME == ansType {
				cnameSet[lowerCaseName] = append(cnameSet[lowerCaseName], ans)
			} else if dns.TypeDNAME == ansType {
				dnameSet[lowerCaseName] = append(dnameSet[lowerCaseName], ans)
			} else {
				garbage[lowerCaseName] = append(garbage[lowerCaseName], ans)
			}
		} else {
			garbage[lowerCaseName] = append(garbage[lowerCaseName], ans)
		}
	}
}
