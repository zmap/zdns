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
	"math/rand"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/zmap/zcrypto/x509"
	"golang.org/x/time/rate"

	"github.com/pkg/errors"

	log "github.com/sirupsen/logrus"
	"github.com/zmap/dns"
	"github.com/zmap/zcrypto/tls"
	"github.com/zmap/zgrab2/lib/http"

	blacklist "github.com/zmap/zdns/v2/src/internal/safeblacklist"
	"github.com/zmap/zdns/v2/src/internal/util"
)

const (
	defaultTimeout               = 15 * time.Second // timeout for resolving a single name
	defaultIterativeTimeout      = 4 * time.Second  // timeout for single iteration in an iterative query
	defaultNetworkTimeout        = 2 * time.Second  // timeout for a single on-the-wire network call
	defaultTransportMode         = UDPOrTCP
	defaultShouldRecycleSockets  = true
	defaultLogVerbosity          = 3 // 1 = lowest, 5 = highest
	defaultRetries               = 1
	defaultMaxDepth              = 10
	defaultCheckingDisabledBit   = false // Sends DNS packets with the CD bit set
	defaultAuthenticatedDataBit  = false // Sends DNS packets with the AD bit set
	defaultNameServerModeEnabled = false // Treats input as nameservers to query with a static query rather than queries to send to a static name server
	defaultFollowCNAMEs          = true  // Follow CNAMEs/DNAMEs in iterative queries
	defaultCacheSize             = 10000
	defaultShouldTrace           = false
	defaultDNSSECEnabled         = false
	defaultShouldValidateDNSSEC  = false
	defaultIPVersionMode         = IPv4Only
	defaultIterationIPPreference = PreferIPv4
	DefaultNameServerConfigFile  = "/etc/resolv.conf"
	defaultLookupAllNameServers  = false
	DefaultLoopbackIPv4Addr      = "127.0.0.1"
	DefaultLoopbackIPv6Addr      = "::1"
)

// ResolverConfig is a struct that holds all the configuration options for a Resolver. It is used to create a new Resolver.
type ResolverConfig struct {
	Cache        *Cache
	CacheSize    int // don't use both cache and cacheSize
	RateLimiter  NameServerRateLimiter
	LookupClient Lookuper // either a functional or mock Lookuper client for testing
	Dialer       Dialer   // opens connections to name servers, defaults to dialing over the real network. Override to fake the network in tests

	// NameServerHealth, if set, prefers name servers that have been responding when choosing which to query. It should
	// be shared by all threads, like Cache and RateLimiter. nil chooses uniformly at random.
	NameServerHealth NameServerHealthTracker

	Blacklist *blacklist.SafeBlacklist

	LocalAddrsV4 []net.IP // ipv4 local addresses to use for connections, one will be selected at random for the resolver
	LocalAddrsV6 []net.IP // ipv6 local addresses to use for connections, one will be selected at random for the resolver

	Retries  int
	LogLevel log.Level

	TransportMode         TransportMode
	IPVersionMode         IPVersionMode
	IterationIPPreference IterationIPPreference // preference for IPv4 or IPv6 lookups in iterative queries
	ShouldRecycleSockets  bool

	IterativeTimeout      time.Duration // applicable to iterative queries only, timeout for a single iteration step
	NetworkTimeout        time.Duration // timeout for a single on-the-wire network call
	Timeout               time.Duration // timeout for the resolution of a single name
	MaxDepth              int
	ExternalNameServersV4 []NameServer // v4 name servers used for external lookups. Be sure lookup host has IPv4 capability as we don't check to avoid having ZDNS make unexpected outbound connections
	ExternalNameServersV6 []NameServer // v6 name servers used for external lookups. Be sure lookup host has IPv6 capability as we don't check to avoid having ZDNS make unexpected outbound connections
	RootNameServersV4     []NameServer // v4 root servers used for iterative lookups. Be sure lookup host has IPv4 capability as we don't check to avoid having ZDNS make unexpected outbound connections
	RootNameServersV6     []NameServer // v6 root servers used for iterative lookups. Be sure lookup host has IPv6 capability as we don't check to avoid having ZDNS make unexpected outbound connections
	LookupAllNameServers  bool         // perform the lookup via all the nameservers for the name
	AllNameServersAllIPs  bool         // For a given NS, query all of it's IPs. If false, we'll only query one A or AAAA record for a given NS name.
	FollowCNAMEs          bool         // whether iterative lookups should follow CNAMEs/DNAMEs
	DNSConfigFilePath     string       // path to the DNS config file, ex: /etc/resolv.conf

	DNSSecEnabled        bool
	ShouldValidateDNSSEC bool           // whether to validate DNSSEC
	DNSOverHTTPS         bool           // whether to use DNS over HTTPS for External Lookups, n/a to Iterative Lookups
	DNSOverTLS           bool           // whether to use DNS over TLS for External Lookups, n/a to Iterative Lookups
	RootCAs              *x509.CertPool // Root CAs for DoT/DoH Server Verification
	VerifyServerCert     bool           // Verify server certificates for DoT/DoH
	HTTPSClientIPv4      *http.Client   // for DoH, per docs should be shared amongst requests
	HTTPSClientIPv6      *http.Client   // for DoH, per docs should be shared amongst requests
	EdnsOptions          []dns.EDNS0
	CheckingDisabledBit  bool
	AuthenticatedDataBit bool
}

// Validate checks if the ResolverConfig is valid, returns an error describing the issue if it is not.
// This function should not modify the config
func (rc *ResolverConfig) Validate() error {
	if isValid, reason := rc.TransportMode.isValid(); !isValid {
		return fmt.Errorf("invalid transport mode: %s", reason)
	}
	if isValid, reason := rc.IPVersionMode.IsValid(); !isValid {
		return fmt.Errorf("invalid IP version mode: %s", reason)
	}
	if rc.Cache != nil && rc.CacheSize != 0 {
		return errors.New("cannot use both cache and cacheSize")
	}

	if rc.TransportMode == UDPOnly && rc.DNSOverHTTPS {
		return errors.New("cannot use DNS over HTTPS with UDP only transport mode")
	}

	if rc.DNSOverTLS && rc.DNSOverHTTPS {
		return errors.New("cannot use both DNS over TLS and DNS over HTTPS")
	}

	if rc.VerifyServerCert && (rc.RootCAs == nil || rc.RootCAs.Size() == 0) {
		return errors.New("cannot verify server certificates without root CAs")
	}

	// External Nameservers
	if rc.IPVersionMode != IPv6Only && len(rc.ExternalNameServersV4) == 0 {
		// If IPv4 is supported, we require at least one IPv4 external nameserver
		return errors.New("must have at least one external IPv4 name server if IPv4 mode is enabled. Use IPv6-only if you don't have IPv4 nameservers")
	}
	if rc.IPVersionMode != IPv4Only && len(rc.ExternalNameServersV6) == 0 {
		// If IPv6 is supported, we require at least one IPv6 external nameserver
		return errors.New("must have at least one external IPv6 name server if IPv6 mode is enabled. Use IPv4-only if you don't have IPv6 nameservers")
	}

	// Validate all nameservers have ports and are valid IPs
	for _, ns := range slices.Concat(rc.ExternalNameServersV4, rc.ExternalNameServersV6) {
		if isValid, reason := ns.IsValid(); !isValid {
			return fmt.Errorf("invalid external name server: %s", reason)
		}
	}
	// Root Nameservers
	if rc.IPVersionMode != IPv6Only && len(rc.RootNameServersV4) == 0 {
		// If IPv4 is supported, we require at least one IPv4 root nameserver
		return errors.New("must have at least one root IPv4 name server if IPv4 mode is enabled")
	}
	if rc.IPVersionMode != IPv4Only && len(rc.RootNameServersV6) == 0 {
		// If IPv6 is supported, we require at least one IPv6 root nameserver
		return errors.New("must have at least one root IPv6 name server if IPv6 mode is enabled")
	}

	// Validate all nameservers have ports and are valid IPs
	for _, ns := range slices.Concat(rc.RootNameServersV4, rc.RootNameServersV6) {
		if isValid, reason := ns.IsValid(); !isValid {
			return fmt.Errorf("invalid root name server: %s", reason)
		}
	}

	// Validate all local addresses are valid IPs
	for _, ip := range slices.Concat(rc.LocalAddrsV4, rc.LocalAddrsV6) {
		if ip == nil {
			return errors.New("local address cannot be nil")
		}
		if ip.To4() == nil && ip.To16() == nil {
			return fmt.Errorf("invalid local address: %v", ip)
		}
	}

	// Validate IPv4 local addresses are IPv4
	for _, ip := range rc.LocalAddrsV4 {
		if ip.To4() == nil {
			return fmt.Errorf("local address is not IPv4: %v", ip)
		}
	}

	// Validate IPv6 local addresses are IPv6
	for _, ip := range rc.LocalAddrsV6 {
		if !util.IsIPv6(&ip) {
			return fmt.Errorf("IPv6 local address (%v) is not IPv6", ip)
		}
	}

	// Ensure no IPv6 link-local/multicast local addresses are used
	for _, ip := range rc.LocalAddrsV6 {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return fmt.Errorf("link-local IPv6 local addresses are not supported: %v", ip)
		}
	}

	// Ensure no IPv6 link-local/multicast external/root nameservers are used
	for _, ns := range slices.Concat(rc.ExternalNameServersV6, rc.RootNameServersV6) {
		if ns.IP.IsLinkLocalUnicast() || ns.IP.IsLinkLocalMulticast() {
			return fmt.Errorf("link-local IPv6 external/root nameservers are not supported: %v", ns.IP)
		}
	}

	if rc.AllNameServersAllIPs && !rc.LookupAllNameServers {
		return errors.New("if looking up all name servers on all ips, must enable LookupAllNameServers")
	}
	return nil
}

func (rc *ResolverConfig) PrintInfo() {
	localAddrs := slices.Concat(rc.LocalAddrsV4, rc.LocalAddrsV4)
	if len(localAddrs) > 0 {
		log.Infof("using local addresses: %v", slices.Concat(rc.LocalAddrsV4, rc.LocalAddrsV6))
	}
	externalNameServers := slices.Concat(rc.ExternalNameServersV4, rc.ExternalNameServersV6)
	rootNameServers := slices.Concat(rc.RootNameServersV4, rc.RootNameServersV6)
	externalNameServerStrings := make([]string, 0, len(externalNameServers))
	rootNameServerStrings := make([]string, 0, len(rootNameServers))
	for _, ns := range externalNameServers {
		externalNameServerStrings = append(externalNameServerStrings, ns.String())
	}
	for _, ns := range rootNameServers {
		rootNameServerStrings = append(rootNameServerStrings, ns.String())
	}
	log.Infof("for non-iterative lookups, using external nameservers: %s", strings.Join(externalNameServerStrings, ", "))
	log.Infof("for iterative lookups, using nameservers: %s", strings.Join(rootNameServerStrings, ", "))
}

// NewResolverConfig creates a new ResolverConfig with default values.
func NewResolverConfig() *ResolverConfig {
	c := new(Cache)
	c.Init(defaultCacheSize)
	return &ResolverConfig{
		LookupClient: LookupClient{},
		Cache:        c,
		RateLimiter:  NewNameServerRateLimiter(rate.Inf, rate.Inf),

		Blacklist:             blacklist.New(),
		LocalAddrsV4:          []net.IP{},
		LocalAddrsV6:          []net.IP{},
		ExternalNameServersV4: DefaultExternalResolversV4,
		ExternalNameServersV6: DefaultExternalResolversV6,
		RootNameServersV4:     RootServersV4,
		RootNameServersV6:     RootServersV6,

		TransportMode:         defaultTransportMode,
		IPVersionMode:         defaultIPVersionMode,
		IterationIPPreference: defaultIterationIPPreference,
		ShouldRecycleSockets:  defaultShouldRecycleSockets,
		FollowCNAMEs:          defaultFollowCNAMEs,

		Retries:  defaultRetries,
		LogLevel: defaultLogVerbosity,

		Timeout:          defaultTimeout,
		IterativeTimeout: defaultIterativeTimeout,
		NetworkTimeout:   defaultNetworkTimeout,
		MaxDepth:         defaultMaxDepth,

		DNSSecEnabled:        defaultDNSSECEnabled,
		ShouldValidateDNSSEC: defaultShouldValidateDNSSEC,
		CheckingDisabledBit:  defaultCheckingDisabledBit,
		AuthenticatedDataBit: defaultAuthenticatedDataBit,
	}
}

type ConnectionInfo struct {
	udpClient    *dns.Client
	tcpClient    *dns.Client
	udpConn      *dns.Conn            // for socket re-use with UDP
	tcpConn      *dns.Conn            // for socket re-use with TCP
	httpsClient  *http.Client         // for DoH
	tlsConn      *dns.Conn            // for DoT
	tlsQuery     string               // for DoT, last query sent
	tlsQueryID   uint16               // for DoT, message ID of the last query
	tlsHandshake *tls.ServerHandshake // for DoT, used to print TLS handshake to user
	localAddr    net.IP
	dialer       Dialer // opens new connections to name servers
}

// Close attempts to close any and all open connections
func (c *ConnectionInfo) Close() error {
	errStrs := []string{}
	if c.udpConn != nil {
		if err := c.udpConn.Close(); err != nil {
			errStrs = append(errStrs, fmt.Sprintf("error closing UDP connection: %v", err))
		}
	}
	if c.tcpConn != nil {
		if err := c.tcpConn.Close(); err != nil {
			errStrs = append(errStrs, fmt.Sprintf("error closing TCP connection: %v", err))
		}
	}
	if c.tlsConn != nil {
		if err := c.tlsConn.Close(); err != nil {
			errStrs = append(errStrs, fmt.Sprintf("error closing TLS connection: %v", err))
		}
	}
	if len(errStrs) > 0 {
		return errors.New(strings.Join(errStrs, "; "))
	}
	return nil
}

// Resolver is a struct that holds the state of a DNS resolver. It is used to perform DNS lookups.
type Resolver struct {
	cache        *Cache
	rateLimit    NameServerRateLimiter
	nsHealth     NameServerHealthTracker
	lookupClient Lookuper // either a functional or mock Lookuper client for testing
	dialer       Dialer   // opens connections to name servers

	blacklist                   *blacklist.SafeBlacklist
	userPreferredIPv4LocalAddrs []net.IP        // user-supplied local IPv4 addresses, we'll prefer to use these
	userPreferredIPv6LocalAddrs []net.IP        // user-supplied local IPv6 addresses, we'll prefer to use these
	connInfoIPv4Internet        *ConnectionInfo // used for IPv4 lookups to Internet-facing nameservers
	connInfoIPv6Internet        *ConnectionInfo // used for IPv6 lookups to Internet-facing nameservers
	connInfoIPv4Loopback        *ConnectionInfo // used for IPv4 lookups to loopback nameservers
	connInfoIPv6Loopback        *ConnectionInfo // used for IPv6 lookups to loopback nameservers

	retries          int               // constant, configured max number of retries
	retriesRemaining int               // number of retries left in the current lookup
	pendingQueries   map[Question]bool // map of pending queries, to prevent cyclic queries
	logLevel         log.Level

	transportMode         TransportMode
	ipVersionMode         IPVersionMode
	iterationIPPreference IterationIPPreference
	shouldRecycleSockets  bool // if we should keep persistent TCP/UDP sockets or create a new connection each lookup

	networkTimeout             time.Duration // timeout for a single on-the-wire network call
	iterativeTimeout           time.Duration // timeout for a layer of the iterative lookup
	timeout                    time.Duration // timeout for the entire name lookup
	maxDepth                   int
	externalNameServers        []NameServer // name servers used by external lookups (either OS or user specified)
	rootNameServers            []NameServer // root servers used for iterative lookups
	lastUsedExternalNameServer *NameServer  // the last external name server used for an external lookup
	lookupAllNameServers       bool
	lookupAllNameServersAllIPs bool
	followCNAMEs               bool // whether iterative lookups should follow CNAMEs/DNAMEs

	dnsSecEnabled        bool
	shouldValidateDNSSEC bool             // whether to validate DNSSEC
	validator            *dNSSECValidator // DNSSEC validator for the current lookup

	dnsOverHTTPSEnabled  bool           // whether to use DNS over HTTPS for External Lookups, n/a to Iterative Lookups
	dnsOverTLSEnabled    bool           // whether to use DNS over TLS for External Lookups, n/a to Iterative Lookups
	rootCAs              *x509.CertPool // Root CAs for DoT/DoH Server Verification
	verifyServerCert     bool           // Verify server certificates for DoT/DoH
	ednsOptions          []dns.EDNS0
	checkingDisabledBit  bool
	authenticatedDataBit bool
	isClosed             bool // true if the resolver has been closed, lookup will panic if called after Close
}

// InitResolver creates a new Resolver struct using the ResolverConfig. The Resolver is used to perform DNS lookups.
// It is safe to create multiple Resolvers with the same ResolverConfig but each resolver should perform only one lookup at a time.
// Returns a Resolver ptr and any error that occurred
func InitResolver(config *ResolverConfig) (*Resolver, error) {
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid resolver config: %w", err)
	}
	var c *Cache
	if config.CacheSize != 0 {
		c = new(Cache)
		c.Init(config.CacheSize)
	} else if config.Cache != nil {
		c = config.Cache
	} else {
		c = new(Cache)
		c.Init(defaultCacheSize)
	}
	// copy relevant all values from config to resolver
	r := &Resolver{
		cache:        c,
		rateLimit:    config.RateLimiter,
		nsHealth:     config.NameServerHealth,
		lookupClient: config.LookupClient,
		dialer:       config.Dialer,

		blacklist: config.Blacklist,

		retries:                    config.Retries,
		logLevel:                   config.LogLevel,
		pendingQueries:             make(map[Question]bool),
		lookupAllNameServers:       config.LookupAllNameServers,
		lookupAllNameServersAllIPs: config.AllNameServersAllIPs,

		transportMode:         config.TransportMode,
		ipVersionMode:         config.IPVersionMode,
		iterationIPPreference: config.IterationIPPreference,
		shouldRecycleSockets:  config.ShouldRecycleSockets,
		followCNAMEs:          config.FollowCNAMEs,

		timeout: config.Timeout,

		dnsOverHTTPSEnabled:  config.DNSOverHTTPS,
		dnsOverTLSEnabled:    config.DNSOverTLS,
		rootCAs:              config.RootCAs,
		verifyServerCert:     config.VerifyServerCert,
		dnsSecEnabled:        config.DNSSecEnabled,
		shouldValidateDNSSEC: config.ShouldValidateDNSSEC,
		ednsOptions:          config.EdnsOptions,
		checkingDisabledBit:  config.CheckingDisabledBit,
		authenticatedDataBit: config.AuthenticatedDataBit,
	}
	log.SetLevel(r.logLevel)
	// Deep copy local address so Resolver is independent of the config
	r.userPreferredIPv4LocalAddrs = DeepCopyIPs(config.LocalAddrsV4)
	r.userPreferredIPv6LocalAddrs = DeepCopyIPs(config.LocalAddrsV6)
	// need to deep-copy here so we're not reliant on the state of the resolver config post-resolver creation
	r.externalNameServers = make([]NameServer, 0, len(config.ExternalNameServersV4)+len(config.ExternalNameServersV6))
	if config.IPVersionMode == IPv4Only || config.IPVersionMode == IPv4OrIPv6 {
		// copy over IPv4 nameservers
		for _, ns := range config.ExternalNameServersV4 {
			r.externalNameServers = append(r.externalNameServers, *ns.DeepCopy())
		}
	}
	if config.IPVersionMode == IPv6Only || config.IPVersionMode == IPv4OrIPv6 {
		// copy over IPv6 nameservers
		for _, ns := range config.ExternalNameServersV6 {
			r.externalNameServers = append(r.externalNameServers, *ns.DeepCopy())
		}
	}
	r.networkTimeout = config.NetworkTimeout
	if r.dialer == nil {
		r.dialer = netDialer{timeout: r.networkTimeout}
	}
	r.iterativeTimeout = config.IterativeTimeout
	r.maxDepth = config.MaxDepth
	r.rootNameServers = make([]NameServer, 0, len(config.RootNameServersV4)+len(config.RootNameServersV6))
	if r.ipVersionMode.SupportsIPv4() && len(config.RootNameServersV4) == 0 {
		// add IPv4 root servers
		for _, ns := range RootServersV4 {
			r.rootNameServers = append(r.rootNameServers, *ns.DeepCopy())
		}
	} else if r.ipVersionMode.SupportsIPv4() {
		for _, ns := range config.RootNameServersV4 {
			r.rootNameServers = append(r.rootNameServers, *ns.DeepCopy())
		}
	}
	if r.ipVersionMode.SupportsIPv6() && len(config.RootNameServersV6) == 0 {
		// add IPv6 root servers
		for _, ns := range RootServersV6 {
			r.rootNameServers = append(r.rootNameServers, *ns.DeepCopy())
		}
	} else if r.ipVersionMode.SupportsIPv6() {
		for _, ns := range config.RootNameServersV6 {
			r.rootNameServers = append(r.rootNameServers, *ns.DeepCopy())
		}
	}
	return r, nil
}

// getConnectionInfo uses the name server to determine if a loopback vs. non-loopback or IPv4/v6 connection should be used
// If the Resolver does not have a connection info for the name server, it will create one.
// ConnectionInfo objects are created on an as-needed basis
func (r *Resolver) getConnectionInfo(nameServer *NameServer) (*ConnectionInfo, error) {
	// what local addresses should we use?
	isNSIPv6 := util.IsIPv6(&nameServer.IP)
	isNSLoopback := nameServer.IP.IsLoopback()
	// check if we have a pre-existing udpConn info
	var existingConnInfo *ConnectionInfo
	if isNSIPv6 && isNSLoopback && r.connInfoIPv6Loopback != nil {
		existingConnInfo = r.connInfoIPv6Loopback
	} else if isNSIPv6 && !isNSLoopback && r.connInfoIPv6Internet != nil {
		existingConnInfo = r.connInfoIPv6Internet
	} else if !isNSIPv6 && isNSLoopback && r.connInfoIPv4Loopback != nil {
		existingConnInfo = r.connInfoIPv4Loopback
	} else if !isNSIPv6 && !isNSLoopback && r.connInfoIPv4Internet != nil {
		// must be IPv4 non-loopback
		existingConnInfo = r.connInfoIPv4Internet
	}
	if existingConnInfo != nil {
		if r.dnsOverHTTPSEnabled && existingConnInfo.httpsClient != nil {
			return existingConnInfo, nil
		} else if r.dnsOverTLSEnabled && existingConnInfo.tlsConn != nil {
			return existingConnInfo, nil
		} else if (r.transportMode == UDPOnly || r.transportMode == UDPOrTCP) && r.shouldRecycleSockets && existingConnInfo.udpConn != nil {
			return existingConnInfo, nil
		} else if r.transportMode == TCPOnly && r.shouldRecycleSockets && existingConnInfo.tcpConn != nil {
			return existingConnInfo, nil
		}
		// if we've fallen out here, it means we don't want to use this connection, we'll close it and open a new one
		if err := existingConnInfo.Close(); err != nil {
			return nil, fmt.Errorf("error closing existing connection info: %v", err)
		}
	}

	// no existing ConnInfo, create a new one
	// r.localAddrs contain either user-supplied or default local addresses
	// If one satisfying our conditions is available, use it.
	var userIPs []net.IP
	if isNSIPv6 {
		userIPs = r.userPreferredIPv6LocalAddrs
	} else {
		userIPs = r.userPreferredIPv4LocalAddrs
	}
	// Shuffle the slice in random order so that we don't always use the same local address
	rand.Shuffle(len(userIPs), func(i, j int) {
		userIPs[i], userIPs[j] = userIPs[j], userIPs[i]
	})
	var localAddr *net.IP
	for _, ip := range userIPs {
		if isNSLoopback == ip.IsLoopback() {
			localAddr = &ip
			break
		}
	}

	if localAddr == nil {
		// none of the user-supplied IPs match the conditions, we need to select one
		if isNSLoopback && isNSIPv6 {
			ip := net.ParseIP(DefaultLoopbackIPv6Addr)
			localAddr = &ip
		} else if isNSLoopback {
			ip := net.ParseIP(DefaultLoopbackIPv4Addr)
			localAddr = &ip
		} else {
			// non-loopback, attempt to reach the nameserver from the internet and get the local addr. used
			conn, err := net.Dial("udp", nameServer.String())
			if err != nil {
				return nil, fmt.Errorf("unable to find default IP address to open socket: %w", err)
			}

			localUDPAddr, ok := conn.LocalAddr().(*net.UDPAddr)
			if !ok {
				return nil, errors.New("unable to get local address from connection")
			}
			localAddr = &localUDPAddr.IP

			// cleanup socket
			if err = conn.Close(); err != nil {
				log.Error("unable to close test connection to nameserver: ", err)
			}
		}
		if localAddr != nil {
			if (len(r.userPreferredIPv4LocalAddrs) > 0 && localAddr.To4() != nil) || (len(r.userPreferredIPv6LocalAddrs) > 0 && util.IsIPv6(localAddr)) {
				// the user provided a local addr. explicitly that won't work, error
				// In rare cases, a NS for a name can point at a local address. While obviously not resolveable, we shouldn't kill the ZDNS process.
				// Return an error and move on
				return nil, fmt.Errorf("none of the user-supplied local addresses (%v) could connect to name server %s", userIPs, nameServer.String())
			}
			// user didn't explicitly provide a local addr, this is just a default. Info level so as not to alarm the user
			log.Infof("none of the default local addresses could connect to name server %s, using local address %s", nameServer.String(), localAddr.String())
		}
	}
	if localAddr == nil {
		return nil, fmt.Errorf("unable to find local address for connection to nameserver %s", nameServer.String())
	}
	connInfo := &ConnectionInfo{
		localAddr: *localAddr,
		dialer:    r.dialer,
	}
	usingUDP := r.transportMode == UDPOrTCP || r.transportMode == UDPOnly
	if usingUDP && r.shouldRecycleSockets {
		// create persistent connection
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: connInfo.localAddr})
		if err != nil {
			return nil, fmt.Errorf("unable to create UDP connection: %w", err)
		}
		connInfo.udpConn = new(dns.Conn)
		connInfo.udpConn.Conn = conn
	}

	if usingUDP {
		connInfo.udpClient = new(dns.Client)
		connInfo.udpClient.Timeout = r.networkTimeout
	}
	usingTCP := r.transportMode == UDPOrTCP || r.transportMode == TCPOnly
	if usingTCP {
		connInfo.tcpClient = new(dns.Client)
		connInfo.tcpClient.Net = "tcp"
		connInfo.tcpClient.Timeout = r.networkTimeout
	}
	if r.transportMode == TCPOnly && r.shouldRecycleSockets {
		if connInfo.tcpConn == nil || connInfo.tcpConn.RemoteAddr == nil || connInfo.tcpConn.RemoteAddr.String() != nameServer.String() {
			// need to re-handshake
			err := getNewTCPConn(nameServer, connInfo)
			if err != nil {
				return nil, errors.Wrap(err, "unable to create TCP connection")
			}
		}
	}
	if r.dnsOverHTTPSEnabled {
		// Create a http.Client with the custom transport
		connInfo.httpsClient = &http.Client{
			UserAgent: "zdns/" + ZDNSVersion,
			Transport: &http.Transport{
				DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					localTCPAddr := &net.TCPAddr{
						IP:   net.ParseIP(connInfo.localAddr.String()),
						Port: 0,
					}

					// Custom dialer with local address binding
					dialer := &net.Dialer{
						KeepAlive: 30 * time.Second,
						LocalAddr: localTCPAddr,
					}
					conn, err := dialer.DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					var tlsConn *tls.Conn
					if len(nameServer.DomainName) != 0 && r.verifyServerCert {
						// domain name provided, we can verify the server's certificate
						tlsConn = tls.Client(conn, &tls.Config{
							InsecureSkipVerify: false,
							RootCAs:            r.rootCAs,
							ServerName:         nameServer.DomainName,
						})
					} else {
						// If no name is provided, we can't verify the server's certificate
						tlsConn = tls.Client(conn, &tls.Config{
							InsecureSkipVerify: true,
						})
					}
					err = tlsConn.Handshake()
					if err != nil {
						conn.Close()
						return nil, err
					}
					// Clear the deadline after handshake; per-request deadlines are set via req.WithContext.
					if err = tlsConn.SetDeadline(time.Time{}); err != nil {
						tlsConn.Close()
						return nil, err
					}
					return tlsConn, nil
				},
			},
			Timeout: r.timeout,
		}
	}
	// save the connection info for future use
	if isNSIPv6 && isNSLoopback {
		r.connInfoIPv6Loopback = connInfo
	} else if isNSIPv6 {
		r.connInfoIPv6Internet = connInfo
	} else if isNSLoopback {
		r.connInfoIPv4Loopback = connInfo
	} else {
		r.connInfoIPv4Internet = connInfo
	}
	return connInfo, nil
}

func getNewTCPConn(nameServer *NameServer, connInfo *ConnectionInfo) error {
	// close any existing TCP connection
	if connInfo.tcpConn != nil {
		if err := connInfo.tcpConn.Close(); err != nil {
			return fmt.Errorf("error closing existing TCP connection: %w", err)
		}
	}
	// create persistent TCP connection to nameserver
	// the dial is bounded by the Dialer's timeout, otherwise an unresponsive nameserver blocks until the OS connect timeout (75s on macOS)
	conn, err := connInfo.dialer.DialContext(context.Background(), "tcp", connInfo.localAddr, nameServer.String())
	if err != nil {
		return fmt.Errorf("unable to create TCP connection for nameserver %s: %w", nameServer.String(), err)
	}
	connInfo.tcpConn = new(dns.Conn)
	connInfo.tcpConn.Conn = conn
	connInfo.tcpConn.RemoteAddr = &net.TCPAddr{IP: nameServer.IP, Port: int(nameServer.Port)}
	return nil
}

// ExternalLookup performs a single lookup of a DNS question, q,  against an external name server.
// dstServer, (ex: '1.1.1.1:53') can be set to over-ride the nameservers defined in the ResolverConfig.
// If dstServer is not  specified (ie. is an empty string), a random external name server will be used from the resolver's list of external name servers.
// Thread-safety note: It is UNSAFE to use the same Resolver object to perform multiple lookups concurrently. If you need to perform
// multiple lookups concurrently, create a new Resolver object for each concurrent lookup.
// Returns the result of the lookup, the trace of the lookup (what each nameserver along the lookup returned), the
// status of the lookup, and any error that occurred.
func (r *Resolver) ExternalLookup(ctx context.Context, q *Question, dstServer *NameServer) (*SingleQueryResult, Trace, Status, error) {
	if r.isClosed {
		log.Fatal("resolver has been closed, cannot perform lookup")
	}
	// Bound the complete external lookup separately from each on-wire operation.
	// cachedLookup applies networkTimeout to individual attempts, including EDNS fallback.
	ctx, cancelFn := context.WithTimeout(ctx, r.timeout)
	defer cancelFn()
	// If dstServer is not provided, AND we're in HTTPS/TLS/TCP mode, AND we have a pre-existing external name server, use it
	if dstServer == nil && r.lastUsedExternalNameServer == nil {
		dstServer = r.randomExternalNameServer()
		log.Info("no name server provided for external lookup, using  random external name server: ", dstServer)
	} else if dstServer == nil {
		dstServer = r.lastUsedExternalNameServer
		log.Info("no name server provided for external lookup, using last external name server: ", dstServer)
	}
	dstServer.PopulateDefaultPort(r.dnsOverTLSEnabled, r.dnsOverHTTPSEnabled)
	if isValid, reason := dstServer.IsValid(); !isValid {
		return nil, nil, StatusIllegalInput, fmt.Errorf("destination server %s is invalid: %s", dstServer.String(), reason)
	}
	// dstServer has been validated and has a port, continue with lookup
	r.lastUsedExternalNameServer = dstServer
	lookup, trace, status, err := r.lookupClient.DoDstServersLookup(ctx, r, *q, []NameServer{*dstServer}, false)
	return lookup, trace, status, err
}

// IterativeLookup performs a single iterative lookup of a DNS question, q,  against a root name server. Iterative lookups
// follow nameservers from the root to the authoritative nameserver for the query.
// Thread-safety note: It is UNSAFE to use the same Resolver object to perform multiple lookups concurrently. If you need to perform
// multiple lookups concurrently, create a new Resolver object for each concurrent lookup.
// Returns the result of the lookup, the trace of the lookup (what each nameserver along the lookup returned), the
// status of the lookup, and any error that occurred.
func (r *Resolver) IterativeLookup(ctx context.Context, q *Question) (*SingleQueryResult, Trace, Status, error) {
	if r.isClosed {
		log.Fatal("resolver has been closed, cannot perform lookup")
	}
	ctx, cancelFn := context.WithTimeout(ctx, r.timeout)
	defer cancelFn()
	return r.lookupClient.DoDstServersLookup(ctx, r, *q, r.rootNameServers, true)
}

// Close cleans up any resources used by the resolver. This should be called when the resolver is no longer needed.
// Lookup will panic if called after Close.
func (r *Resolver) Close() {
	if r.connInfoIPv4Internet != nil {
		if r.connInfoIPv4Internet.udpConn != nil {
			if err := r.connInfoIPv4Internet.udpConn.Close(); err != nil {
				log.Errorf("error closing UDP IPv4 connection: %v", err)
			}
		}
		if r.connInfoIPv4Internet.tcpConn != nil {
			if err := r.connInfoIPv4Internet.tcpConn.Close(); err != nil {
				log.Errorf("error closing TCP IPv4 connection: %v", err)
			}
		}
	}
	if r.connInfoIPv6Internet != nil {
		if r.connInfoIPv6Internet.udpConn != nil {
			if err := r.connInfoIPv6Internet.udpConn.Close(); err != nil {
				log.Errorf("error closing UDP IPv6 connection: %v", err)
			}
		}
		if r.connInfoIPv6Internet.tcpConn != nil {
			if err := r.connInfoIPv6Internet.tcpConn.Close(); err != nil {
				log.Errorf("error closing TCP IPv6 connection: %v", err)
			}
		}
	}
	if r.connInfoIPv4Loopback != nil {
		if r.connInfoIPv4Loopback.udpConn != nil {
			if err := r.connInfoIPv4Loopback.udpConn.Close(); err != nil {
				log.Errorf("error closing IPv4 UDP loopback connection: %v", err)
			}
		}
		if r.connInfoIPv4Loopback.tcpConn != nil {
			if err := r.connInfoIPv4Loopback.tcpConn.Close(); err != nil {
				log.Errorf("error closing IPv4 TCP loopback connection: %v", err)
			}
		}
	}
	if r.connInfoIPv6Loopback != nil {
		if r.connInfoIPv6Loopback.udpConn != nil {
			if err := r.connInfoIPv6Loopback.udpConn.Close(); err != nil {
				log.Errorf("error closing IPv6 UDP loopback connection: %v", err)
			}
		}
		if r.connInfoIPv6Loopback.tcpConn != nil {
			if err := r.connInfoIPv6Loopback.tcpConn.Close(); err != nil {
				log.Errorf("error closing IPv6 TCP loopback connection: %v", err)
			}
		}
	}
}

func (r *Resolver) randomExternalNameServer() *NameServer {
	l := len(r.externalNameServers)
	if r.externalNameServers == nil || l == 0 {
		log.Fatal("no external name servers specified")
	}
	return &r.externalNameServers[rand.Intn(l)]
}

func (r *Resolver) verboseLog(depth int, args ...any) {
	// the makeVerbosePrefix function is expensive, only call it if we're going to log
	if log.GetLevel() >= log.DebugLevel {
		log.Debug(makeVerbosePrefix(depth), args)
	}
}
