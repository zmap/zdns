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

package iohandlers

import (
	"bufio"
	"context"
	"os"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
	"github.com/zmap/dns"

	"github.com/zmap/zdns/v2/src/internal/util"
)

type ZoneFileInputHandler struct {
	filepath       string
	includeTargets bool
}

func NewZoneFileInputHandler(filepath string, includeTargets bool) *ZoneFileInputHandler {
	return &ZoneFileInputHandler{
		filepath:       filepath,
		includeTargets: includeTargets,
	}
}

// isZoneTTL reports whether field is a master-file TTL: a number of
// seconds, optionally with unit suffixes (e.g. 3600, 1h, 1d12h).
func isZoneTTL(field string) bool {
	if field == "" {
		return false
	}
	digits := false
	for _, r := range field {
		switch {
		case r >= '0' && r <= '9':
			digits = true
		case digits && strings.ContainsRune("smhdwSMHDW", r):
			digits = false
		default:
			return false
		}
	}
	return true
}

// isZoneClass reports whether field is a DNS class mnemonic.
func isZoneClass(field string) bool {
	switch strings.ToUpper(field) {
	case "IN", "INET", "CH", "HS":
		return true
	}
	return false
}

// startsRecord reports whether fields begin with [TTL] [CLASS] TYPE.
func startsRecord(fields []string) bool {
	for i := 0; i < len(fields) && i < 3; i++ {
		if isZoneClass(fields[i]) || isZoneTTL(fields[i]) {
			continue
		}
		_, ok := dns.StringToType[strings.ToUpper(fields[i])]
		return ok
	}
	return false
}

// parseZoneLine parses a zone file record and returns domains to query.
func (h *ZoneFileInputHandler) parseZoneLine(line string) []string {
	// A leading blank means the owner name is omitted and inherited
	// from the previous record (RFC 1035 section 5.1), so the first
	// field is the TTL, class, or type rather than a name to query.
	omittedName := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
	line = strings.TrimSpace(line)

	if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "$") {
		return nil
	}

	fields := strings.Fields(line)
	if len(fields) < 2 || (!omittedName && len(fields) < 3) {
		return nil
	}

	// Tolerate indented records that do include an owner name.
	if omittedName && !startsRecord(fields) && startsRecord(fields[1:]) {
		omittedName = false
	}

	domains := make([]string, 0, 2)
	rest := fields
	if !omittedName {
		name := strings.TrimSuffix(strings.ToLower(fields[0]), ".")
		if name != "" {
			domains = append(domains, name)
		}
		rest = fields[1:]
	}
	if !h.includeTargets {
		return domains
	}
	// Find the record type by skipping the optional TTL and CLASS
	// fields, which may appear in either order:
	// NAME [TTL] [CLASS] TYPE RDATA
	typeIndex := -1
	for i := 0; i < len(rest) && i < 3; i++ {
		if isZoneClass(rest[i]) || isZoneTTL(rest[i]) {
			continue
		}
		typeIndex = i
		break
	}
	if typeIndex == -1 {
		return domains
	}
	// Rebase onto fields so the target extraction below is unchanged.
	typeIndex += len(fields) - len(rest)

	if typeIndex >= len(fields)-1 {
		return domains
	}

	recordType := strings.ToUpper(fields[typeIndex])
	rdataStart := typeIndex + 1

	if h.includeTargets && rdataStart < len(fields) {
		var target string
		switch recordType {
		case "NS", "CNAME", "DNAME", "PTR", "SOA":
			if len(fields) > rdataStart {
				target = strings.ToLower(fields[rdataStart])
				target = strings.TrimSuffix(target, ".")
			}
		case "MX":
			if len(fields) > rdataStart+1 {
				target = strings.ToLower(fields[rdataStart+1])
				target = strings.TrimSuffix(target, ".")
			}
		case "SRV":
			if len(fields) > rdataStart+3 {
				target = strings.ToLower(fields[rdataStart+3])
				target = strings.TrimSuffix(target, ".")
			}
		}

		if target != "" {
			domains = append(domains, target)
		}
	}

	return domains
}

func (h *ZoneFileInputHandler) FeedChannel(ctx context.Context, in chan<- string, wg *sync.WaitGroup) error {
	defer close(in)
	defer (*wg).Done()

	var f *os.File
	if h.filepath == "" || h.filepath == "-" {
		f = os.Stdin
	} else {
		var err error
		f, err = os.Open(h.filepath)
		if err != nil {
			log.Fatalf("unable to open zone file: %v", err)
		}
		defer f.Close()
	}

	s := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	s.Buffer(buf, 1024*1024)

	for s.Scan() {
		if util.HasCtxExpired(ctx) {
			return nil
		}

		domains := h.parseZoneLine(s.Text())
		for _, domain := range domains {
			in <- domain
		}
	}

	if err := s.Err(); err != nil {
		log.Fatalf("unable to read zone file: %v", err)
	}
	return nil
}
