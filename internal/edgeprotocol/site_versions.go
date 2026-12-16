package edgeprotocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
)

const MaxSiteVersions = 4096
const maxSiteIDBytes = 128

var ErrInvalidSiteVersions = errors.New("invalid or oversized site_versions report")

type SiteVersions map[string]uint64

func validSiteVersion(id string, version uint64) bool {
	return len(id) > 0 && len(id) <= maxSiteIDBytes && !strings.ContainsRune(id, 0) && version < math.MaxInt64
}

func (v SiteVersions) Validate() error {
	if len(v) > MaxSiteVersions {
		return ErrInvalidSiteVersions
	}
	for id, version := range v {
		if !validSiteVersion(id, version) {
			return ErrInvalidSiteVersions
		}
	}
	return nil
}

// Decode incrementally so an oversized report never allocates an unbounded map.
func (v *SiteVersions) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("null")) {
		*v = nil
		return nil
	}
	if len(data) > MaxSiteVersions*(maxSiteIDBytes+32) {
		return ErrInvalidSiteVersions
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return ErrInvalidSiteVersions
	}
	report := make(SiteVersions)
	for d.More() {
		if len(report) >= MaxSiteVersions {
			return ErrInvalidSiteVersions
		}
		key, err := d.Token()
		id, ok := key.(string)
		if err != nil || !ok {
			return ErrInvalidSiteVersions
		}
		var version uint64
		if err := d.Decode(&version); err != nil || !validSiteVersion(id, version) {
			return ErrInvalidSiteVersions
		}
		if _, exists := report[id]; exists {
			return ErrInvalidSiteVersions
		}
		report[id] = version
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return ErrInvalidSiteVersions
	}
	*v = report
	return nil
}
