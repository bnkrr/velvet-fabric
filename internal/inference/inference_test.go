package inference

import (
	"net/netip"
	"testing"
)

func TestNewEvidenceRejectsIncompleteMapping(t *testing.T) {
	valid := netip.MustParseAddrPort("203.0.113.8:62001")
	for _, test := range []struct {
		link string
		port int
		seen netip.AddrPort
	}{
		{port: 51001, seen: valid},
		{link: "vl-a", seen: valid},
		{link: "vl-a", port: 65536, seen: valid},
		{link: "vl-a", port: 51001},
		{link: "vl-a", port: 51001, seen: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.8"), 0)},
	} {
		if _, err := NewEvidence(test.link, test.port, test.seen); err == nil {
			t.Fatalf("accepted incomplete evidence: %#v", test)
		}
	}
}
