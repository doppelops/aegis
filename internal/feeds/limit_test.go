package feeds

import (
	"errors"
	"net/netip"
	"testing"
)

func TestBuilderEntryLimit(t *testing.T) {
	b := newBuilderWithLimit(2)
	if err := b.Insert(netip.MustParsePrefix("203.0.113.1/32"), KindBlocklist); err != nil {
		t.Fatalf("insert 1: %v", err)
	}
	if err := b.Insert(netip.MustParsePrefix("203.0.113.2/32"), KindBlocklist); err != nil {
		t.Fatalf("insert 2: %v", err)
	}
	err := b.Insert(netip.MustParsePrefix("203.0.113.3/32"), KindBlocklist)
	if !errors.Is(err, ErrFeedLimit) {
		t.Fatalf("insert 3 err = %v, want ErrFeedLimit", err)
	}
}
