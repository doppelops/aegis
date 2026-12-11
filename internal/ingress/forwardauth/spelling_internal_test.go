package forwardauth

import "testing"

// A site or page spelled another way must be judged as that site or page, or refused.
func TestForwardedHostSpellings(t *testing.T) {
	for in, want := range map[string]string{
		"admin.example.com": "admin.example.com", "ADMIN.example.com:443": "admin.example.com",
		"admin.example.com..": "admin.example.com", "admin.example.com...:443": "admin.example.com",
		"[2001:db8::1]:8443": "2001:db8::1", "2001:db8::1": "2001:db8::1",
	} {
		if got, err := normalizeForwardedHost(in); err != nil || got != want {
			t.Errorf("normalizeForwardedHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"admin.example.com:1:1", "admin.example.com:abc", "..", ":443", "a b", "a/b"} {
		if got, err := normalizeForwardedHost(in); err == nil {
			t.Errorf("normalizeForwardedHost(%q) = %q, want an error", in, got)
		}
	}
}

func TestForwardedURIWithHashIsRefused(t *testing.T) {
	for _, in := range []string{"/public/x#/../../admin", "/app#frag", "/#"} {
		if got, err := CanonicalizeForwardedURI(in); err == nil {
			t.Errorf("CanonicalizeForwardedURI(%q) = %q, want an error", in, got)
		}
	}
	if got, err := CanonicalizeForwardedURI("/app/home?a=1#frag"); err != nil || got != "/app/home" {
		t.Errorf("a # in the query: %q, %v; want /app/home", got, err)
	}
}
