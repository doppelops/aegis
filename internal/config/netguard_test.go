package config

import "testing"

func TestSafeDialControl(t *testing.T) {
	tests := []struct {
		addr         string
		allowPublic  bool
		allowPrivate bool
		allowLocal   bool
	}{
		{"0.0.0.0:80", false, false, false},
		{"[::]:443", false, false, false},
		{"169.254.169.254:80", false, false, false},
		{"[fe80::1]:443", false, false, false},
		{"224.0.0.1:443", false, false, false},
		{"[::ffff:169.254.169.254]:80", false, false, false},
		{"not-an-addr", false, false, false},
		{"127.0.0.1:9090", false, false, true},
		{"[::1]:9090", false, false, true},
		{"[::ffff:127.0.0.1]:9090", false, false, true},
		{"10.0.0.5:443", false, true, true},
		{"192.168.1.50:8080", false, true, true},
		{"172.16.0.1:443", false, true, true},
		{"100.64.0.1:443", false, true, true},
		{"[fd00::1]:443", false, true, true},
		{"1.1.1.1:443", true, true, true},
		{"93.184.216.34:443", true, true, true},
		{"[2606:4700:4700::1111]:443", true, true, true},
	}
	policies := []struct {
		name string
		pol  DialPolicy
		want func(int) bool
	}{
		{"public", DialPublicOnly, func(i int) bool { return tests[i].allowPublic }},
		{"private", DialAllowPrivate, func(i int) bool { return tests[i].allowPrivate }},
		{"loopback", DialAllowLoopback, func(i int) bool { return tests[i].allowLocal }},
	}
	for _, p := range policies {
		fn := SafeDialControl(p.pol)
		for i, tc := range tests {
			err := fn("tcp", tc.addr, nil)
			if got := err == nil; got != p.want(i) {
				t.Errorf("%s(%s): allowed=%v (err=%v), want %v", p.name, tc.addr, got, err, p.want(i))
			}
		}
	}
}
