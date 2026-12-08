package bootstrap

import (
	"net"
	"testing"
)

// TestListenersDoNotUseMultipathTCP keeps Multipath TCP off on this
// package's listeners. From a go line of 1.24, Go listeners accept MPTCP by
// default; the godebug multipathtcp=0 line in go.mod turns that off again.
// Inside a TD the host is the adversary: less of the guest kernel's network
// stack reachable from it is worth keeping.
func TestListenersDoNotUseMultipathTCP(t *testing.T) {
	var lc net.ListenConfig
	if lc.MultipathTCP() {
		t.Fatal("the default listener uses Multipath TCP; go.mod must carry godebug multipathtcp=0")
	}
}
