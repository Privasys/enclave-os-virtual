package network

import (
	"os"
	"strconv"
	"strings"

	"go.uber.org/zap"
)

// The manager tells the host (Caddy, which dials it from loopback or a host
// address) from a container (which dials it over the bridge) by the source
// address alone, and only a host caller reaches an app host. That holds while
// the kernel drops a packet arriving on the bridge with a host address as its
// source: accept_local must stay 0, and reverse-path filtering stays on for
// the bridge. Both are set here and read back, and anything else is logged as
// an error, so an image change cannot quietly undo it.
func checkSourceFilters(log *zap.Logger) {
	const conf = "/proc/sys/net/ipv4/conf/"
	for _, p := range []string{conf + "all/accept_local", conf + BridgeName + "/accept_local"} {
		_ = os.WriteFile(p, []byte("0\n"), 0o644)
	}
	_ = os.WriteFile(conf+BridgeName+"/rp_filter", []byte("1\n"), 0o644)

	read := func(p string) int {
		b, err := os.ReadFile(p)
		if err != nil {
			return -1
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return -1
		}
		return n
	}
	if problem := sourceFilterProblem(
		read(conf+"all/accept_local"), read(conf+BridgeName+"/accept_local"),
		read(conf+"all/rp_filter"), read(conf+BridgeName+"/rp_filter"),
	); problem != "" {
		log.Error("container source filtering is not in force; a container could pass for the host",
			zap.String("bridge", BridgeName), zap.String("problem", problem))
	}
}

// sourceFilterProblem judges the read-back values (-1 when unreadable). The
// kernel uses the larger of all and the interface for rp_filter, and accepts
// local sources on an interface if either accept_local is set.
func sourceFilterProblem(acceptAll, acceptBridge, rpAll, rpBridge int) string {
	switch {
	case acceptAll != 0 || acceptBridge != 0:
		return "accept_local is not 0"
	case max(rpAll, rpBridge) < 1:
		return "rp_filter is off for the bridge"
	}
	return ""
}
