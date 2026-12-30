package bootstrap

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// testMemory is what must be free before a key is tested on the header: the
// test itself takes 1 GB, and running out of memory would stop some other
// process.
const testMemory = 2 << 20 // KiB

// readMemInfo is the kernel's memory report; tests replace it.
var readMemInfo = func() ([]byte, error) { return os.ReadFile("/proc/meminfo") }

// memory is the machine's memory in KiB, -1 for a figure the kernel's report
// does not hold.
func memory() (total, available int, err error) {
	raw, err := readMemInfo()
	if err != nil {
		return -1, -1, err
	}
	total, available = -1, -1
	for _, l := range strings.Split(string(raw), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil {
			n = -1
		}
		switch f[0] {
		case "MemTotal:":
			total = n
		case "MemAvailable:":
			available = n
		}
	}
	return total, available, nil
}

// ErrLowMemory refuses the test of a key: the memory for it is not there, or
// not known to be.
var ErrLowMemory = errors.New("too little memory to test a key on the header")

// EnoughMemoryToTestAKey refuses the test of a key on a header when that could
// make the kernel stop an app for its memory. Its error is an ErrLowMemory.
func EnoughMemoryToTestAKey() error {
	_, free, err := memory()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLowMemory, err)
	}
	if free < testMemory {
		return fmt.Errorf("%w: %d KiB available, %d needed", ErrLowMemory, free, testMemory)
	}
	return nil
}

// MemoryFigure is the machine's memory at one moment, beside what the test of
// a key needs.
type MemoryFigure struct {
	TotalMiB     int `json:"total_mib"`
	AvailableMiB int `json:"available_mib"`
	NeededMiB    int `json:"needed_for_key_test_mib"`
}

// memoryStep, in MiB, is what the available memory is rounded down to: an
// exact figure, read often, would show when an app is working.
const memoryStep = 256

// ReadMemoryFigure reads the memory EnoughMemoryToTestAKey decides on. It
// fails rather than answer with a figure it does not have.
func ReadMemoryFigure() (*MemoryFigure, error) {
	total, free, err := memory()
	if err != nil {
		return nil, err
	}
	if total < 0 || free < 0 {
		return nil, errors.New("the kernel's memory report has no total or no available memory")
	}
	return &MemoryFigure{
		TotalMiB:     total >> 10,
		AvailableMiB: free >> 10 / memoryStep * memoryStep,
		NeededMiB:    testMemory >> 10,
	}, nil
}
