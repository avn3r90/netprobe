//go:build !windows && !linux

package monitor

func getSystemNetworkBytes() (uint64, error) {
	return 0, nil
}
