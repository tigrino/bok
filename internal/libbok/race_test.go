//go:build linux && race

package libbok

func init() { raceDetector = true }
