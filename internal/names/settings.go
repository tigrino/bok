package names

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	MaxCertificate = 4096      // bytes of one certificate
	MaxList        = 128 << 10 // bytes of a list
	MaxStore       = 256 << 10 // bytes of what a lighthouse stores
	MaxStored      = 256 << 10 // bytes of what a phone stores, before base64
	MaxHosts       = 64        // fixed names
	MaxAddrs       = 8         // of a fixed name
	MaxZone        = 189       // characters, so that a label of 63 fits in front of it

	// Grace is how long a certificate still counts after its end. A late renewal must not give
	// its name to somebody else.
	Grace = 30 * 24 * time.Hour

	// clockTolerance is how far the clocks of two nodes may differ. The table of a phone whose
	// clock is slow must know a renewed certificate as soon as the old one is gone from the list.
	clockTolerance = 2 * time.Minute

	maxName  = 253
	maxLabel = 63
)

// Settings are the options of the section bok_names.
type Settings struct {
	Enabled bool
	Zone    string // lower case, never empty
	Hosts   []Host // sorted by name
}

// Host is a fixed name, for a device without Bok.
type Host struct {
	Name  string // complete, "printer.bok", lower case
	Addrs []netip.Addr
}

// Default returns the settings of a configuration without the section.
func Default() *Settings {
	return &Settings{Enabled: true, Zone: "bok"}
}

// CleanName returns a DNS name in lower case. ok is false if it is none. A dot at the end is not
// allowed.
func CleanName(name string) (clean string, ok bool) {
	if len(name) > maxName {
		return "", false
	}
	clean = lower(name)
	labels := strings.Split(clean, ".")
	for _, label := range labels {
		if !validLabel(label) {
			return "", false
		}
	}
	// Otherwise it could be read as an address.
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return "", false
	}
	return clean, true
}

// validLabel expects lower case.
func validLabel(label string) bool {
	if label == "" || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range []byte(label) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// lower changes only ASCII letters. The rules of Unicode would make a "k" of the Kelvin sign.
func lower(name string) string {
	if !strings.ContainsFunc(name, func(r rune) bool { return 'A' <= r && r <= 'Z' }) {
		return name
	}
	b := []byte(name)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// CheckZone expects the result of CleanName. ok is false for a zone that has a meaning of its own
// everywhere. warn is true for one that could exist on the Internet.
func CheckZone(zone string) (warn, ok bool) {
	if zone == "home.arpa" || isBelow(zone, "home.arpa") {
		return false, true
	}
	for _, reserved := range []string{"local", "localhost", "onion", "invalid", "arpa"} {
		if zone == reserved || isBelow(zone, reserved) {
			return false, false
		}
	}
	return zone != "bok" && zone != "internal" && strings.Count(zone, ".") < 2, true
}

// isBelow reports whether name has at least one label in front of zone, which may be empty.
func isBelow(name, zone string) bool {
	return len(name) > len(zone) && strings.HasSuffix(name, zone) && name[len(name)-len(zone)-1] == '.'
}

// Overlap reports whether one of the two names is the other one or lies below it.
func Overlap(a, b string) bool {
	return a == b || isBelow(a, b) || isBelow(b, a)
}

// labelIn returns the label in front of the zone if there is exactly one.
func labelIn(name, zone string) (label string, ok bool) {
	if !isBelow(name, zone) {
		return "", false
	}
	label = name[:len(name)-len(zone)-1]
	return label, !strings.Contains(label, ".")
}

// reservedLabels are names that programs ask for without being told to, and trust the answer.
var reservedLabels = []string{"localhost", "wpad", "isatap"}

// Answered returns the name under which a certificate with this name would be answered. Without
// one, problem says why.
func Answered(name, zone string) (names []string, problem string) {
	answered, problem := answeredName(name, zone)
	if problem != "" {
		return nil, problem
	}
	return []string{answered}, ""
}

func answeredName(name, zone string) (answered, problem string) {
	name, ok := CleanName(name)
	if !ok {
		return "", ProblemCharacters
	}
	first, _, dots := strings.Cut(name, ".")
	if slices.Contains(reservedLabels, first) {
		return "", ProblemReserved
	}
	if _, ok := labelIn(name, zone); ok {
		return name, ""
	}
	if !dots {
		return name + "." + zone, ""
	}
	return "", ProblemDots
}

// The reasons why a host has no name. They are part of the interface of the library.
const (
	ProblemExpired    = "expired"
	ProblemAddress    = "address"
	ProblemReplaced   = "replaced"
	ProblemCharacters = "characters"
	ProblemReserved   = "reserved"
	ProblemDots       = "dots"
	ProblemAmbiguous  = "ambiguous"
)
