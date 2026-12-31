package node

import (
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/enroll"
)

// maxGroups is more than fits into the first packets of a connection without a warning, even with
// the shortest names.
const maxGroups = 256

// DisplayGroups returns the groups of a certificate for display. cut is false only if shown contains
// exactly the texts of the certificate. nil becomes an empty list.
//
// They come from certificates of others, so they are cleaned like names. The result must never be used
// for a decision, because two different groups can look the same after it.
func DisplayGroups(groups []string) (shown []string, cut bool) {
	if len(groups) > maxGroups {
		groups, cut = groups[:maxGroups], true
	}
	shown = make([]string, len(groups))
	for i, group := range groups {
		// Secrets first, as a shortened one might not be recognised.
		shown[i] = enroll.DisplayName(string(bokconfig.Clean([]byte(group))))
		cut = cut || shown[i] != group
	}
	return shown, cut
}
