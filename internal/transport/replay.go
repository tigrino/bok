package transport

import (
	"slices"
	"time"
)

const (
	nonceKeyLen  = 16
	nonceMax     = 1 << 20
	nonceGroup   = 10 * time.Second
	nonceKeepFor = (2*timeTolerance + 1) * time.Second
)

// nonceKey is the start of a nonce. 16 random bytes are enough to tell packets apart
// and save a third of the memory.
type nonceKey = [nonceKeyLen]byte

// nonceCache remembers the nonces of accepted packets for as long as their time stamp
// can be valid: twice the tolerance, and one second more because the time check works
// with whole seconds. It uses the uptime, so that setting the clock does not make it
// forget. Nonces are deleted in groups, which avoids keeping a time for each of them.
type nonceCache struct {
	groups []nonceSet // oldest first
	count  int
}

type nonceSet struct {
	number int64 // uptime divided by nonceGroup
	nonces map[nonceKey]struct{}
}

// add returns fresh = false if the nonce is known. If the cache is full, the oldest
// group is deleted and its size returned.
func (c *nonceCache) add(n nonceKey, up time.Duration) (fresh bool, evicted int) {
	for len(c.groups) > 0 && up-c.groups[0].end() > nonceKeepFor {
		c.dropOldest()
	}
	for i := range c.groups {
		if _, known := c.groups[i].nonces[n]; known {
			return false, 0
		}
	}
	if c.count >= nonceMax {
		evicted = c.dropOldest()
	}
	// Another socket may have read the clock later and been faster. Its group is then
	// used, which keeps the nonce longer and the groups in order.
	number := int64(up / nonceGroup)
	if len(c.groups) == 0 || c.groups[len(c.groups)-1].number < number {
		c.groups = append(c.groups, nonceSet{number, make(map[nonceKey]struct{})})
	}
	c.groups[len(c.groups)-1].nonces[n] = struct{}{}
	c.count++
	return true, evicted
}

func (c *nonceCache) dropOldest() int {
	n := len(c.groups[0].nonces)
	c.count -= n
	c.groups = slices.Delete(c.groups, 0, 1)
	return n
}

// end returns the uptime at which the last nonce of the group can have been added.
func (s *nonceSet) end() time.Duration { return time.Duration(s.number+1) * nonceGroup }
