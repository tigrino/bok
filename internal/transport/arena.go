package transport

// arenaBlockLen is enough for every UDP datagram.
const arenaBlockLen = 64 << 10

// arena is the memory for the opened packets of one batch. Nebula uses them until
// flush, so they cannot share one buffer. Blocks are kept for the next batch. Their
// number is limited by the size of the batches that the socket delivers.
type arena struct {
	blocks     [][]byte
	block, off int // start of the free space

	// What the last call of next returned. It becomes the start of the free space
	// only if the packet is kept.
	nextBlock, nextOff, nextLen int
}

// next returns an empty slice with capacity n. The following call returns the same
// space again unless keep was called in between.
func (a *arena) next(n int) []byte {
	block, off := a.block, a.off
	for block < len(a.blocks) && len(a.blocks[block])-off < n {
		block, off = block+1, 0
	}
	if block == len(a.blocks) {
		// The larger size can only be needed for a socket that is not UDP.
		a.blocks = append(a.blocks, make([]byte, max(arenaBlockLen, n)))
	}
	a.nextBlock, a.nextOff, a.nextLen = block, off, n
	return a.blocks[block][off : off : off+n]
}

// keep reserves the space that next returned last until reset.
func (a *arena) keep() { a.block, a.off = a.nextBlock, a.nextOff+a.nextLen }

// reset makes the memory of all kept packets available again.
func (a *arena) reset() { a.block, a.off = 0, 0 }
