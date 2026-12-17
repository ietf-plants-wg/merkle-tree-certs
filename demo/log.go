package main

import (
	"crypto/sha256"
	"fmt"
	"math"
	"math/bits"
)

const HashSize = sha256.Size

type HashValue = [HashSize]byte

func HashEmpty() HashValue {
	h := sha256.New()
	var ret HashValue
	h.Sum(ret[:0])
	return ret
}

func HashLeaf(b []byte) HashValue {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(b)
	var ret HashValue
	h.Sum(ret[:0])
	return ret
}

func HashNode(left, right *HashValue) HashValue {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write((*left)[:])
	h.Write((*right)[:])
	var ret HashValue
	h.Sum(ret[:0])
	return ret
}

func IsValidSubtree(start, end uint64) bool {
	if start > end {
		return false
	}
	if start == end {
		return true
	}
	ceil := uint64(1) << (64 - bits.LeadingZeros64(end-start-1))
	return start&(ceil-1) == 0
}

type MerkleTree interface {
	// Size returns the number of elements in the Merkle Tree.
	Size() uint64
	// FullSubtreeHashByLevel returns MTH(D[2^i*j:2^i*(j+1)]). It panics if this
	// is out of range of the tree.
	FullSubtreeHashByLevel(level int, idx uint64) HashValue
}

type StaticMerkleTree struct {
	// levels[i][j] has MTH(D[2^i*j:2^i*(j+1)])
	levels [][]HashValue
}

func NewStaticMerkleTree(entries [][]byte) *StaticMerkleTree {
	log := &StaticMerkleTree{}
	// Hash level 0.
	level := make([]HashValue, len(entries))
	for i, entry := range entries {
		level[i] = HashLeaf(entry)
	}
	log.levels = append(log.levels, level)
	// Compute all subsequent levels.
	for {
		last := log.levels[len(log.levels)-1]
		if len(last) < 2 {
			break
		}
		level = make([]HashValue, len(last)/2)
		for i := range level {
			level[i] = HashNode(&last[2*i], &last[2*i+1])
		}
		log.levels = append(log.levels, level)
	}
	return log
}

func (mt *StaticMerkleTree) Size() uint64 { return uint64(len(mt.levels[0])) }

func (mt *StaticMerkleTree) FullSubtreeHashByLevel(level int, idx uint64) HashValue {
	if idx > math.MaxInt {
		panic("out of range")
	}
	return mt.levels[level][int(idx)]
}

func SubtreeHash(mt MerkleTree, start, end uint64) (HashValue, error) {
	if !IsValidSubtree(start, end) {
		return HashValue{}, fmt.Errorf("invalid subtree: [%d, %d)", start, end)
	}
	if end > mt.Size() {
		return HashValue{}, fmt.Errorf("subtree [%d, %d) contains more elements than tree of size %d", start, end, mt.Size())
	}
	if start == end {
		return HashEmpty(), nil
	}
	// Start at the largest complete subtree on the right edge.
	last := end - 1
	level := bits.TrailingZeros64(^last - start)
	start >>= level
	last >>= level
	ret := mt.FullSubtreeHashByLevel(level, last)
	// Invariant: ret is SubtreeHash(last<<level, end).
	// Iterate up until we get the desired subtree.
	for start < last {
		if last&1 == 1 {
			h := mt.FullSubtreeHashByLevel(level, last-1)
			ret = HashNode(&h, &ret)
		}
		level++
		start >>= 1
		last >>= 1
	}
	return ret, nil
}

func SubtreeInclusionProof(mt MerkleTree, index, start, end uint64) ([]byte, error) {
	if !IsValidSubtree(start, end) {
		return nil, fmt.Errorf("invalid subtree: [%d, %d)", start, end)
	}
	if end > mt.Size() {
		return nil, fmt.Errorf("subtree [%d, %d) contains more elements than tree of size %d", start, end, mt.Size())
	}
	if start > index || index >= end {
		return nil, fmt.Errorf("index %d not contained in subtree [%d, %d)", index, start, end)
	}
	var proof []byte
	var level int
	last := end - 1
	for start < last {
		// Provide the neighbor node, if it exists.
		neighbor := index ^ 1
		if neighbor < last {
			// The neighbor is complete, so we can look it up directly.
			h := mt.FullSubtreeHashByLevel(level, neighbor)
			proof = append(proof, h[:]...)
		} else if neighbor == last {
			// The neighbor is on the right edge and may not be complete.
			h, err := SubtreeHash(mt, last<<level, end)
			if err != nil {
				panic(err) // This should not happen.
			}
			proof = append(proof, h[:]...)
		}
		level++
		start >>= 1
		index >>= 1
		last >>= 1
	}
	return proof, nil
}

func SubtreeConsistencyProof(mt MerkleTree, start, end, n uint64) ([]byte, error) {
	if !IsValidSubtree(start, end) {
		return nil, fmt.Errorf("invalid subtree: [%d, %d)", start, end)
	}
	if end > n {
		return nil, fmt.Errorf("subtree [%d, %d) contains more elements than tree of size %d", start, end, n)
	}
	if n > mt.Size() {
		return nil, fmt.Errorf("tree of size %d is larger than the Merkle Tree of size %d", n, mt.Size())
	}
	if start == end {
		return nil, nil
	}
	return subtreeSubproof(mt, start, end, 0, n, true)
}

// subtreeSubproof implements SUBTREE_SUBPROOF(start - lo, end - lo, D[lo:hi],
// known) over the tree's entries, with the subtree and window described in
// absolute indices. known reports whether the subtree hash is already known to
// the verifier and so may be omitted from the proof.
func subtreeSubproof(mt MerkleTree, start, end, lo, hi uint64, known bool) ([]byte, error) {
	if start == lo && end == hi {
		// The subtree is the whole window.
		if known {
			return nil, nil
		}
		h, err := SubtreeHash(mt, lo, hi)
		if err != nil {
			return nil, err
		}
		return h[:], nil
	}
	// The window has more than one element, so split it at the largest power
	// of two smaller than its size.
	k := uint64(1) << (bits.Len64(hi-lo-1) - 1)
	split := lo + k
	var proof []byte
	var siblingStart, siblingEnd uint64
	var err error
	switch {
	case end <= split:
		// The subtree is entirely in the left child, so recurse into it and
		// include the right child.
		proof, err = subtreeSubproof(mt, start, end, lo, split, known)
		siblingStart, siblingEnd = split, hi
	case split <= start:
		// The subtree is entirely in the right child, so recurse into it and
		// include the left child.
		proof, err = subtreeSubproof(mt, start, end, split, hi, known)
		siblingStart, siblingEnd = lo, split
	default:
		// The subtree spans the split, which implies start == lo. Recurse into
		// the right child, no longer knowing its subtree hash, and include the
		// left child.
		proof, err = subtreeSubproof(mt, split, end, split, hi, false)
		siblingStart, siblingEnd = lo, split
	}
	if err != nil {
		return nil, err
	}
	h, err := SubtreeHash(mt, siblingStart, siblingEnd)
	if err != nil {
		return nil, err
	}
	return append(proof, h[:]...), nil
}

func SubtreesForInterval(start, end uint64) (start1, end1, start2, end2 uint64, err error) {
	if start > end {
		err = fmt.Errorf("invalid interval [%d, %d)", start, end)
		return
	}
	if end-start <= 1 {
		start1 = start
		end1 = end
		start2 = end
		end2 = end
		return
	}
	last := end - 1
	// Find where start and last's tree paths diverge. The two
	// subtrees will be on either side of the split.
	split := bits.Len64(start^last) - 1
	mask := (uint64(1) << split) - 1
	mid := last & ^mask
	// Maximize the left endpoint. This is just before start's
	// path leaves the right edge of its new subtree.
	leftSplit := bits.Len64(^start & mask)
	start1 = start & ^((1 << leftSplit) - 1)
	end1 = mid
	start2 = mid
	end2 = end
	return
}

func EvaluateSubtreeInclusionProof(index, start, end uint64, entryHash *HashValue, proof []byte) (HashValue, error) {
	if !IsValidSubtree(start, end) {
		return HashValue{}, fmt.Errorf("invalid subtree")
	}
	if start > index || index >= end {
		return HashValue{}, fmt.Errorf("index not in subtree")
	}
	fn := index - start
	sn := end - start - 1
	r := *entryHash
	for len(proof) != 0 {
		if len(proof) < HashSize {
			return HashValue{}, fmt.Errorf("truncated hash in proof")
		}
		p := (*HashValue)(proof)
		proof = proof[HashSize:]
		if sn == 0 {
			return HashValue{}, fmt.Errorf("proof too long")
		}
		if fn&1 == 1 || fn == sn {
			r = HashNode(p, &r)
			for fn&1 == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = HashNode(&r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return HashValue{}, fmt.Errorf("proof too short")
	}
	return r, nil
}

func VerifySubtreeConsistencyProof(start, end, n uint64, nodeHash, rootHash *HashValue, proof []byte) error {
	if !IsValidSubtree(start, end) {
		return fmt.Errorf("invalid subtree: [%d, %d)", start, end)
	}
	if end > n {
		return fmt.Errorf("subtree [%d, %d) contains more elements than tree of size %d", start, end, n)
	}
	if start == end {
		if len(proof) != 0 {
			return fmt.Errorf("non-empty proof for empty subtree")
		}
		empty := HashEmpty()
		if *nodeHash != empty {
			return fmt.Errorf("node hash mismatch for empty subtree")
		}
		if n == 0 && *rootHash != empty {
			return fmt.Errorf("root hash mismatch for empty tree")
		}
		return nil
	}

	fn := start
	sn := end - 1
	tn := n - 1
	if sn == tn {
		for fn != sn {
			fn >>= 1
			sn >>= 1
			tn >>= 1
		}
	} else {
		for fn != sn && sn&1 == 1 {
			fn >>= 1
			sn >>= 1
			tn >>= 1
		}
	}

	var fr, sr HashValue
	if fn == sn {
		fr = *nodeHash
		sr = *nodeHash
	} else {
		if len(proof) < HashSize {
			return fmt.Errorf("proof too short")
		}
		fr = *(*HashValue)(proof)
		sr = fr
		proof = proof[HashSize:]
	}

	for len(proof) != 0 {
		if len(proof) < HashSize {
			return fmt.Errorf("truncated hash in proof")
		}
		c := (*HashValue)(proof)
		proof = proof[HashSize:]
		if tn == 0 {
			return fmt.Errorf("proof too long")
		}
		if sn&1 == 1 || sn == tn {
			if fn < sn {
				fr = HashNode(c, &fr)
			}
			sr = HashNode(c, &sr)
			for sn&1 == 0 {
				fn >>= 1
				sn >>= 1
				tn >>= 1
			}
		} else {
			sr = HashNode(&sr, c)
		}
		fn >>= 1
		sn >>= 1
		tn >>= 1
	}

	if tn != 0 {
		return fmt.Errorf("proof too short")
	}
	if fr != *nodeHash || sr != *rootHash {
		return fmt.Errorf("consistency proof hash mismatch")
	}
	return nil
}
