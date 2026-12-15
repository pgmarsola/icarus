package core

import "crypto/sha256"

// MerkleTree is a binary hash tree used to commit to the full set of
// transactions in a block with a single 32-byte root, so any tampering
// with a transaction (or its ordering) changes the root and invalidates
// the block hash / signature built on top of it.
type MerkleTree struct {
	RootNode *MerkleNode
}

type MerkleNode struct {
	Left  *MerkleNode
	Right *MerkleNode
	Data  []byte
}

func newMerkleLeaf(hash []byte) *MerkleNode {
	return &MerkleNode{Data: append([]byte{}, hash...)}
}

func NewMerkleNode(left, right *MerkleNode) *MerkleNode {
	combined := make([]byte, 0, len(left.Data)+len(right.Data))
	combined = append(combined, left.Data...)
	combined = append(combined, right.Data...)
	hash := sha256.Sum256(combined)

	return &MerkleNode{Left: left, Right: right, Data: hash[:]}
}

// NewMerkleTreeFromHashes builds a Merkle tree from the leaf hashes given
// (typically transaction IDs, which are already SHA-256 hashes). When the
// number of nodes at a level is odd, the last node is duplicated, the same
// convention used by Bitcoin, so the tree stays binary and unambiguous.
func NewMerkleTreeFromHashes(hashes [][]byte) *MerkleTree {
	if len(hashes) == 0 {
		empty := sha256.Sum256([]byte{})
		return &MerkleTree{RootNode: newMerkleLeaf(empty[:])}
	}

	nodes := make([]*MerkleNode, 0, len(hashes))
	for _, h := range hashes {
		nodes = append(nodes, newMerkleLeaf(h))
	}

	for len(nodes) > 1 {
		level := make([]*MerkleNode, 0, (len(nodes)+1)/2)
		for i := 0; i < len(nodes); i += 2 {
			right := nodes[i]
			if i+1 < len(nodes) {
				right = nodes[i+1]
			}
			level = append(level, NewMerkleNode(nodes[i], right))
		}
		nodes = level
	}

	return &MerkleTree{RootNode: nodes[0]}
}

func (t *MerkleTree) RootHash() []byte {
	if t == nil || t.RootNode == nil {
		return nil
	}
	return t.RootNode.Data
}
