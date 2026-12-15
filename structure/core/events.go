package core

// BlockEvent is a lightweight, read-only notification that a new block was
// just mined and appended to the chain (it may still be pending
// confirmation — see Blockchain.Pending). It intentionally carries no
// transaction payloads: subscribers (e.g. the explorer) only need enough
// to render a live block list.
type BlockEvent struct {
	Hash      []byte
	PrevHash  []byte
	Height    int
	Timestamp int64
	TxCount   int
	Validator []byte
}

func eventFromBlock(b *Block) *BlockEvent {
	return &BlockEvent{
		Hash:      append([]byte{}, b.Hash...),
		PrevHash:  append([]byte{}, b.PrevHash...),
		Height:    b.Height,
		Timestamp: b.Timestamp,
		TxCount:   len(b.Transactions),
		Validator: append([]byte{}, b.Validator...),
	}
}

// Subscribe registers for live notifications of every block newly added via
// AddBlock, from this point on. The returned channel is buffered and
// non-blocking on the publisher side: a slow/stuck subscriber drops events
// instead of stalling mining. Callers must call the returned cancel func
// once done to release the subscription.
func (chain *Blockchain) Subscribe() (<-chan *BlockEvent, func()) {
	ch := make(chan *BlockEvent, 32)

	chain.subsMu.Lock()
	chain.subs = append(chain.subs, ch)
	chain.subsMu.Unlock()

	cancel := func() {
		chain.subsMu.Lock()
		defer chain.subsMu.Unlock()
		for i, c := range chain.subs {
			if c == ch {
				chain.subs = append(chain.subs[:i], chain.subs[i+1:]...)
				close(c)
				return
			}
		}
	}

	return ch, cancel
}

func (chain *Blockchain) publish(b *Block) {
	ev := eventFromBlock(b)

	chain.subsMu.Lock()
	defer chain.subsMu.Unlock()
	for _, ch := range chain.subs {
		select {
		case ch <- ev:
		default:
			// Subscriber isn't keeping up; drop rather than block mining.
		}
	}
}

// RecentBlocks walks back from the current tip (including any not-yet-
// finalized pending blocks) and returns up to n of the most recent blocks,
// newest first. It exists so a freshly connected explorer client can show
// history immediately instead of waiting for the next mined block.
func (chain *Blockchain) RecentBlocks(n int) []*Block {
	if n <= 0 {
		return nil
	}

	chain.mu.Lock()
	hash := chain.tipHash()
	chain.mu.Unlock()

	blocks := make([]*Block, 0, n)
	for len(hash) > 0 && len(blocks) < n {
		block, err := chain.GetBlock(hash)
		if err != nil {
			break
		}
		blocks = append(blocks, block)
		hash = block.PrevHash
	}

	return blocks
}
