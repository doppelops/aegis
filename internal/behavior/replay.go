package behavior

import (
	"hash/maphash"
	"slices"
	"sync"
)

const maxReplayFPs = 16

type replaySlot struct {
	jti string
	exp int64
	fps [maxReplayFPs]uint64
	n   uint8
}

type replayShard struct {
	mu    sync.Mutex
	idx   map[string]int
	slots []replaySlot
	hand  int
}

// replayTable tracks distinct binding fingerprints per pass-token jti in bounded memory.
type replayTable struct {
	seed     maphash.Seed
	perShard int
	onEvict  func()
	shards   [shardCount]replayShard
}

func newReplayTable(maxEntries int, onEvict func()) *replayTable {
	return &replayTable{seed: maphash.MakeSeed(), perShard: max(maxEntries/(4*shardCount), 1), onEvict: onEvict}
}

func (rt *replayTable) observe(jti string, fp uint64, now, window int64, threshold int) bool {
	s := &rt.shards[maphash.String(rt.seed, jti)&(shardCount-1)]
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.idx[jti]
	if !ok {
		i = s.alloc(jti, now, rt.perShard, rt.onEvict)
	} else if s.slots[i].exp <= now {
		s.slots[i].n = 0
	}
	sl := &s.slots[i]
	sl.exp = now + window
	if !slices.Contains(sl.fps[:sl.n], fp) && int(sl.n) < maxReplayFPs {
		sl.fps[sl.n] = fp
		sl.n++
	}
	return int(sl.n) >= threshold
}

func (s *replayShard) alloc(jti string, now int64, limit int, onEvict func()) int {
	if s.idx == nil {
		s.idx = make(map[string]int)
	}
	i := len(s.slots)
	if i < limit {
		s.slots = append(s.slots, replaySlot{})
	} else {
		i = s.hand
		for j := 1; j < evictProbe; j++ {
			if c := (s.hand + j) % len(s.slots); s.slots[c].exp < s.slots[i].exp {
				i = c
			}
		}
		s.hand = (s.hand + evictProbe) % len(s.slots)
		delete(s.idx, s.slots[i].jti)
		onEvict()
	}
	s.slots[i] = replaySlot{jti: jti, exp: now}
	s.idx[jti] = i
	return i
}
