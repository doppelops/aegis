package store

// PruneCount exposes the number of full map expiry scans performed for amortized-cap testing.
func (m *MemoryStore) PruneCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pruneCount
}
