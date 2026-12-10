package challenge

// Test-only aliases so black-box tests can fuzz the redirect and PoW guards directly.
var (
	SafeNext = safeNext
	PoWValid = powValid
	SiteName = siteName
)

// Argon2Digest is the pow-argon2id hash, exposed so tests can solve and pin it.
var Argon2Digest = argon2Digest

// HeavySlots reports how many heavy checks may run at once.
func (c *Challenger) HeavySlots() int { return cap(*c.heavy.Load()) }

// OccupyHeavySlots takes every heavy-check slot and returns a func that frees them.
func (c *Challenger) OccupyHeavySlots() (release func()) {
	slots := *c.heavy.Load()
	for range cap(slots) {
		slots <- struct{}{}
	}
	return func() {
		for range cap(slots) {
			<-slots
		}
	}
}
