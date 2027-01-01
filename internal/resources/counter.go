/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package resources

import "sync"

// Counter counts the resources in use of every owner.
type Counter struct {
	mu    sync.Mutex
	total int
	used  map[string]int
}

// Add counts a resource without limits, i.e. one that already exists.
func (c *Counter) Add(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.add(owner)
}

func (c *Counter) add(owner string) {
	if c.used == nil {
		c.used = map[string]int{}
	}
	c.used[owner]++
	c.total++
}

// TryAdd counts a resource if its owner has less than max of them and all the
// owners less than total. 0 is without limits.
func (c *Counter) TryAdd(owner string, max, total int) (ownerOK, totalOK bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ownerOK, totalOK = max <= 0 || c.used[owner] < max, total <= 0 || c.total < total
	if ownerOK && totalOK {
		c.add(owner)
	}
	return
}

// Remove is called for every resource counted.
func (c *Counter) Remove(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total--
	if c.used[owner]--; c.used[owner] <= 0 {
		delete(c.used, owner)
	}
}
