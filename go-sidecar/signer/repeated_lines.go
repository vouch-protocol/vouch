package signer

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// repeatedLines are refused lines, said once each, then counted.
//
// A family of 20 helpers refused for the same full line would print 80 lines
// that differ only in who asked. The first five print in full; the same
// refusal again (the same action and the same words) is counted, and one line
// says how many: "DENY x75  sha256:...  <reason>", 10 seconds after the first
// counted one. The audit trail still has every call. A log function of your
// own (WithGuardLog) gets every line.
type repeatedLines struct {
	mu     sync.Mutex
	groups map[[2]string]*repeatedGroup
	// write prints one line; log.Print unless a test changes it.
	write func(string)
}

type repeatedGroup struct {
	count int
	said  int
	timer *time.Timer
}

const (
	// repeatedWindow is the time between two count lines of one refusal.
	repeatedWindow = 10 * time.Second
	// repeatedMost is the most refusals counted at once; past it, each is
	// said and cleared.
	repeatedMost = 256
	// repeatedFull is how many of one refusal print in full before the rest
	// are counted.
	repeatedFull = 5
)

func newRepeatedLines() *repeatedLines {
	return &repeatedLines{groups: map[[2]string]*repeatedGroup{}, write: func(line string) { log.Print(line) }}
}

// say prints line the first repeatedFull times action and words are refused,
// then counts them.
func (r *repeatedLines) say(action, words, line string) {
	key := [2]string{action, words}
	r.mu.Lock()
	group := r.groups[key]
	if group == nil {
		if len(r.groups) >= repeatedMost {
			r.flushLocked(true)
		}
		group = &repeatedGroup{}
		r.groups[key] = group
	}
	if group.said < repeatedFull {
		group.said++
		r.mu.Unlock()
		r.write(line)
		return
	}
	group.count++
	if group.timer == nil {
		group.timer = time.AfterFunc(repeatedWindow, func() { r.sayCount(key) })
	}
	r.mu.Unlock()
}

// sayCount says how many times one refusal came since it was last said.
func (r *repeatedLines) sayCount(key [2]string) {
	r.mu.Lock()
	group := r.groups[key]
	var line string
	if group != nil {
		line = countLine(key, group.count)
		group.count, group.timer = 0, nil
	}
	r.mu.Unlock()
	if line != "" {
		r.write(line)
	}
}

// flush says every count not said yet.
func (r *repeatedLines) flush() {
	r.mu.Lock()
	r.flushLocked(false)
	r.mu.Unlock()
}

// flushLocked says every count, with r.mu held; clear forgets the refusals too.
func (r *repeatedLines) flushLocked(clear bool) {
	for key, group := range r.groups {
		if group.timer != nil {
			group.timer.Stop()
			group.timer = nil
		}
		if group.count > 0 {
			r.write(countLine(key, group.count))
			group.count = 0
		}
	}
	if clear {
		r.groups = map[[2]string]*repeatedGroup{}
	}
}

func countLine(key [2]string, count int) string {
	if count == 0 {
		return ""
	}
	return fmt.Sprintf("DENY x%d  %s  %s  (the same refusal again; the audit trail has each call)", count, key[0], key[1])
}
