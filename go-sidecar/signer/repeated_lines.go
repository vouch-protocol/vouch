package signer

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// repeatedLines are refused lines, said in full a few times, then counted.
//
// One caller that keeps sending the same refused call would fill the log
// with lines that say the same thing. A refusal is the same when it has the
// same caller, action, resource and words. The first five of one refusal in
// a window print in full; the rest are counted, and one line says how many:
// "DENY x75  <caller>  <action>  <resource>  <words>", 10 seconds after the
// first counted one. Then a new window starts, and the next five print in
// full again. A second caller's refusals are its own, so they always print.
// The audit trail still has every call. A log function of your own
// (WithGuardLog) gets every line. Close says the counts not said yet.
type repeatedLines struct {
	mu     sync.Mutex
	groups map[repeatedKey]*repeatedGroup
	// write prints one line; log.Print unless a test changes it.
	write func(string)
	// now is the clock; time.Now unless a test changes it.
	now func() time.Time
}

// repeatedKey is what makes two refusals the same: who, what, on what, why.
type repeatedKey struct {
	issuer, action, resource, words string
}

type repeatedGroup struct {
	count int
	said  int
	since time.Time // when this window started
	timer *time.Timer
}

const (
	// repeatedWindow is the time between two count lines of one refusal.
	repeatedWindow = 10 * time.Second
	// repeatedMost is the most refusals counted at once; past it, each is
	// said and cleared.
	repeatedMost = 256
	// repeatedFull is how many of one refusal print in full in a window
	// before the rest are counted.
	repeatedFull = 5
)

func newRepeatedLines() *repeatedLines {
	return &repeatedLines{
		groups: map[repeatedKey]*repeatedGroup{},
		write:  func(line string) { log.Print(line) },
		now:    time.Now,
	}
}

// say prints line the first repeatedFull times in a window that this caller
// is refused this action on this resource for these words, then counts them.
func (r *repeatedLines) say(issuer, action, resource, words, line string) {
	key := repeatedKey{issuer, action, resource, words}
	r.mu.Lock()
	now := r.now()
	group := r.groups[key]
	if group == nil {
		if len(r.groups) >= repeatedMost {
			r.flushLocked(true)
		}
		group = &repeatedGroup{since: now}
		r.groups[key] = group
	}
	if group.count == 0 && now.Sub(group.since) >= repeatedWindow {
		// A window with nothing counted ended: a new one starts.
		group.said, group.since = 0, now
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

// sayCount says how many times one refusal came since it was last said, and
// starts a new window.
func (r *repeatedLines) sayCount(key repeatedKey) {
	r.mu.Lock()
	group := r.groups[key]
	var line string
	if group != nil {
		line = countLine(key, group.count)
		group.count, group.said, group.since, group.timer = 0, 0, r.now(), nil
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
			group.count, group.said, group.since = 0, 0, r.now()
		}
	}
	if clear {
		r.groups = map[repeatedKey]*repeatedGroup{}
	}
}

func countLine(key repeatedKey, count int) string {
	if count == 0 {
		return ""
	}
	return fmt.Sprintf("DENY x%d  %s  %s  %s  %s  (the same refusal again; the audit trail has each call)",
		count, key.issuer, key.action, key.resource, key.words)
}
