package cclicenses

import (
	"errors"
	"strconv"
	"sync"
	"time"
)

const allowedNetworkFailures = 5

// Guard signs in and keeps checking while the program runs, so a ban, a pause or the end of the
// license takes effect in about a minute and not at the next start.
type Guard struct {
	Client                          *Client
	Key, HWID, Version, ProgramHash string
	// OnLost is called once, from another goroutine, when the program must stop working.
	OnLost func(reason string)

	mu        sync.Mutex
	expiresAt time.Time
	stop      chan struct{}
	stopOnce  sync.Once
}

// Start fails if the license is not valid or the server cannot be reached. Do not continue without it.
func (g *Guard) Start(checkEvery time.Duration) error {
	if err := g.signIn(); err != nil {
		return err
	}
	g.stop = make(chan struct{})
	go g.watch(checkEvery)
	return nil
}

// Stop ends the checks. The session stays open: call Client.Logout to close it.
func (g *Guard) Stop() { g.stopOnce.Do(func() { close(g.stop) }) }

// ExpiresAt is when the access ends, as far as the server has said.
func (g *Guard) ExpiresAt() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.expiresAt
}

func (g *Guard) signIn() error {
	if err := g.Client.Hello(g.Version, g.ProgramHash); err != nil {
		return err
	}
	answer, err := g.Client.License(g.Key, g.HWID)
	if err != nil {
		return err
	}
	g.readExpiry(answer)
	return g.Client.RegisterDevice()
}

func (g *Guard) watch(checkEvery time.Duration) {
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-g.stop:
			return
		case <-ticker.C:
		}
		answer, err := g.Client.Check()
		var untrusted *UntrustedError
		if err == nil {
			g.readExpiry(answer)
		} else if !errors.As(err, &untrusted) {
			// The session may just have ended. A new sign-in tells whether the license is still good.
			err = g.signIn()
		}
		if err == nil {
			failures = 0
			continue
		}
		var network *NetworkError
		if failures++; errors.As(err, &network) && failures < allowedNetworkFailures {
			continue
		}
		g.OnLost(err.Error())
		return
	}
}

func (g *Guard) readExpiry(answer *Answer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expiresAt = time.Time{}
	for _, subscription := range answer.Info.Subscriptions {
		if seconds, err := strconv.ParseInt(subscription.Expiry, 10, 64); err == nil && seconds > g.expiresAt.Unix() {
			g.expiresAt = time.Unix(seconds, 0)
		}
	}
}
