/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package healthz

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/utils/clock"
)

// LeaderElectionWatchdog is a health check which fails if this process has
// been the leader but has not renewed its lease for too long.
//
// It is for processes which can not use the client-go HealthzAdaptor because
// they do not create their own LeaderElector, such as a controller-runtime
// manager. It wraps the resource lock, which a manager does accept, and
// records the time of each successful write of the lease.
//
// Unlike the HealthzAdaptor, it does not recover when the lease is released or
// lost, because the process is expected to exit then.
type LeaderElectionWatchdog struct {
	lock   resourcelock.Interface
	clock  clock.PassiveClock
	maxAge time.Duration

	mu sync.Mutex
	// lastRenewed is zero if this process has never been the leader.
	lastRenewed time.Time
}

var _ resourcelock.Interface = &LeaderElectionWatchdog{}

// NewLeaderElectionWatchdog wraps the supplied lock. The check fails if the
// lease was last acquired or renewed more than leaseDuration + timeout ago.
func NewLeaderElectionWatchdog(lock resourcelock.Interface, c clock.PassiveClock, leaseDuration, timeout time.Duration) *LeaderElectionWatchdog {
	return &LeaderElectionWatchdog{
		lock:   lock,
		clock:  c,
		maxAge: leaseDuration + timeout,
	}
}

func (w *LeaderElectionWatchdog) Get(ctx context.Context) (*resourcelock.LeaderElectionRecord, []byte, error) {
	return w.lock.Get(ctx)
}

func (w *LeaderElectionWatchdog) Create(ctx context.Context, ler resourcelock.LeaderElectionRecord) error {
	if err := w.lock.Create(ctx, ler); err != nil {
		return err
	}
	w.observe(ler)
	return nil
}

func (w *LeaderElectionWatchdog) Update(ctx context.Context, ler resourcelock.LeaderElectionRecord) error {
	if err := w.lock.Update(ctx, ler); err != nil {
		return err
	}
	w.observe(ler)
	return nil
}

func (w *LeaderElectionWatchdog) RecordEvent(s string) {
	w.lock.RecordEvent(s)
}

func (w *LeaderElectionWatchdog) Identity() string {
	return w.lock.Identity()
}

func (w *LeaderElectionWatchdog) Describe() string {
	return w.lock.Describe()
}

// observe is called with every record that has been written to the lock.
// A record which releases the lease does not name this process as the holder.
func (w *LeaderElectionWatchdog) observe(ler resourcelock.LeaderElectionRecord) {
	if ler.HolderIdentity != w.lock.Identity() {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastRenewed = w.clock.Now()
}

// Name is the same as that of the HealthzAdaptor.
func (w *LeaderElectionWatchdog) Name() string {
	return "leaderElection"
}

func (w *LeaderElectionWatchdog) Check(_ *http.Request) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lastRenewed.IsZero() {
		return nil
	}
	if age := w.clock.Since(w.lastRenewed); age > w.maxAge {
		return fmt.Errorf("the leader election lease was last renewed %v ago, which is more than the allowed %v", age, w.maxAge)
	}
	return nil
}
