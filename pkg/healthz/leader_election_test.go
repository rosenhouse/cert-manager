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

package healthz_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	fakeclock "k8s.io/utils/clock/testing"

	"github.com/cert-manager/cert-manager/pkg/healthz"
)

const (
	leaseDuration   = 60 * time.Second
	watchdogTimeout = 20 * time.Second
)

// TestLeaderElectionWatchdog checks how the watchdog responds to each of the
// calls that a LeaderElector makes to its lock.
func TestLeaderElectionWatchdog(t *testing.T) {
	var (
		held         = resourcelock.LeaderElectionRecord{HolderIdentity: localIdentity}
		released     = resourcelock.LeaderElectionRecord{}
		remote       = resourcelock.LeaderElectionRecord{HolderIdentity: remoteIdentity}
		errSimulated = errors.New("simulated error")
	)

	type step struct {
		call func(context.Context, resourcelock.Interface) error
		// How long passes after the call.
		wait time.Duration
	}
	create := func(ctx context.Context, l resourcelock.Interface) error { return l.Create(ctx, held) }
	renew := func(ctx context.Context, l resourcelock.Interface) error { return l.Update(ctx, held) }
	release := func(ctx context.Context, l resourcelock.Interface) error { return l.Update(ctx, released) }
	get := func(ctx context.Context, l resourcelock.Interface) error { _, _, err := l.Get(ctx); return err }
	writeRemote := func(ctx context.Context, l resourcelock.Interface) error { return l.Update(ctx, remote) }

	tests := []struct {
		name  string
		lock  *fakeResourceLock
		steps []step
		// The error that every call is expected to return.
		expectCallError error
		expectHealthy   bool
	}{
		{
			name:          "healthy if the lease has never been acquired, however much time passes",
			lock:          &fakeResourceLock{record: &remote},
			steps:         []step{{get, 24 * time.Hour}},
			expectHealthy: true,
		},
		{
			name:          "healthy if the lease was acquired recently, by creating it",
			steps:         []step{{create, leaseDuration + watchdogTimeout}},
			expectHealthy: true,
		},
		{
			name:          "healthy if the lease was acquired recently, by updating it",
			steps:         []step{{renew, leaseDuration + watchdogTimeout}},
			expectHealthy: true,
		},
		{
			name:          "unhealthy if the lease was acquired too long ago",
			steps:         []step{{create, leaseDuration + watchdogTimeout + time.Nanosecond}},
			expectHealthy: false,
		},
		{
			name: "healthy if the lease was renewed recently",
			steps: []step{
				{create, leaseDuration + watchdogTimeout},
				{renew, leaseDuration + watchdogTimeout},
				{renew, leaseDuration + watchdogTimeout},
			},
			expectHealthy: true,
		},
		{
			name: "unhealthy if the lease was renewed too long ago",
			steps: []step{
				{create, time.Second},
				{renew, leaseDuration + watchdogTimeout + time.Nanosecond},
			},
			expectHealthy: false,
		},
		{
			name: "reading the lease does not count as renewing it",
			steps: []step{
				{create, leaseDuration},
				{get, watchdogTimeout + time.Nanosecond},
			},
			expectHealthy: false,
		},
		{
			name:            "failing to create the lease does not count as acquiring it",
			lock:            &fakeResourceLock{createError: errSimulated},
			steps:           []step{{create, 24 * time.Hour}},
			expectCallError: errSimulated,
			expectHealthy:   true,
		},
		{
			name:            "failing to update the lease does not count as acquiring it",
			lock:            &fakeResourceLock{updateError: errSimulated},
			steps:           []step{{renew, 24 * time.Hour}},
			expectCallError: errSimulated,
			expectHealthy:   true,
		},
		{
			name:          "writing a lease which is held by another process does not count as acquiring it",
			steps:         []step{{writeRemote, 24 * time.Hour}},
			expectHealthy: true,
		},
		{
			// This is where the watchdog differs from the HealthzAdaptor.
			name: "releasing the lease does not count as renewing it",
			steps: []step{
				{create, leaseDuration},
				{release, watchdogTimeout + time.Nanosecond},
			},
			expectHealthy: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lock := tc.lock
			if lock == nil {
				lock = &fakeResourceLock{}
			}
			clock := fakeclock.NewFakeClock(time.Now())
			watchdog := healthz.NewLeaderElectionWatchdog(lock, clock, leaseDuration, watchdogTimeout)

			for _, s := range tc.steps {
				require.Equal(t, tc.expectCallError, s.call(t.Context(), watchdog))
				clock.Step(s.wait)
			}

			err := watchdog.Check(nil)
			if tc.expectHealthy {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, "the leader election lease was last renewed 1m20.000000001s ago, which is more than the allowed 1m20s")
			}
		})
	}
}
