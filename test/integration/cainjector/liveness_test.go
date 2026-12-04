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

package cainjector

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cert-manager/cert-manager/cainjector-binary/app"
	"github.com/cert-manager/cert-manager/cainjector-binary/app/options"
	"github.com/cert-manager/cert-manager/internal/test/paths"
	"github.com/cert-manager/cert-manager/test/apiserver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	fakeclock "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const leaseName = "cert-manager-cainjector-leader-election"

// TestLiveness starts cainjector and checks its /livez endpoint while it is
// waiting for the cert-manager CRDs, and then while it is the leader.
// It also checks that leader election still creates the same Lease, Events and
// metrics.
//
// NOTE: cainjector can only be started once per process, because the names of
// its controllers are registered globally, so this test fails under `-count`.
func TestLiveness(t *testing.T) {
	env, stopControlPlane := apiserver.RunBareControlPlane(t)
	defer stopControlPlane()

	kubeClient, err := kubernetes.NewForConfig(env.Config)
	require.NoError(t, err)

	namespace, err := kubeClient.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{
		GenerateName: "cainjector-liveness-",
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	leases := kubeClient.CoordinationV1().Leases(namespace.Name)

	// cainjector finds the API server using the KUBECONFIG environment variable.
	user, err := env.ControlPlane.AddUser(envtest.User{Name: "cainjector", Groups: []string{"system:masters"}}, env.Config)
	require.NoError(t, err)
	kubeConfig, err := user.KubeConfig()
	require.NoError(t, err)
	kubeConfigPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(kubeConfigPath, kubeConfig, 0o600))
	t.Setenv("KUBECONFIG", kubeConfigPath)

	cfg, err := options.NewCAInjectorConfiguration()
	require.NoError(t, err)
	cfg.LeaderElectionConfig.Namespace = namespace.Name
	// The lease duration is not the default, in order to check that it is used.
	cfg.LeaderElectionConfig.LeaseDuration = 30 * time.Second
	cfg.LeaderElectionConfig.RenewDeadline = 20 * time.Second
	cfg.LeaderElectionConfig.RetryPeriod = time.Second
	cfg.MetricsListenAddress = freeLocalAddress(t)
	cfg.HealthzListenAddress = freeLocalAddress(t)
	metricsURL := "http://" + cfg.MetricsListenAddress + "/metrics"
	livezURL := "http://" + cfg.HealthzListenAddress + "/livez?verbose"

	// The lease duration plus the timeout of 20 seconds.
	const maxAge = 50 * time.Second
	clock := fakeclock.NewFakeClock(time.Now())

	ctx, stopCAInjector := context.WithCancel(t.Context())
	defer stopCAInjector()
	stopped := make(chan error, 1)
	go func() {
		err := app.Run(cfg, ctx, clock)
		if ctx.Err() == nil {
			t.Errorf("cainjector stopped unexpectedly: %v", err)
		}
		stopped <- err
	}()

	requireEventually := func(condition func(*assert.CollectT), msg string) {
		t.Helper()
		require.EventuallyWithT(t, condition, 30*time.Second, 100*time.Millisecond, msg)
	}
	requireLive := func(msg string) {
		t.Helper()
		requireEventually(func(c *assert.CollectT) {
			status, body, err := httpGet(t.Context(), livezURL)
			require.NoError(c, err)
			assert.Equal(c, http.StatusOK, status, body)
			assert.Contains(c, body, "[+]leaderElection ok")
		}, msg)
	}

	requireEvents := func(msg string, expectedMessages ...string) {
		t.Helper()
		requireEventually(func(c *assert.CollectT) {
			events, err := kubeClient.CoreV1().Events(namespace.Name).List(t.Context(), metav1.ListOptions{})
			require.NoError(c, err)
			var messages []string
			for _, event := range events.Items {
				assert.Equal(c, "Lease", event.InvolvedObject.Kind)
				assert.Equal(c, leaseName, event.InvolvedObject.Name)
				messages = append(messages, event.Message)
			}
			assert.ElementsMatch(c, expectedMessages, messages)
		}, msg)
	}

	// Without the CRDs, cainjector does not start leader election and stays live.
	requireLive("cainjector should be live while it is waiting for the CRDs")
	clock.Step(24 * time.Hour)
	requireLive("cainjector should be live while it is waiting for the CRDs")
	_, err = leases.Get(t.Context(), leaseName, metav1.GetOptions{})
	require.True(t, apierrors.IsNotFound(err), "cainjector should not have started its leader election without the CRDs, but: %v", err)

	crdDirectory, err := paths.CRDDirectory()
	require.NoError(t, err)
	_, err = envtest.InstallCRDs(env.Config, envtest.CRDInstallOptions{Paths: []string{crdDirectory}, ErrorIfPathMissing: true})
	require.NoError(t, err)

	var lease *coordinationv1.Lease
	requireEventually(func(c *assert.CollectT) {
		lease, err = leases.Get(t.Context(), leaseName, metav1.GetOptions{})
		require.NoError(c, err)
		require.NotNil(c, lease.Spec.HolderIdentity)
		assert.NotEmpty(c, *lease.Spec.HolderIdentity)
	}, "cainjector should become the leader when the CRDs have been installed")
	assert.Equal(t, map[string]string{"app.kubernetes.io/managed-by": "cert-manager-cainjector"}, lease.Labels)
	identity := *lease.Spec.HolderIdentity
	assert.Equal(t, new(int32(30)), lease.Spec.LeaseDurationSeconds)
	requireEvents("cainjector should record an event when it becomes the leader", identity+" became leader")
	requireLive("cainjector should be live while it is the leader")

	requireEventually(func(c *assert.CollectT) {
		status, body, err := httpGet(t.Context(), metricsURL)
		require.NoError(c, err)
		assert.Equal(c, http.StatusOK, status, body)
		assert.Contains(c, body, `leader_election_master_status{name="`+leaseName+`"} 1`)
	}, "cainjector should have a metric for its leader election")

	// The fake clock only moves when it is stepped, so the lease is maxAge old
	// after the first step. This is retried if cainjector renews the lease in
	// the middle of it.
	requireEventually(func(c *assert.CollectT) {
		clock.Step(maxAge)
		status, body, err := httpGet(t.Context(), livezURL)
		require.NoError(c, err)
		require.Equal(c, http.StatusOK, status, body)

		clock.Step(time.Nanosecond)
		status, body, err = httpGet(t.Context(), livezURL)
		require.NoError(c, err)
		assert.Equal(c, http.StatusInternalServerError, status, body)
		assert.Contains(c, body, "[-]leaderElection failed")
	}, "cainjector should stop being live when it is the leader and has not renewed its lease for longer than maxAge")
	requireLive("cainjector should be live again when it has renewed its lease")

	// An unused connection delays the shutdown of the healthz server, which
	// should not be an error.
	dialer := net.Dialer{}
	idleConnection, err := dialer.DialContext(t.Context(), "tcp", cfg.HealthzListenAddress)
	require.NoError(t, err)
	defer idleConnection.Close()

	stopCAInjector()
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(time.Minute):
		t.Fatal("cainjector should stop when its context is cancelled")
	}
	lease, err = leases.Get(t.Context(), leaseName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Empty(t, lease.Spec.HolderIdentity, "cainjector should release the lease when it stops")
	// A real cainjector usually exits before this event has been sent.
	requireEvents("cainjector should record an event when it stops leading", identity+" became leader", identity+" stopped leading")
	_, _, err = httpGet(t.Context(), livezURL)
	assert.Error(t, err, "the healthz server should stop when cainjector stops")
}

// freeLocalAddress returns a local address which nothing is listening on.
func freeLocalAddress(t *testing.T) string {
	lc := net.ListenConfig{}
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().String()
}

func httpGet(ctx context.Context, url string) (int, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, "", err
	}
	// #nosec G704 -- safe in test: request targets controlled test server
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, "", fmt.Errorf("failed to read response body: %w", err)
	}
	return resp.StatusCode, string(body), nil
}
