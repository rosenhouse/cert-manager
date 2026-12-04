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

package certificate

import (
	"context"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cert-manager/cert-manager/e2e-tests/framework"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// This test checks that the liveness probe of the cainjector Deployment and the
// healthz server of the cainjector binary agree on the port and the path.
var _ = framework.CertManagerDescribe("CA Injector", func() {
	f := framework.NewDefaultFramework("cainjector-liveness")

	It("should respond to its liveness probe", func(testingCtx context.Context) {
		By("finding the cainjector Pods")
		cainjectors, err := f.KubeClientSet.CoreV1().Pods(metav1.NamespaceAll).List(testingCtx, metav1.ListOptions{
			LabelSelector: "app.kubernetes.io/name=cainjector,app.kubernetes.io/component=cainjector",
			FieldSelector: "status.phase=Running",
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(cainjectors.Items).NotTo(BeEmpty())

		for _, pod := range cainjectors.Items {
			if pod.DeletionTimestamp != nil {
				continue
			}

			By("finding the liveness probe of Pod " + pod.Name)
			var container *corev1.Container
			for i := range pod.Spec.Containers {
				if pod.Spec.Containers[i].Name == "cert-manager-cainjector" {
					container = &pod.Spec.Containers[i]
				}
			}
			Expect(container).NotTo(BeNil(), "the Pod should have a cainjector container")
			Expect(container.LivenessProbe).NotTo(BeNil())
			Expect(container.LivenessProbe.HTTPGet).NotTo(BeNil())

			// The API server only proxies to numbered ports of a Pod.
			var port int32
			for _, p := range container.Ports {
				if p.Name == container.LivenessProbe.HTTPGet.Port.StrVal {
					port = p.ContainerPort
				}
			}
			Expect(port).NotTo(BeZero(), "the liveness probe should refer to a named port of the container")

			By("calling the liveness probe endpoint of Pod " + pod.Name)
			body, err := f.KubeClientSet.CoreV1().Pods(pod.Namespace).
				ProxyGet("http", pod.Name, strconv.Itoa(int(port)), container.LivenessProbe.HTTPGet.Path, map[string]string{"verbose": ""}).
				DoRaw(testingCtx)
			Expect(err).NotTo(HaveOccurred(), string(body))
			Expect(string(body)).To(ContainSubstring("[+]leaderElection ok"))
		}
	})
})
