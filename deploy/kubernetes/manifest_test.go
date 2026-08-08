package kubernetes_test

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type manifest struct {
	APIVersion string            `yaml:"apiVersion"`
	Kind       string            `yaml:"kind"`
	Metadata   metadata          `yaml:"metadata"`
	Spec       map[string]any    `yaml:"spec"`
	Data       map[string]string `yaml:"data"`
}

type metadata struct {
	Name      string            `yaml:"name"`
	Namespace string            `yaml:"namespace"`
	Labels    map[string]string `yaml:"labels"`
}

func TestManifestSecurityBoundary(t *testing.T) {
	docs := loadManifests(t)

	namespace := find(t, docs, "Namespace", "protected-tool")
	if namespace.Metadata.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		t.Fatal("namespace must enforce the restricted Pod Security profile")
	}

	service := find(t, docs, "Service", "protected-tool")
	ports := slice(t, service.Spec["ports"])
	if len(ports) != 1 || integer(t, object(t, ports[0])["port"]) != 80 || object(t, ports[0])["targetPort"] != "http" {
		t.Fatalf("Service must expose only port 80 targeting OIDCGate's named http port: %#v", ports)
	}

	ingress := find(t, docs, "Ingress", "protected-tool")
	rules := slice(t, ingress.Spec["rules"])
	http := object(t, object(t, rules[0])["http"])
	paths := slice(t, http["paths"])
	backend := object(t, object(t, paths[0])["backend"])
	backendService := object(t, backend["service"])
	if backendService["name"] != "protected-tool" || object(t, backendService["port"])["name"] != "http" {
		t.Fatalf("Ingress must route only to the gate Service: %#v", backendService)
	}

	policy := find(t, docs, "NetworkPolicy", "protected-tool")
	ingressRules := slice(t, policy.Spec["ingress"])
	policyPorts := slice(t, object(t, ingressRules[0])["ports"])
	if len(policyPorts) != 1 || integer(t, object(t, policyPorts[0])["port"]) != 4180 {
		t.Fatalf("NetworkPolicy must admit only OIDCGate port 4180: %#v", policyPorts)
	}
	from := slice(t, object(t, ingressRules[0])["from"])
	peer := object(t, from[0])
	if peer["namespaceSelector"] == nil || peer["podSelector"] == nil {
		t.Fatal("NetworkPolicy source must constrain both ingress namespace and pods")
	}
}

func TestDeploymentHardeningAndConfiguration(t *testing.T) {
	docs := loadManifests(t)
	deployment := find(t, docs, "Deployment", "protected-tool")
	template := object(t, deployment.Spec["template"])
	podSpec := object(t, template["spec"])
	if podSpec["automountServiceAccountToken"] != false {
		t.Fatal("service account token must not be mounted")
	}
	if integer(t, podSpec["terminationGracePeriodSeconds"]) <= 15 {
		t.Fatal("pod termination grace period must exceed OIDCGate shutdown timeout")
	}
	containers := slice(t, podSpec["containers"])
	if len(containers) != 2 {
		t.Fatalf("want application and OIDCGate containers, got %d", len(containers))
	}
	for _, raw := range containers {
		container := object(t, raw)
		security := object(t, container["securityContext"])
		if security["allowPrivilegeEscalation"] != false || security["readOnlyRootFilesystem"] != true {
			t.Fatalf("container %v is not hardened", container["name"])
		}
		if container["resources"] == nil {
			t.Fatalf("container %v lacks resource bounds", container["name"])
		}
	}
	gate := object(t, containers[1])
	if gate["name"] != "oidcgate" || gate["readinessProbe"] == nil || gate["livenessProbe"] == nil {
		t.Fatal("OIDCGate must define readiness and liveness probes")
	}

	configMap := find(t, docs, "ConfigMap", "oidcgate")
	config := configMap.Data["oidcgate.yaml"]
	for _, required := range []string{
		"external_url: https://tool.example.internal",
		"url: http://127.0.0.1:8080",
		"browser_client_secret: ${OIDCGATE_BROWSER_CLIENT_SECRET}",
		"keys: [${OIDCGATE_SESSION_KEY_CURRENT}]",
	} {
		if !strings.Contains(config, required) {
			t.Errorf("configuration missing %q", required)
		}
	}
	if strings.Contains(config, "allow_unauthenticated: true") {
		t.Fatal("production example enables the development authentication bypass")
	}
}

func loadManifests(t *testing.T) []manifest {
	t.Helper()
	f, err := os.Open("oidcgate.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	decoder := yaml.NewDecoder(f)
	var docs []manifest
	for {
		var doc manifest
		if err := decoder.Decode(&doc); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatal(err)
		}
		if doc.Kind != "" {
			docs = append(docs, doc)
		}
	}
	return docs
}

func find(t *testing.T, docs []manifest, kind, name string) manifest {
	t.Helper()
	for _, doc := range docs {
		if doc.Kind == kind && doc.Metadata.Name == name {
			return doc
		}
	}
	t.Fatalf("missing %s/%s", kind, name)
	return manifest{}
}

func object(t *testing.T, value any) map[string]any {
	t.Helper()
	result, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("want object, got %T", value)
	}
	return result
}

func slice(t *testing.T, value any) []any {
	t.Helper()
	result, ok := value.([]any)
	if !ok {
		t.Fatalf("want array, got %T", value)
	}
	return result
}

func integer(t *testing.T, value any) int {
	t.Helper()
	result, ok := value.(int)
	if !ok {
		t.Fatalf("want integer, got %T", value)
	}
	return result
}
