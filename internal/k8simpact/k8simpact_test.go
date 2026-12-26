package k8simpact

import (
	"strings"
	"testing"

	"github.com/eruallhigh/ithildin/internal/model"
	"github.com/eruallhigh/ithildin/internal/planimpact"
)

func TestAnalyzeManifestDiff_BrokenSelectorAndDeletedSecret(t *testing.T) {
	baseYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:v1
          envFrom:
            - secretRef:
                name: api-db-creds
---
apiVersion: v1
kind: Secret
metadata:
  name: api-db-creds
  namespace: prod
data:
  DATABASE_URL: c2VjcmV0LXZhbHVl
---
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: prod
spec:
  selector:
    app: api
  ports:
    - name: http
      port: 80
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: prod
spec:
  rules:
    - host: api.acme.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  name: http
`
	headYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api-v2
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:v2
          envFrom:
            - secretRef:
                name: api-db-creds
---
apiVersion: v1
kind: Secret
metadata:
  name: api-db-creds-v2
  namespace: prod
data:
  DATABASE_URL: c2VjcmV0LXZhbHVl
---
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: prod
spec:
  selector:
    app: api
  ports:
    - name: web
      port: 8080
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: prod
spec:
  rules:
    - host: api.acme.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  name: http
`
	baseSet, err := ParseManifestBytes("base.yaml", []byte(baseYAML))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	headSet, err := ParseManifestBytes("head.yaml", []byte(headYAML))
	if err != nil {
		t.Fatalf("parse head: %v", err)
	}

	// Ensure secret values are never stored in Fragment.
	frag := baseSet.ToFragment("test")
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("fragment validation failed: %v", errs)
	}

	rep, err := AnalyzeManifestDiff(nil, baseSet, headSet)
	if err != nil {
		t.Fatalf("AnalyzeManifestDiff failed: %v", err)
	}
	if rep.Decision != "BLOCK" && rep.Decision != "WARN" {
		t.Fatalf("expected BLOCK or WARN for broken selector + deleted secret + port mismatch, got %s", rep.Decision)
	}
	if rep.Summary.TotalOutages < 2 {
		t.Fatalf("expected >=2 outages, got %+v changes=%+v", rep.Summary, rep.Changes)
	}
	md := planimpact.FormatMarkdown(rep)
	if !strings.Contains(md, StickyCommentMarker) || !strings.Contains(md, "```mermaid") {
		t.Errorf("expected sticky marker and mermaid diagram in k8s-impact markdown:\n%s", md)
	}
	if strings.Contains(md, "c2VjcmV0LXZhbHVl") {
		t.Errorf("secret value leaked into markdown!")
	}
}

func TestAnalyzeManifestDiff_ExternalSecretImageBumpIsSafe(t *testing.T) {
	baseYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:v1
          envFrom:
            - secretRef:
                name: vault-managed-db
`
	headYAML := strings.Replace(baseYAML, "ghcr.io/acme/api:v1", "ghcr.io/acme/api:v2", 1)

	baseSet, err := ParseManifestBytes("base.yaml", []byte(baseYAML))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	headSet, err := ParseManifestBytes("head.yaml", []byte(headYAML))
	if err != nil {
		t.Fatalf("parse head: %v", err)
	}

	rep, err := AnalyzeManifestDiff(nil, baseSet, headSet)
	if err != nil {
		t.Fatalf("AnalyzeManifestDiff failed: %v", err)
	}
	if rep.Decision != "PASS" || rep.OverallSeverity != model.ImpactSafe || rep.Summary.TotalOutages != 0 {
		t.Fatalf("expected PASS/SAFE with 0 outages for external secret image bump, got decision=%s severity=%s outages=%d changes=%+v",
			rep.Decision, rep.OverallSeverity, rep.Summary.TotalOutages, rep.Changes)
	}
}

func TestAnalyzeManifestDiff_TargetPortPDBMultiHostAndSARIF(t *testing.T) {
	baseYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:v1
          ports:
            - name: http
              containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: prod
spec:
  selector:
    app: api
  ports:
    - name: http
      port: 80
      targetPort: 8080
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: api-pdb
  namespace: prod
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: api
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: multi
  namespace: prod
spec:
  rules:
    - host: api.acme.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  number: 80
    - host: admin.acme.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  number: 80
`
	headYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:v1
          ports:
            - name: http
              containerPort: 9090
---
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: prod
spec:
  selector:
    app: api
  ports:
    - name: http
      port: 80
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: multi
  namespace: prod
spec:
  rules:
    - host: api.acme.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  number: 80
    - host: admin.acme.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  number: 80
`
	baseSet, err := ParseManifestBytes("deploy/base.yaml", []byte(baseYAML))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	headSet, err := ParseManifestBytes("deploy/head.yaml", []byte(headYAML))
	if err != nil {
		t.Fatalf("parse head: %v", err)
	}
	if len(baseSet.Routes) != 2 {
		t.Fatalf("expected 2 distinct route entities for multi-host Ingress, got %d: %+v", len(baseSet.Routes), baseSet.Routes)
	}
	rep, err := AnalyzeManifestDiff(nil, baseSet, headSet)
	if err != nil {
		t.Fatalf("AnalyzeManifestDiff failed: %v", err)
	}
	sawTargetPort := false
	sawPDB := false
	for _, ch := range rep.Changes {
		if ch.ResourceType == "Service" && ch.Line > 0 && ch.File == "deploy/head.yaml" {
			sawTargetPort = true
		}
		if ch.ResourceType == "PodDisruptionBudget" && ch.PlanAction == "delete" {
			sawPDB = true
		}
	}
	if !sawTargetPort {
		t.Errorf("expected Service targetPort mismatch with line number, got %+v", rep.Changes)
	}
	if !sawPDB {
		t.Errorf("expected PodDisruptionBudget deletion warning, got %+v", rep.Changes)
	}
	sarif, err := planimpact.FormatSARIF(rep)
	if err != nil || !strings.Contains(string(sarif), `"physicalLocation"`) || !strings.Contains(string(sarif), `"startLine"`) {
		t.Errorf("expected SARIF with physicalLocation and startLine, err=%v out=%s", err, string(sarif))
	}
}

func TestAnalyzeManifestDiff_DeletedSecretWithImageBumpDoesNotEmitBenign(t *testing.T) {
	baseYAML := `
apiVersion: v1
kind: Secret
metadata:
  name: db-creds
  namespace: prod
data:
  DATABASE_URL: ZHVtbXk=
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: legacy-locked
  namespace: prod
spec:
  maxUnavailable: 0
  selector:
    matchLabels:
      app: worker
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: prod
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: worker
    spec:
      containers:
        - name: worker
          image: ghcr.io/acme/worker:1.0
          envFrom:
            - secretRef:
                name: db-creds
`
	headYAML := `
apiVersion: v1
kind: Secret
metadata:
  name: db-creds-v2
  namespace: prod
data:
  DATABASE_URL: ZHVtbXk=
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: legacy-locked
  namespace: prod
spec:
  maxUnavailable: 0
  selector:
    matchLabels:
      app: worker
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: prod
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: worker
    spec:
      containers:
        - name: worker
          image: ghcr.io/acme/worker:1.1
          envFrom:
            - secretRef:
                name: db-creds
`
	baseSet, err := ParseManifestBytes("base.yaml", []byte(baseYAML))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	headSet, err := ParseManifestBytes("head.yaml", []byte(headYAML))
	if err != nil {
		t.Fatalf("parse head: %v", err)
	}
	rep, err := AnalyzeManifestDiffInDir(nil, baseSet, headSet, ".")
	if err != nil {
		t.Fatalf("AnalyzeManifestDiffInDir failed: %v", err)
	}
	if rep.Summary.BenignUpdates != 0 {
		t.Fatalf("expected 0 benign updates when mounted secret is deleted, got %+v changes=%+v", rep.Summary, rep.Changes)
	}
	if len(rep.Changes) != 1 || rep.Changes[0].ResourceType != "Secret" || rep.Changes[0].Decision != "BLOCK" {
		t.Fatalf("expected ONLY Secret BLOCK change (no benign row, no unchanged legacy PDB warning), got %+v", rep.Changes)
	}
}

func TestAnalyzeManifestDiff_SameHostMultiIngressMergesBackends(t *testing.T) {
	baseYAML := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: auth-ing
  namespace: prod
spec:
  rules:
    - host: api.acme.internal
      http:
        paths:
          - path: /auth
            pathType: Prefix
            backend:
              service:
                name: auth
                port:
                  number: 80
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: orders-ing
  namespace: prod
spec:
  rules:
    - host: api.acme.internal
      http:
        paths:
          - path: /orders
            pathType: Prefix
            backend:
              service:
                name: orders
                port:
                  number: 80
---
apiVersion: v1
kind: Service
metadata:
  name: auth
  namespace: prod
spec:
  ports:
    - port: 80
---
apiVersion: v1
kind: Service
metadata:
  name: orders
  namespace: prod
spec:
  ports:
    - port: 80
`
	headYAML := strings.Replace(baseYAML, "name: auth\n  namespace: prod", "name: auth-v2\n  namespace: prod", 1)
	baseSet, err := ParseManifestBytes("base.yaml", []byte(baseYAML))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	headSet, err := ParseManifestBytes("head.yaml", []byte(headYAML))
	if err != nil {
		t.Fatalf("parse head: %v", err)
	}
	rt := baseSet.Routes["route:api.acme.internal"]
	if rt == nil || len(rt.Backends) != 2 {
		t.Fatalf("expected merged route:api.acme.internal with 2 backends, got %+v", rt)
	}
	rep, err := AnalyzeManifestDiff(nil, baseSet, headSet)
	if err != nil {
		t.Fatalf("AnalyzeManifestDiff failed: %v", err)
	}
	if rep.Decision != "BLOCK" && rep.Decision != "WARN" {
		t.Fatalf("expected BLOCK or WARN when /auth backend Service disappears, got %s", rep.Decision)
	}
}
