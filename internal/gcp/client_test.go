package gcp

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryboe/gcpg/internal/auth"
)

func TestAPIErrorClassifiersMultiDetailAndLocationPolicy(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		statusCode     int
		body           string
		wantLocPolicy  bool
		wantUserProj   bool
		wantSvcDisable bool
	}{
		{
			name:       "403 LOCATION_POLICY_VIOLATED first detail",
			statusCode: http.StatusForbidden,
			body: `{
				"error": {
					"code": 403,
					"status": "PERMISSION_DENIED",
					"message": "Location restricted",
					"details": [{"reason": "LOCATION_POLICY_VIOLATED"}]
				}
			}`,
			wantLocPolicy: true,
		},
		{
			name:       "400 FAILED_PRECONDITION LOCATION_POLICY_VIOLATED second detail",
			statusCode: http.StatusBadRequest,
			body: `{
				"error": {
					"code": 400,
					"status": "FAILED_PRECONDITION",
					"message": "Region denied by org policy",
					"details": [
						{"reason": "ORG_POLICY_CHECK"},
						{"reason": "LOCATION_POLICY_VIOLATED"}
					]
				}
			}`,
			wantLocPolicy: true,
		},
		{
			name:       "412 PreconditionFailure constraints/gcp.resourceLocations violation",
			statusCode: http.StatusPreconditionFailed,
			body: `{
				"error": {
					"code": 412,
					"status": "FAILED_PRECONDITION",
					"message": "Precondition failed",
					"details": [
						{
							"violations": [
								{"type": "constraints/gcp.resourceLocations", "description": "location not allowed"}
							]
						}
					]
				}
			}`,
			wantLocPolicy: true,
		},
		{
			name:       "403 USER_PROJECT_DENIED in second detail",
			statusCode: http.StatusForbidden,
			body: `{
				"error": {
					"code": 403,
					"status": "PERMISSION_DENIED",
					"message": "Caller does not have required permission to use project proj-a.",
					"details": [
						{"reason": "OTHER"},
						{"reason": "USER_PROJECT_DENIED"}
					]
				}
			}`,
			wantUserProj: true,
		},
		{
			name:       "403 SERVICE_DISABLED in second detail",
			statusCode: http.StatusForbidden,
			body: `{
				"error": {
					"code": 403,
					"status": "PERMISSION_DENIED",
					"message": "API disabled",
					"details": [
						{"reason": "INFO"},
						{"reason": "SERVICE_DISABLED"}
					]
				}
			}`,
			wantSvcDisable: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := parseAPIError(tc.statusCode, []byte(tc.body))
			if got := IsLocationPolicyViolated(err); got != tc.wantLocPolicy {
				t.Errorf("IsLocationPolicyViolated = %v, want %v (err=%+v)", got, tc.wantLocPolicy, err)
			}
			if got := IsUserProjectDenied(err); got != tc.wantUserProj {
				t.Errorf("IsUserProjectDenied = %v, want %v (err=%+v)", got, tc.wantUserProj, err)
			}
			if got := IsServiceDisabled(err); got != tc.wantSvcDisable {
				t.Errorf("IsServiceDisabled = %v, want %v (err=%+v)", got, tc.wantSvcDisable, err)
			}
		})
	}
}

func TestPatchFirewallClearsTargetServiceAccountsWithNull(t *testing.T) {
	t.Parallel()

	var patchBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/firewalls/fw-1"):
			b, _ := io.ReadAll(r.Body)
			patchBody = string(b)
			_ = json.MarshalWrite(w, map[string]any{"name": "op-1", "status": "DONE"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(creds, ClientOptions{
		Endpoints:    Endpoints{Compute: srv.URL},
		PollInterval: time.Millisecond,
	})

	fw := Firewall{
		Priority:          100,
		TargetTags:        []string{"gcpg-relay-vpc-1"},
		DestinationRanges: []string{"10.0.1.3/32"},
		Allowed:           []FirewallRule{{IPProtocol: "tcp", Ports: []string{"3307", "5433"}}},
	}
	if err := client.PatchFirewall(context.Background(), "proj-1", "fw-1", fw, true); err != nil {
		t.Fatalf("PatchFirewall failed: %v", err)
	}
	if !strings.Contains(patchBody, `"targetServiceAccounts":null`) {
		t.Fatalf("expected explicit targetServiceAccounts:null in PATCH payload, got: %s", patchBody)
	}
}

func TestTransientRetryWithBackoffAndMethodSafety(t *testing.T) {
	t.Parallel()

	var getHits, notFoundHits, post500Hits, post503Hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/services/svc-retry"):
			n := getHits.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":429,"message":"rate limited"}}`))
				return
			}
			if n == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":503,"message":"unavailable"}}`))
				return
			}
			_ = json.MarshalWrite(w, CloudRunService{Name: "svc-retry", URI: "https://svc-retry.run.app"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/services/svc-404"):
			notFoundHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"not found"}}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/firewalls") && r.Header.Get("X-Goog-User-Project") == "proj-500":
			post500Hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"code":500,"message":"internal"}}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/firewalls") && r.Header.Get("X-Goog-User-Project") == "proj-503":
			if post503Hits.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":503,"message":"overloaded"}}`))
				return
			}
			_ = json.MarshalWrite(w, map[string]any{"name": "op-ok", "status": "DONE"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(creds, ClientOptions{
		Endpoints:      Endpoints{CloudRun: srv.URL, Compute: srv.URL},
		PollInterval:   time.Millisecond,
		RetryBaseDelay: time.Millisecond,
	})

	// 1. GET retries 429 and 503 and succeeds on attempt 3.
	svc, err := client.GetCloudRunService(context.Background(), "proj-1", "us-west1", "svc-retry")
	if err != nil || svc.URI != "https://svc-retry.run.app" || getHits.Load() != 3 {
		t.Fatalf("expected GET retry success on attempt 3, got svc=%+v err=%v hits=%d", svc, err, getHits.Load())
	}

	// 2. Non-retryable 404 fails immediately without retry.
	if _, err := client.GetCloudRunService(context.Background(), "proj-1", "us-west1", "svc-404"); !IsNotFound(err) || notFoundHits.Load() != 1 {
		t.Fatalf("expected immediate 404 without retry, err=%v hits=%d", err, notFoundHits.Load())
	}

	// 3. POST create does NOT retry 500 (avoid double-mutation on uncertain state),
	//    but DOES retry 503 overload and succeeds.
	if err := client.CreateFirewall(context.Background(), "proj-500", Firewall{Name: "fw-1"}); err == nil || post500Hits.Load() != 1 {
		t.Fatalf("expected POST 500 not to retry, err=%v hits=%d", err, post500Hits.Load())
	}
	if err := client.CreateFirewall(context.Background(), "proj-503", Firewall{Name: "fw-1"}); err != nil || post503Hits.Load() != 2 {
		t.Fatalf("expected POST 503 to retry once and succeed, err=%v hits=%d", err, post503Hits.Load())
	}
}

func TestAsyncLROErrorsPreserveTypedStatusCodes(t *testing.T) {
	t.Parallel()

	// Cloud Run LRO gRPC status code classification.
	crNotFound := checkCloudRunOpError(cloudRunOperation{
		Name:  "projects/p/locations/r/operations/op-1",
		Done:  true,
		Error: &struct{ Code int `json:"code"`; Message string `json:"message"` }{Code: 5, Message: "missing"},
	})
	if !IsNotFound(crNotFound) {
		t.Fatalf("expected Cloud Run gRPC code 5 to classify as IsNotFound, got %v", crNotFound)
	}
	crAlreadyExists := checkCloudRunOpError(cloudRunOperation{
		Name:  "op-2",
		Done:  true,
		Error: &struct{ Code int `json:"code"`; Message string `json:"message"` }{Code: 6, Message: "exists"},
	})
	if !IsConflict(crAlreadyExists) {
		t.Fatalf("expected Cloud Run gRPC code 6 to classify as IsConflict, got %v", crAlreadyExists)
	}
	crPermDenied := checkCloudRunOpError(cloudRunOperation{
		Name:  "op-3",
		Done:  true,
		Error: &struct{ Code int `json:"code"`; Message string `json:"message"` }{Code: 7, Message: "denied"},
	})
	if !IsPermissionDenied(crPermDenied) {
		t.Fatalf("expected Cloud Run gRPC code 7 to classify as IsPermissionDenied, got %v", crPermDenied)
	}

	// Compute LRO error classification (both via code string and httpErrorStatusCode).
	var opConflict computeOperation
	if err := json.Unmarshal([]byte(`{
		"name": "op-fw-1",
		"status": "DONE",
		"error": {"errors": [{"code": "RESOURCE_ALREADY_EXISTS", "message": "already exists"}]}
	}`), &opConflict); err != nil {
		t.Fatal(err)
	}
	if err := checkComputeOpError(opConflict); !IsConflict(err) {
		t.Fatalf("expected Compute RESOURCE_ALREADY_EXISTS LRO to classify as IsConflict, got %v", err)
	}

	var opNotFound computeOperation
	if err := json.Unmarshal([]byte(`{
		"name": "op-fw-2",
		"status": "DONE",
		"httpErrorStatusCode": 404,
		"error": {"errors": [{"code": "RESOURCE_NOT_FOUND", "message": "gone"}]}
	}`), &opNotFound); err != nil {
		t.Fatal(err)
	}
	if err := checkComputeOpError(opNotFound); !IsNotFound(err) {
		t.Fatalf("expected Compute RESOURCE_NOT_FOUND LRO to classify as IsNotFound, got %v", err)
	}
}

func TestWaitCloudRunServiceReadyWaitsForObservedGeneration(t *testing.T) {
	t.Parallel()

	var getCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/services/svc-gen"):
			// Return protojson string-encoded generation "2" inside completed LRO response.
			_, _ = w.Write([]byte(`{
				"name": "projects/proj-1/locations/us-west1/operations/op-1",
				"done": true,
				"response": {"name": "svc-gen", "generation": "2", "observedGeneration": "1"}
			}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/services/svc-gen"):
			if getCalls.Add(1) == 1 {
				// First GET returns stale observedGeneration "1" despite reconciling:false & Ready!
				_, _ = w.Write([]byte(`{
					"name": "svc-gen",
					"uri": "https://svc-gen.run.app",
					"generation": "2",
					"observedGeneration": "1",
					"reconciling": false,
					"terminalCondition": {"type": "Ready", "state": "CONDITION_SUCCEEDED"}
				}`))
				return
			}
			// Second GET reflects converged generation "2".
			_, _ = w.Write([]byte(`{
				"name": "svc-gen",
				"uri": "https://svc-gen.run.app",
				"generation": "2",
				"observedGeneration": "2",
				"reconciling": false,
				"terminalCondition": {"type": "Ready", "state": "CONDITION_SUCCEEDED"}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(creds, ClientOptions{
		Endpoints:    Endpoints{CloudRun: srv.URL},
		PollInterval: time.Millisecond,
	})

	svc, err := client.PatchCloudRunService(context.Background(), "proj-1", "us-west1", "svc-gen", CloudRunService{Etag: "e1"}, []string{"customAudiences"})
	if err != nil {
		t.Fatalf("PatchCloudRunService failed: %v", err)
	}
	if getCalls.Load() != 2 {
		t.Fatalf("expected waitCloudRunServiceReady to poll past stale observedGeneration (2 calls), got %d", getCalls.Load())
	}
	if svc.Generation != 2 || svc.ObservedGeneration != 2 {
		t.Fatalf("unexpected converged generations: gen=%d observed=%d", svc.Generation, svc.ObservedGeneration)
	}
}

func TestListPagesSendsCorrectPaginationParams(t *testing.T) {
	t.Parallel()

	seen := make(map[string]string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		q := r.URL.Query()
		switch {
		case strings.HasSuffix(r.URL.Path, "/locations"):
			seen["run-locations"] = q.Get("pageSize")
			_ = json.MarshalWrite(w, map[string]any{"locations": []any{}})
		case strings.HasSuffix(r.URL.Path, "/services"):
			seen["run-services"] = q.Get("pageSize")
			_ = json.MarshalWrite(w, map[string]any{"services": []any{}})
		case strings.HasSuffix(r.URL.Path, "/subnetworks"):
			seen["compute-subnets"] = q.Get("maxResults")
			_ = json.MarshalWrite(w, map[string]any{"items": []any{}})
		case strings.HasSuffix(r.URL.Path, "/forwardingRules"):
			seen["compute-fr"] = q.Get("maxResults")
			_ = json.MarshalWrite(w, map[string]any{"items": []any{}})
		case strings.Contains(r.URL.Path, "/clusters/-/instances"):
			seen["alloydb-instances"] = q.Get("pageSize")
			_ = json.MarshalWrite(w, map[string]any{"instances": []any{}})
		case strings.HasSuffix(r.URL.Path, "/clusters"):
			seen["alloydb-clusters"] = q.Get("pageSize")
			_ = json.MarshalWrite(w, map[string]any{"clusters": []any{}})
		case strings.HasSuffix(r.URL.Path, "/instances"):
			seen["sql-instances"] = q.Get("maxResults")
			_ = json.MarshalWrite(w, map[string]any{"items": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(creds, ClientOptions{
		Endpoints:    Endpoints{SQLAdmin: srv.URL, AlloyDB: srv.URL, Compute: srv.URL, CloudRun: srv.URL},
		PollInterval: time.Millisecond,
	})

	ctx := context.Background()
	if _, err := client.ListCloudRunLocations(ctx, "p"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListCloudRunServices(ctx, "p", "us-west1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListSubnetworks(ctx, "p", "us-west1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListForwardingRules(ctx, "p", "us-west1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListCloudSQLInstances(ctx, "p"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListAlloyDBClusters(ctx, "p", "us-west1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListAlloyDBInstances(ctx, "p", "us-west1", "-"); err != nil {
		t.Fatal(err)
	}

	want := map[string]string{
		"run-locations":     "500",
		"run-services":      "1000",
		"compute-subnets":   "500",
		"compute-fr":        "500",
		"sql-instances":     "1000",
		"alloydb-clusters":  "1000",
		"alloydb-instances": "1000",
	}
	for k, wantVal := range want {
		if seen[k] != wantVal {
			t.Errorf("%s pagination param = %q, want %q", k, seen[k], wantVal)
		}
	}
}
