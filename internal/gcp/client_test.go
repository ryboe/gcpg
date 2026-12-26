package gcp

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
