package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/relay"
	"github.com/ryboe/gcpg/internal/tunnel"
	"github.com/ryboe/gcpg/internal/uri"
)

type fakeGCPState struct {
	mu sync.Mutex

	projectID      string
	projectNumber  string
	sqlDisabled    bool
	alloyDisabled  bool
	alloyForbidden  bool
	forceConflict     int  // number of 409 responses on Cloud Run PATCH before succeeding
	forceFWConflict   bool // simulate concurrent CreateFirewall 409 race once
	forceRunDelete404 bool // simulate concurrent Cloud Run DELETE 404 race once
	omitIDToken       bool // omit id_token from /token response

	sqlInstances      map[string]gcp.CloudSQLInstance
	alloyClusters     map[string]gcp.AlloyDBCluster
	alloyInstances    map[string]gcp.AlloyDBInstance
	subnets           []gcp.Subnetwork
	forwardingRules   []gcp.ForwardingRule
	serviceAccounts   map[string]gcp.ServiceAccount
	runRegions        []string
	restrictedRegions map[string]bool
	runServices       map[string]gcp.CloudRunService // key: region+"/"+serviceID
	firewalls         map[string]gcp.Firewall
	effectiveFW       gcp.EffectiveFirewallsResponse
	effectiveFWErr       bool
	forwardingRulesDeny  bool
	runGetForbidden      bool
	sqlUserProjectDenied bool
	firewallGetForbidden bool
	subnetListForbidden  bool
	nilTerminalOnce      bool
	runPerms          []string
	projPerms         []string

	tokenHits         int
	userinfoHits      int
	runLocationsHits  int
	runServiceGetHits int
	runPermHits       int
	subnetListHits    int
	sqlListHits       int
	createOrder      []string
	lastPatchMask    string
	lastPatchBody    string
	lastQuotaHeader  string
	deletedSAs       []string
}

func newBaseFakeGCPState() *fakeGCPState {
	return &fakeGCPState{
		projectID:     "proj-a",
		projectNumber: "123456789012",
		alloyDisabled: true,
		sqlInstances: map[string]gcp.CloudSQLInstance{
			"sql-1": {
				Name:            "sql-1",
				Region:          "us-west1",
				State:           "RUNNABLE",
				DatabaseVersion: "POSTGRES_18",
				IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.2.10"}},
				Settings: gcp.CloudSQLSettings{
					DatabaseFlags:   []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
					IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-a/global/networks/vpc-main"},
				},
			},
		},
		subnets:         []gcp.Subnetwork{{Name: "good-sub", Network: "projects/proj-a/global/networks/vpc-main", IPCidrRange: "10.0.2.0/24", StackType: "IPV4_ONLY"}},
		serviceAccounts: make(map[string]gcp.ServiceAccount),
		runRegions:      []string{"us-west1"},
		runServices:     make(map[string]gcp.CloudRunService),
		firewalls:       make(map[string]gcp.Firewall),
		runPerms:        []string{"run.routes.invoke", "run.services.get"},
		projPerms: []string{
			"cloudsql.instances.get", "cloudsql.instances.connect", "cloudsql.instances.login",
			"compute.subnetworks.list", "compute.firewalls.get", "compute.networks.getEffectiveFirewalls",
			"serviceusage.services.use",
		},
	}
}

func newFakeGCPServer(t *testing.T, st *fakeGCPState) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", st.handleToken)
	mux.HandleFunc("/userinfo", st.handleUserinfo)
	mux.HandleFunc("/", st.handleRequest)
	return httptest.NewServer(mux)
}

func (st *fakeGCPState) handleToken(w http.ResponseWriter, _ *http.Request) {
	st.mu.Lock()
	st.tokenHits++
	omitID := st.omitIDToken
	st.mu.Unlock()
	resp := map[string]any{
		"access_token": "acc-1",
		"expires_in":   3600,
	}
	if !omitID {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
		claimsBytes, _ := json.Marshal(auth.JWTClaims{
			Iss:           "https://accounts.google.com",
			Email:         "dev@example.com",
			EmailVerified: true,
			Aud:           "caller-client-id",
			Exp:           time.Now().Add(time.Hour).Unix(),
		})
		resp["id_token"] = hdr + "." + base64.RawURLEncoding.EncodeToString(claimsBytes) + ".sig"
	}
	_ = json.MarshalWrite(w, resp)
}

func (st *fakeGCPState) handleUserinfo(w http.ResponseWriter, _ *http.Request) {
	st.mu.Lock()
	st.userinfoHits++
	st.mu.Unlock()
	_ = json.MarshalWrite(w, map[string]any{
		"email":          "dev@example.com",
		"email_verified": true,
	})
}

func (st *fakeGCPState) handleRequest(w http.ResponseWriter, r *http.Request) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if qp := r.Header.Get("X-Goog-User-Project"); qp != "" {
		st.lastQuotaHeader = qp
	}
	path := r.URL.Path

	switch {
	case st.handleCRM(w, r, path):
	case st.handleSQLAdmin(w, r, path):
	case st.handleAlloyDB(w, r, path):
	case st.handleIAM(w, r, path):
	case st.handleCompute(w, r, path):
	case st.handleCloudRun(w, r, path):
	default:
		writeGCPError(w, 404, "NOT_FOUND", "unhandled fake GCP path "+path)
	}
}

func (st *fakeGCPState) handleCRM(w http.ResponseWriter, r *http.Request, path string) bool {
	if path == "/v3/projects/"+st.projectID && r.Method == http.MethodGet {
		_ = json.MarshalWrite(w, gcp.Project{Name: "projects/" + st.projectNumber, ProjectID: st.projectID})
		return true
	}
	if path == "/v3/projects/"+st.projectID+":testIamPermissions" && r.Method == http.MethodPost {
		_ = json.MarshalWrite(w, map[string]any{"permissions": st.projPerms})
		return true
	}
	return false
}

func (st *fakeGCPState) handleSQLAdmin(w http.ResponseWriter, _ *http.Request, path string) bool {
	prefix := "/v1/projects/" + st.projectID + "/instances"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	if st.sqlDisabled {
		writeGCPError(w, 403, "SERVICE_DISABLED", "sqladmin.googleapis.com has not been used in project")
		return true
	}
	if st.sqlUserProjectDenied {
		writeGCPError(w, 403, "USER_PROJECT_DENIED", "Caller does not have required permission to use project proj-a.")
		return true
	}
	if path == prefix {
		st.sqlListHits++
		items := make([]gcp.CloudSQLInstance, 0, len(st.sqlInstances))
		for _, v := range st.sqlInstances {
			items = append(items, v)
		}
		_ = json.MarshalWrite(w, map[string]any{"items": items})
		return true
	}
	instName := strings.TrimPrefix(path, prefix+"/")
	if inst, ok := st.sqlInstances[instName]; ok {
		_ = json.MarshalWrite(w, inst)
		return true
	}
	writeGCPError(w, 404, "NOT_FOUND", "instance not found")
	return true
}

func (st *fakeGCPState) handleAlloyDB(w http.ResponseWriter, _ *http.Request, path string) bool {
	if !strings.Contains(path, "/clusters") {
		return false
	}
	if st.alloyDisabled {
		writeGCPError(w, 403, "SERVICE_DISABLED", "alloydb.googleapis.com has not been used in project")
		return true
	}
	if st.alloyForbidden {
		writeGCPError(w, 403, "PERMISSION_DENIED", "missing alloydb.clusters.list")
		return true
	}
	if strings.HasSuffix(path, "/clusters") {
		clusters := make([]gcp.AlloyDBCluster, 0, len(st.alloyClusters))
		for _, c := range st.alloyClusters {
			clusters = append(clusters, c)
		}
		_ = json.MarshalWrite(w, map[string]any{"clusters": clusters})
		return true
	}
	if strings.HasSuffix(path, "/instances") {
		insts := make([]gcp.AlloyDBInstance, 0, len(st.alloyInstances))
		for _, inst := range st.alloyInstances {
			insts = append(insts, inst)
		}
		_ = json.MarshalWrite(w, map[string]any{"instances": insts})
		return true
	}
	key := strings.TrimPrefix(path, "/v1/")
	if strings.Contains(path, "/instances/") {
		if inst, ok := st.alloyInstances[key]; ok {
			_ = json.MarshalWrite(w, inst)
			return true
		}
		writeGCPError(w, 404, "NOT_FOUND", "alloydb instance not found")
		return true
	}
	if cl, ok := st.alloyClusters[key]; ok {
		_ = json.MarshalWrite(w, cl)
		return true
	}
	writeGCPError(w, 404, "NOT_FOUND", "alloydb cluster not found")
	return true
}

func (st *fakeGCPState) handleIAM(w http.ResponseWriter, r *http.Request, path string) bool {
	prefix := "/v1/projects/" + st.projectID + "/serviceAccounts"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	if path == prefix && r.Method == http.MethodPost {
		var req struct {
			AccountID string `json:"accountId"`
		}
		_ = json.UnmarshalRead(r.Body, &req)
		email := req.AccountID + "@" + st.projectID + ".iam.gserviceaccount.com"
		sa := gcp.ServiceAccount{Email: email, ProjectID: st.projectID}
		st.serviceAccounts[email] = sa
		_ = json.MarshalWrite(w, sa)
		return true
	}
	email := strings.TrimPrefix(path, prefix+"/")
	if r.Method == http.MethodDelete {
		st.deletedSAs = append(st.deletedSAs, email)
		delete(st.serviceAccounts, email)
		w.WriteHeader(http.StatusOK)
		return true
	}
	if sa, ok := st.serviceAccounts[email]; ok {
		_ = json.MarshalWrite(w, sa)
		return true
	}
	writeGCPError(w, 404, "NOT_FOUND", "SA not found")
	return true
}

func (st *fakeGCPState) handleCompute(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case strings.Contains(path, "/subnetworks"):
		st.subnetListHits++
		if st.subnetListForbidden {
			writeGCPError(w, 403, "PERMISSION_DENIED", "compute.subnetworks.list denied")
			return true
		}
		_ = json.MarshalWrite(w, map[string]any{"items": st.subnets})
		return true
	case strings.Contains(path, "/forwardingRules"):
		if st.forwardingRulesDeny {
			writeGCPError(w, 403, "PERMISSION_DENIED", "compute.forwardingRules.list denied")
			return true
		}
		_ = json.MarshalWrite(w, map[string]any{"items": st.forwardingRules})
		return true
	case strings.HasSuffix(path, "/getEffectiveFirewalls"):
		if st.effectiveFWErr {
			writeGCPError(w, 403, "PERMISSION_DENIED", "compute.networks.getEffectiveFirewalls denied")
			return true
		}
		_ = json.MarshalWrite(w, st.effectiveFW)
		return true
	}

	fwPrefix := "/compute/v1/projects/" + st.projectID + "/global/firewalls"
	if !strings.HasPrefix(path, fwPrefix) {
		return false
	}
	if path == fwPrefix {
		if r.Method == http.MethodPost {
			var fw gcp.Firewall
			_ = json.UnmarshalRead(r.Body, &fw)
			if st.forceFWConflict {
				st.forceFWConflict = false
				// Simulate a racing admin creating the same firewall just before our POST.
				st.firewalls[fw.Name] = fw
				writeGCPError(w, 409, "ALREADY_EXISTS", "firewall already exists")
				return true
			}
			st.firewalls[fw.Name] = fw
			st.createOrder = append(st.createOrder, "fw:"+fw.Name)
			_ = json.MarshalWrite(w, map[string]any{"name": "op-1", "status": "DONE"})
			return true
		}
		items := make([]gcp.Firewall, 0, len(st.firewalls))
		for _, fw := range st.firewalls {
			items = append(items, fw)
		}
		_ = json.MarshalWrite(w, map[string]any{"items": items})
		return true
	}

	name := strings.TrimPrefix(path, fwPrefix+"/")
	switch r.Method {
	case http.MethodGet:
		if st.firewallGetForbidden {
			writeGCPError(w, 403, "PERMISSION_DENIED", "compute.firewalls.get denied")
			return true
		}
		if fw, ok := st.firewalls[name]; ok {
			_ = json.MarshalWrite(w, fw)
			return true
		}
		writeGCPError(w, 404, "NOT_FOUND", "fw not found")
	case http.MethodPatch:
		var patch gcp.Firewall
		_ = json.UnmarshalRead(r.Body, &patch)
		cur, ok := st.firewalls[name]
		if !ok {
			writeGCPError(w, 404, "NOT_FOUND", "fw not found")
			return true
		}
		if patch.Priority != 0 {
			cur.Priority = patch.Priority
		}
		if patch.Description != "" {
			cur.Description = patch.Description
		}
		if patch.TargetTags != nil {
			cur.TargetTags = patch.TargetTags
		}
		if patch.DestinationRanges != nil {
			cur.DestinationRanges = patch.DestinationRanges
		}
		if patch.Allowed != nil {
			cur.Allowed = patch.Allowed
		}
		if patch.Denied != nil {
			cur.Denied = patch.Denied
		}
		cur.Disabled = patch.Disabled
		st.firewalls[name] = cur
		_ = json.MarshalWrite(w, map[string]any{"name": "op-2", "status": "DONE"})
	case http.MethodDelete:
		if _, ok := st.firewalls[name]; !ok {
			writeGCPError(w, 404, "NOT_FOUND", "fw not found")
			return true
		}
		delete(st.firewalls, name)
		_ = json.MarshalWrite(w, map[string]any{"name": "op-3", "status": "DONE"})
	}
	return true
}

func (st *fakeGCPState) handleCloudRun(w http.ResponseWriter, r *http.Request, path string) bool {
	if path == "/v1/projects/"+st.projectID+"/locations" {
		st.runLocationsHits++
		locs := make([]map[string]string, 0, len(st.runRegions))
		for _, reg := range st.runRegions {
			locs = append(locs, map[string]string{"locationId": reg})
		}
		_ = json.MarshalWrite(w, map[string]any{"locations": locs})
		return true
	}

	locPrefix := "/v2/projects/" + st.projectID + "/locations/"
	if !strings.HasPrefix(path, locPrefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, locPrefix), "/")
	if len(parts) < 2 || parts[1] != "services" {
		return false
	}

	region := parts[0]
	if st.restrictedRegions[region] {
		writeGCPError(w, 403, "LOCATION_POLICY_VIOLATED", "Permission denied on 'locations/"+region+"'")
		return true
	}
	if len(parts) == 2 {
		st.handleCloudRunCollection(w, r, region)
		return true
	}
	st.handleCloudRunService(w, r, region, parts[2])
	return true
}

func (st *fakeGCPState) handleCloudRunCollection(w http.ResponseWriter, r *http.Request, region string) {
	if r.Method == http.MethodGet {
		var list []gcp.CloudRunService
		for k, s := range st.runServices {
			if strings.HasPrefix(k, region+"/") {
				list = append(list, s)
			}
		}
		_ = json.MarshalWrite(w, map[string]any{"services": list})
		return
	}
	if r.Method == http.MethodPost {
		svcID := r.URL.Query().Get("serviceId")
		var svc gcp.CloudRunService
		_ = json.UnmarshalRead(r.Body, &svc)
		svc.Name = "projects/" + st.projectID + "/locations/" + region + "/services/" + svcID
		svc.URI = "https://" + svcID + "-abc.a.run.app"
		svc.Etag = "etag-v1"
		svc.TerminalCondition = &gcp.CloudRunCondition{Type: "Ready", State: "CONDITION_SUCCEEDED"}
		st.runServices[region+"/"+svcID] = svc
		st.createOrder = append(st.createOrder, "run:"+svcID)
		_ = json.MarshalWrite(w, map[string]any{"name": "op-create", "done": true})
	}
}

func (st *fakeGCPState) handleCloudRunService(w http.ResponseWriter, r *http.Request, region, svcID string) {
	if strings.HasSuffix(svcID, ":testIamPermissions") {
		st.runPermHits++
		_ = json.MarshalWrite(w, map[string]any{"permissions": st.runPerms})
		return
	}
	key := region + "/" + svcID
	switch r.Method {
	case http.MethodGet:
		st.runServiceGetHits++
		if st.runGetForbidden {
			writeGCPError(w, 403, "PERMISSION_DENIED", "run.services.get denied")
			return
		}
		if svc, ok := st.runServices[key]; ok {
			if st.nilTerminalOnce {
				st.nilTerminalOnce = false
				svc.TerminalCondition = nil
			}
			_ = json.MarshalWrite(w, svc)
			return
		}
		writeGCPError(w, 404, "NOT_FOUND", "service not found")
	case http.MethodPatch:
		if st.forceConflict > 0 {
			st.forceConflict--
			writeGCPError(w, 409, "ABORTED", "etag mismatch")
			return
		}
		var rawBody bytes.Buffer
		_, _ = rawBody.ReadFrom(r.Body)
		st.lastPatchMask = r.URL.Query().Get("updateMask")
		st.lastPatchBody = rawBody.String()
		var patch gcp.CloudRunService
		_ = json.Unmarshal(rawBody.Bytes(), &patch)
		cur := st.runServices[key]
		for field := range strings.SplitSeq(st.lastPatchMask, ",") {
			switch field {
			case "labels":
				cur.Labels = patch.Labels
			case "ingress":
				cur.Ingress = patch.Ingress
			case "invokerIamDisabled":
				cur.InvokerIAMDisabled = patch.InvokerIAMDisabled
			case "customAudiences":
				cur.CustomAudiences = patch.CustomAudiences
			case "traffic":
				cur.Traffic = patch.Traffic
				cur.TrafficStatuses = nil
			case "template":
				cur.Template = patch.Template
			}
		}
		cur.Etag = "etag-v2"
		st.runServices[key] = cur
		_ = json.MarshalWrite(w, map[string]any{"name": "op-patch", "done": true})
	case http.MethodDelete:
		delete(st.runServices, key)
		if st.forceRunDelete404 {
			st.forceRunDelete404 = false
			writeGCPError(w, 404, "NOT_FOUND", "service already deleted")
			return
		}
		_ = json.MarshalWrite(w, map[string]any{"name": "op-del", "done": true})
	}
}

func writeGCPError(w http.ResponseWriter, code int, reason, msg string) {
	w.WriteHeader(code)
	_ = json.MarshalWrite(w, map[string]any{
		"error": map[string]any{
			"code":    code,
			"status":  reason,
			"message": msg,
			"details": []map[string]any{{"reason": reason}},
		},
	})
}

func newTestApp(srv *httptest.Server, stdin string, isTTY bool) (*App, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	ep := gcp.Endpoints{
		SQLAdmin: srv.URL,
		AlloyDB:  srv.URL,
		Compute:  srv.URL,
		CloudRun: srv.URL,
		IAM:      srv.URL,
		CRM:      srv.URL,
	}
	app := &App{
		Version:             "0.1.0-test",
		Commit:              "abc123",
		OfficialPinnedImage: relay.DefaultPinnedImage,
		OfficialImageRepo:   relay.OfficialImageRepo,
		Stdin:               strings.NewReader(stdin),
		Stdout:              &stdout,
		Stderr:              &stderr,
		IsTTY:               func() bool { return isTTY },
		AuthOptions: auth.Options{
			TokenURL:    srv.URL + "/token",
			UserinfoURL: srv.URL + "/userinfo",
		},
		GCPOptions: gcp.ClientOptions{
			Endpoints:    ep,
			PollInterval: time.Millisecond,
		},
	}
	return app, &stdout, &stderr
}

func writeTestADC(t *testing.T, dir string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, "adc.json")
	content := `{"type":"authorized_user","client_id":"caller-client-id","client_secret":"sec","refresh_token":"rt","quota_project_id":"unrelated-proj"}`
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigCommandsEmptyAndCRUD(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	// Empty/missing config: config list, status, relay list exit 0 with [] in --json mode and clean stdout.
	for _, cmd := range [][]string{
		{"--config", cfgPath, "config", "list", "--json"},
		{"config", "list", "--config", cfgPath, "--json"},
		{"--config", cfgPath, "status", "--json"},
		{"--config", cfgPath, "relay", "list", "--json"},
	} {
		app, out, errOut := newTestApp(srv, "", false)
		code := app.Run(context.Background(), cmd)
		if code != 0 {
			t.Fatalf("%v exited %d: stderr=%s", cmd, code, errOut.String())
		}
		if strings.TrimSpace(out.String()) != "[]" {
			t.Fatalf("%v stdout=%q, want []", cmd, out.String())
		}
		if errOut.Len() != 0 {
			t.Fatalf("%v polluted stderr in --json mode: %q", cmd, errOut.String())
		}
	}

	// Removed legacy top-level config commands and `relay remove` must be rejected cleanly.
	for _, legacy := range [][]string{
		{"--config", cfgPath, "add", "my-sql", "--connection-uri", "proj-a:us-west1:sql-1"},
		{"--config", cfgPath, "remove", "my-sql"},
		{"--config", cfgPath, "list"},
		{"--config", cfgPath, "relay", "remove", "my-sql"},
	} {
		app, _, errOut := newTestApp(srv, "", false)
		if code := app.Run(context.Background(), legacy); code != 2 {
			t.Fatalf("expected exit 2 for removed legacy command %v, got code=%d stderr=%q", legacy, code, errOut.String())
		}
	}

	// Legacy --name flag on config add must be rejected cleanly (name is positional).
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add",
		"--name", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
	}); code != 2 {
		t.Fatalf("expected exit 2 for unknown --name flag on config add, got code=%d stderr=%q", code, errOut.String())
	}

	// Update on a missing instance prints equivalent `gcpg config add <name> --connection-uri=<uri>` hint.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "update", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
	}); code == 0 || !strings.Contains(errOut.String(), "gcpg config add my-sql --connection-uri=proj-a:us-west1:sql-1") {
		t.Fatalf("expected missing update error with positional config add hint, code=%d stderr=%q", code, errOut.String())
	}

	// Add, duplicate conflict prints equivalent config update, update connection-uri & no-op exit 0, list --json, remove.
	app, out, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--db-name", "appdb",
	}); code != 0 {
		t.Fatalf("config add failed with %d", code)
	}
	if !strings.Contains(out.String(), "Created") {
		t.Fatalf("expected Created path message, got %q", out.String())
	}

	// Duplicate add fails and prints `gcpg config update`.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
	}); code == 0 || !strings.Contains(errOut.String(), "gcpg config update my-sql --connection-uri=proj-a:us-west1:sql-1") {
		t.Fatalf("expected duplicate error with gcpg config update hint, code=%d stderr=%q", code, errOut.String())
	}

	// List --json matches schema.
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "list", "--json"}); code != 0 {
		t.Fatalf("config list --json failed")
	}
	var listed []listItemJSON
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil || len(listed) != 1 || listed[0].Name != "my-sql" || listed[0].DefaultDBName != "appdb" {
		t.Fatalf("unexpected list JSON: %s (err=%v)", out.String(), err)
	}

	// Update with identical value reports no update needed and exits 0.
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "update", "my-sql", "--db-name", "appdb"}); code != 0 || !strings.Contains(out.String(), "No update needed") {
		t.Fatalf("expected No update needed, code=%d out=%q", code, out.String())
	}

	// Update connection URI by positional friendly name succeeds.
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "update", "my-sql", "--connection-uri", "proj-a:us-west1:sql-2"}); code != 0 || !strings.Contains(out.String(), "proj-a:us-west1:sql-2") {
		t.Fatalf("expected config update connection-uri to succeed, code=%d out=%q stderr=%q", code, out.String(), errOut.String())
	}

	// Adding another entry with the same connection-uri and same db/creds/pg_options fails with actionable guidance.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql-dup",
		"--connection-uri", "proj-a:us-west1:sql-2",
		"--db-name", "appdb",
	}); code == 0 || !strings.Contains(errOut.String(), "--db-name, --credentials-path, or --pg-options") {
		t.Fatalf("expected duplicate (uri, db, creds, pg_options) error, code=%d stderr=%q", code, errOut.String())
	}

	// Adding an entry with invalid --pg-options (-c flag) fails clearly.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql-bad-opts",
		"--connection-uri", "proj-a:us-west1:sql-2",
		"--pg-options=-c default_transaction_read_only=on",
	}); code == 0 || !strings.Contains(errOut.String(), "without -c flags") {
		t.Fatalf("expected invalid --pg-options rejection, code=%d stderr=%q", code, errOut.String())
	}

	// Adding another entry with the same connection-uri and a different --db-name succeeds.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql-analytics",
		"--connection-uri", "proj-a:us-west1:sql-2",
		"--db-name", "analytics",
	}); code != 0 {
		t.Fatalf("expected config add with shared URI and distinct --db-name to succeed, code=%d stderr=%q", code, errOut.String())
	}

	// Adding another entry with the same connection-uri and a different --credentials-path succeeds.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql-ro",
		"--connection-uri", "proj-a:us-west1:sql-2",
		"--db-name", "appdb",
		"--credentials-path", "~/ro.json",
	}); code != 0 {
		t.Fatalf("expected config add with shared URI and distinct --credentials-path to succeed, code=%d stderr=%q", code, errOut.String())
	}

	// Adding another entry with the same connection-uri, db, creds and distinct --pg-options succeeds.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql-readonly",
		"--connection-uri", "proj-a:us-west1:sql-2",
		"--db-name", "appdb",
		"--pg-options", "default_transaction_read_only=on statement_timeout=30s",
	}); code != 0 {
		t.Fatalf("expected config add with shared URI and distinct --pg-options to succeed, code=%d stderr=%q", code, errOut.String())
	}

	// Verify config list --json exposes pg_options and deterministic proxy_port.
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "list", "--json"}); code != 0 {
		t.Fatalf("config list --json failed")
	}
	if !strings.Contains(out.String(), `"pg_options": "default_transaction_read_only=on statement_timeout=30s"`) {
		t.Fatalf("expected pg_options in config list --json output, got:\n%s", out.String())
	}
	var allListed []listItemJSON
	if err := json.Unmarshal(out.Bytes(), &allListed); err != nil {
		t.Fatalf("unmarshal config list JSON: %v", err)
	}
	wantROPort := tunnel.DefaultProxyPort("proj-a:us-west1:sql-2", "appdb", "", "default_transaction_read_only=on\x00statement_timeout=30s")
	foundRO := false
	for _, it := range allListed {
		if it.Name == "my-sql-readonly" {
			foundRO = true
			if it.ProxyPort != wantROPort {
				t.Fatalf("my-sql-readonly proxy_port = %d, want %d", it.ProxyPort, wantROPort)
			}
		}
	}
	if !foundRO {
		t.Fatalf("my-sql-readonly missing from config list JSON")
	}

	// Verify human config list table includes PROXY_PORT column and port value.
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "list"}); code != 0 {
		t.Fatalf("config list human failed")
	}
	if !strings.Contains(out.String(), "PROXY_PORT") || !strings.Contains(out.String(), strconv.Itoa(wantROPort)) {
		t.Fatalf("expected PROXY_PORT column and %d in config list output, got:\n%s", wantROPort, out.String())
	}

	// Update --pg-options on my-sql-readonly succeeds.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "update", "my-sql-readonly",
		"--pg-options", "default_transaction_read_only=on",
	}); code != 0 {
		t.Fatalf("expected config update --pg-options to succeed, code=%d stderr=%q", code, errOut.String())
	}

	// Update and remove by shared raw URI fail with ambiguity error (not "not found").
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "update", "proj-a:us-west1:sql-2", "--db-name", "other",
	}); code == 0 || !strings.Contains(errOut.String(), "ambiguous connection URI") || strings.Contains(errOut.String(), "not found") {
		t.Fatalf("expected ambiguous URI error on config update, code=%d stderr=%q", code, errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "remove", "proj-a:us-west1:sql-2",
	}); code == 0 || !strings.Contains(errOut.String(), "ambiguous connection URI") {
		t.Fatalf("expected ambiguous URI error on config remove, code=%d stderr=%q", code, errOut.String())
	}

	// Remove sibling entries cleanly by friendly name.
	for _, name := range []string{"my-sql-analytics", "my-sql-ro", "my-sql-readonly"} {
		app, _, errOut = newTestApp(srv, "", false)
		if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", name}); code != 0 {
			t.Fatalf("config remove %s failed: code=%d stderr=%q", name, code, errOut.String())
		}
	}

	// Remove succeeds.
	app, _, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", "my-sql"}); code != 0 {
		t.Fatalf("config remove failed")
	}
}

func TestRelayLifecycleStatusJSONAndSharedRemovalSafety(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	adcPath := writeTestADC(t, dir, 0o644) // deliberately 0644 to verify non-blocking warning in status!

	st := &fakeGCPState{
		projectID:     "proj-a",
		projectNumber: "123456789012",
		sqlInstances: map[string]gcp.CloudSQLInstance{
			"sql-1": {
				Name:                     "sql-1",
				Project:                  "proj-a",
				Region:                   "us-west1",
				DatabaseVersion:          "POSTGRES_19",
				State:                    "RUNNABLE",
				DNSName:                  "abc.us-west1.sql.goog.",
				PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sql-sa",
				Settings: gcp.CloudSQLSettings{
					DatabaseFlags: []gcp.CloudSQLDatabaseFlag{
						{Name: "shared_preload_libraries", Value: "pg_stat_statements,pgaudit"},
						{Name: "cloudsql.iam_authentication", Value: "off"}, // deliberately off first to test merged comma flag fix!
					},
				},
			},
		},
		alloyClusters: map[string]gcp.AlloyDBCluster{
			"projects/proj-a/locations/us-west1/clusters/c1": {
				Name:  "projects/proj-a/locations/us-west1/clusters/c1",
				State: "READY",
			},
		},
		alloyInstances: map[string]gcp.AlloyDBInstance{
			"projects/proj-a/locations/us-west1/clusters/c1/instances/primary": {
				Name:          "projects/proj-a/locations/us-west1/clusters/c1/instances/primary",
				State:         "READY",
				DatabaseFlags: map[string]string{"alloydb.iam_authentication": "on"},
				PSCInstanceConfig: gcp.AlloyDBPSCInstanceConfig{
					ServiceAttachmentLink: "https://www.googleapis.com/compute/v1/projects/prod/regions/us-west1/serviceAttachments/alloy-sa",
					PSCDNSName:            "xyz.us-west1.alloydb-psc.goog.",
				},
			},
		},
		subnets: []gcp.Subnetwork{
			{Name: "too-small", Network: "projects/123456789012/global/networks/vpc-main", IPCidrRange: "10.0.0.0/28", StackType: "IPV4_ONLY"},
			{Name: "ext-v6", Network: "projects/123456789012/global/networks/vpc-main", IPCidrRange: "10.0.1.0/24", StackType: "IPV4_IPV6", IPv6AccessType: "EXTERNAL"},
			{Name: "good-sub", Network: "projects/123456789012/global/networks/vpc-main", IPCidrRange: "10.0.2.0/24", StackType: "IPV4_ONLY"},
		},
		forwardingRules: []gcp.ForwardingRule{
			{
				Name:       "fr-sql",
				Network:    "https://www.googleapis.com/compute/v1/projects/123456789012/global/networks/vpc-main",
				Subnetwork: "https://www.googleapis.com/compute/v1/projects/123456789012/regions/us-west1/subnetworks/good-sub",
				Target:     "https://www.googleapis.com/compute/v1/projects/prod/regions/us-west1/serviceAttachments/sql-sa",
				IPAddress:  "10.0.2.10",
			},
			{
				Name:       "fr-alloy",
				Network:    "https://www.googleapis.com/compute/v1/projects/123456789012/global/networks/vpc-main",
				Subnetwork: "https://www.googleapis.com/compute/v1/projects/123456789012/regions/us-west1/subnetworks/good-sub",
				Target:     "https://www.googleapis.com/compute/v1/projects/prod/regions/us-west1/serviceAttachments/alloy-sa",
				IPAddress:  "10.0.2.11",
			},
		},
		serviceAccounts:   make(map[string]gcp.ServiceAccount),
		runRegions:        []string{"me-central2", "us-west1"},
		restrictedRegions: map[string]bool{"me-central2": true},
		runServices:       make(map[string]gcp.CloudRunService),
		firewalls:         make(map[string]gcp.Firewall),
		runPerms:          []string{"run.routes.invoke", "run.services.get"},
		projPerms: []string{
			"cloudsql.instances.get", "cloudsql.instances.connect", "cloudsql.instances.login",
			"alloydb.instances.get", "alloydb.instances.connect", "alloydb.clusters.get", "alloydb.users.login",
			"compute.subnetworks.list", "compute.firewalls.get", "compute.networks.getEffectiveFirewalls",
			"serviceusage.services.use",
		},
	}

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	// Add only sql-1 to local config.yaml (alloydb is NOT in local config.yaml, simulating teammate DB!).
	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed")
	}

	// 1. Create relay with custom digest-pinned mirror image; verify sibling 403 fails closed!
	st.alloyForbidden = true
	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("d", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror,
	}); code == 0 || !strings.Contains(errOut.String(), "PERMISSION_DENIED") {
		t.Fatalf("expected 403 on enabled sibling AlloyDB API to fail safely, code=%d stderr=%q", code, errOut.String())
	}
	st.alloyForbidden = false

	// Reject mutable --image tag cleanly.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "my-sql", "--image", "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay:latest",
	}); code == 0 || !strings.Contains(errOut.String(), "@sha256:") {
		t.Fatalf("expected mutable --image rejection, code=%d stderr=%q", code, errOut.String())
	}

	// Now create relay cleanly!
	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror,
	}); code != 0 {
		t.Fatalf("relay create failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "10.0.2.10:3307") || !strings.Contains(out.String(), "10.0.2.11:5433") {
		t.Fatalf("expected both Cloud SQL and AlloyDB endpoints in GCPG_ALLOWED_TARGETS, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Next steps:") ||
		!strings.Contains(out.String(), "roles/run.invoker") ||
		!strings.Contains(out.String(), "roles/run.viewer") {
		t.Fatalf("expected teammate IAM next-steps hint on initial relay create, got:\n%s", out.String())
	}
	if st.lastQuotaHeader != "proj-a" {
		t.Fatalf("expected X-Goog-User-Project=proj-a, got %q", st.lastQuotaHeader)
	}
	// IPv6 ALLOW rule must NOT be created when 0 IPv6 endpoints exist!
	if _, exists := st.firewalls[relay.AllowIPv6FirewallName("vpc-main")]; exists {
		t.Fatal("IPv6 ALLOW firewall must not be created with 0 IPv6 endpoints")
	}
	if _, exists := st.firewalls[relay.DenyIPv6FirewallName("vpc-main")]; !exists {
		t.Fatal("IPv6 DENY firewall must exist")
	}

	// 2. Reconcile without --image after simulating drift + 409 etag conflict:
	//    must preserve custom mirror, retry 409, send updateMask, and reset invokerIamDisabled: false!
	st.mu.Lock()
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.InvokerIAMDisabled = true
	svc.CustomAudiences = []string{"existing-team-cid"}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.forceConflict = 1
	st.mu.Unlock()

	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql"}); code != 0 {
		t.Fatalf("reconcile failed after 409 retry (code=%d): %s", code, errOut.String())
	}
	if strings.Contains(out.String(), "Next steps:") {
		t.Fatalf("reconcile update should not repeat initial creation next-steps hint, got:\n%s", out.String())
	}
	if !strings.Contains(errOut.String(), "Preserving existing custom mirror image") {
		t.Fatalf("expected custom mirror preservation notice, got stderr=%q", errOut.String())
	}
	if strings.Contains(st.lastPatchMask, "template") {
		t.Fatalf("metadata-only drift should not include template in updateMask: %q", st.lastPatchMask)
	}
	if !strings.Contains(st.lastPatchBody, `"invokerIamDisabled":false`) {
		t.Fatalf("PATCH body omitted invokerIamDisabled:false: %s", st.lastPatchBody)
	}
	reconciled := st.runServices["us-west1/gcpg-relay-vpc-main"]
	if len(reconciled.CustomAudiences) != 2 || reconciled.Template.Containers[0].Image != customMirror {
		t.Fatalf("reconcile clobbered audiences or custom mirror: %+v", reconciled)
	}

	// 3. `gcpg status --json`: fails non-zero (SQL IAM flag off) while STILL writing valid JSON
	//    with merged ^:^ --database-flags fix command, 0644 credential chmod 600 warning,
	//    and extra customAudiences audit note!
	app, out, _ = newTestApp(srv, "", false)
	code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"})
	if code == 0 {
		t.Fatalf("expected non-zero exit when Cloud SQL IAM flag is off")
	}
	var statusArr []statusResultJSON
	if err := json.Unmarshal(out.Bytes(), &statusArr); err != nil || len(statusArr) != 1 {
		t.Fatalf("invalid status --json output on non-zero exit: %v\n%s", err, out.String())
	}
	if statusArr[0].Ready {
		t.Fatal("expected ready=false")
	}
	if !strings.Contains(out.String(), `"fix_commands": []`) {
		t.Fatalf("expected empty fix_commands to marshal as JSON [], got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "^:^") || !strings.Contains(out.String(), "shared_preload_libraries=pg_stat_statements,pgaudit") {
		t.Fatalf("expected merged ^:^ databaseFlags remediation in JSON, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "restarts the instance and its read replicas") || !strings.Contains(out.String(), "Terraform/IaC") {
		t.Fatalf("expected restart and IaC warning in status --json database check, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "chmod 600") {
		t.Fatalf("expected non-blocking chmod 600 warning on 0644 ADC file, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "existing-team-cid") {
		t.Fatalf("expected extra customAudiences audit note, got:\n%s", out.String())
	}

	// Human `gcpg status` output also prints the --database-flags restart/IaC warning next to fix commands.
	app, humanOut, _ := newTestApp(srv, "", false)
	if humanCode := app.Run(context.Background(), []string{"--config", cfgPath, "status"}); humanCode == 0 {
		t.Fatalf("expected non-zero exit for human status when Cloud SQL IAM flag is off")
	}
	if !strings.Contains(humanOut.String(), "Warning: --database-flags restarts the database instance") {
		t.Fatalf("expected --database-flags restart warning in human status output, got:\n%s", humanOut.String())
	}
	if alloyMsg := iamFlagDisabledIssue(uri.TypeAlloyDB); !strings.Contains(alloyMsg, "alloydb.iam_authentication=on restarts the instance") || !strings.Contains(alloyMsg, "Terraform/IaC") {
		t.Fatalf("unexpected AlloyDB IAM flag disabled warning: %q", alloyMsg)
	}

	// 4. `gcpg relay status my-sql --json` & `gcpg relay list --project=proj-a --json`.
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "my-sql", "--json"}); code != 0 {
		t.Fatalf("relay status failed")
	}
	var rs relayStatusJSON
	if err := json.Unmarshal(out.Bytes(), &rs); err != nil || rs.Service != "gcpg-relay-vpc-main" || !rs.InvokerIAMEnabled {
		t.Fatalf("unexpected relay status JSON: %s (err=%v)", out.String(), err)
	}
	if !strings.Contains(out.String(), `"shadowing_rules": []`) {
		t.Fatalf("expected empty shadowing_rules to marshal as JSON [], got:\n%s", out.String())
	}

	app, out, _ = newTestApp(srv, "", false)
	app.AuthOptions.DefaultADCPath = adcPath
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "list", "--project", "proj-a", "--json"}); code != 0 {
		t.Fatalf("relay list --project failed")
	}
	var rl []relayListItemJSON
	if err := json.Unmarshal(out.Bytes(), &rl); err != nil || len(rl) != 1 {
		t.Fatalf("unexpected relay list JSON: %s (err=%v)", out.String(), err)
	}

	// 5. `gcpg relay destroy my-sql` WITHOUT --force on non-interactive stdin MUST fail safely
	//    because live GCPG_ALLOWED_TARGETS / AlloyDB shares VPC vpc-main even though it's absent from local config.yaml!
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code == 0 || !strings.Contains(errOut.String(), "10.0.2.11:5433") || !strings.Contains(errOut.String(), "roles/run.invoker") {
		t.Fatalf("expected shared live-target refusal on non-interactive stdin, code=%d stderr=%q", code, errOut.String())
	}

	// With --force: deletes Cloud Run service + all 4 VPC firewalls, and RETAINS gcpg-relay SA!
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql", "--force"}); code != 0 {
		t.Fatalf("relay destroy --force failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Destroyed Cloud Run relay") {
		t.Fatalf("expected Destroyed confirmation message, got:\n%s", out.String())
	}
	if len(st.runServices) != 0 || len(st.firewalls) != 0 {
		t.Fatalf("expected relay & firewalls deleted, left services=%d firewalls=%d", len(st.runServices), len(st.firewalls))
	}
	if len(st.deletedSAs) != 0 {
		t.Fatalf("gcpg-relay service account must NOT be deleted (30-day soft-delete collision protection), deleted=%v", st.deletedSAs)
	}
	if _, ok := st.serviceAccounts[relay.ServiceAccountEmail("proj-a")]; !ok {
		t.Fatal("expected gcpg-relay SA to remain intact")
	}
}

func TestRelayDestroyAlwaysConfirmsEvenOnSingleDBVPC(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)
	st := newBaseFakeGCPState()

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed")
	}

	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("b", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// 1. Non-TTY destroy without --force MUST refuse even with a single unshared DB.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code == 0 ||
		!strings.Contains(errOut.String(), "non-interactive stdin") ||
		!strings.Contains(errOut.String(), "roles/run.invoker") {
		t.Fatalf("expected non-TTY refusal with IAM notice on single-DB relay, code=%d stderr=%q", code, errOut.String())
	}
	if len(st.runServices) != 1 || len(st.firewalls) == 0 {
		t.Fatalf("single-DB relay must remain intact after non-TTY refusal")
	}

	// 2. Interactive TTY answering 'n' or empty Enter MUST abort cleanly without deleting.
	for _, ans := range []string{"n\n", "\n"} {
		app, _, errOut = newTestApp(srv, ans, true)
		if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code != 0 || !strings.Contains(errOut.String(), "Aborted.") {
			t.Fatalf("expected clean abort for stdin=%q, code=%d stderr=%q", ans, code, errOut.String())
		}
		if len(st.runServices) != 1 || len(st.firewalls) == 0 {
			t.Fatalf("single-DB relay must remain intact after aborting stdin=%q", ans)
		}
	}

	// 3. Interactive TTY answering 'y' destroys relay + firewalls and retains SA.
	app, out, errOut := newTestApp(srv, "y\n", true)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code != 0 {
		t.Fatalf("expected TTY confirmed destroy to succeed, code=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Destroyed Cloud Run relay") {
		t.Fatalf("expected Destroyed message on stdout, got %q", out.String())
	}
	if len(st.runServices) != 0 || len(st.firewalls) != 0 {
		t.Fatalf("expected relay & firewalls deleted after 'y', services=%d firewalls=%d", len(st.runServices), len(st.firewalls))
	}
	if _, ok := st.serviceAccounts[relay.ServiceAccountEmail("proj-a")]; !ok {
		t.Fatal("expected gcpg-relay SA to remain intact")
	}
}

func TestRelayDestroyForceSkipsWarningsAndAvoidsDoubleRegionScan(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)

	st := newBaseFakeGCPState()
	st.runRegions = []string{"us-west1", "us-east1"}
	st.sqlInstances["sql-east"] = gcp.CloudSQLInstance{
		Name:            "sql-east",
		Region:          "us-east1",
		State:           "RUNNABLE",
		DatabaseVersion: "POSTGRES_18",
		IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.3.10"}},
		Settings: gcp.CloudSQLSettings{
			DatabaseFlags:   []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
			IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-a/global/networks/vpc-main"},
		},
	}

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("c", 64)
	app, _, _ := newTestApp(srv, "", false)
	for _, pair := range [][2]string{{"west-sql", "proj-a:us-west1:sql-1"}, {"east-sql", "proj-a:us-east1:sql-east"}} {
		if code := app.Run(context.Background(), []string{
			"--config", cfgPath, "config", "add", pair[0],
			"--connection-uri", pair[1], "--credentials-path", adcPath,
		}); code != 0 {
			t.Fatalf("config add %s failed", pair[0])
		}
		app, _, errOut := newTestApp(srv, "", false)
		if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", pair[0], "--image", customMirror}); code != 0 {
			t.Fatalf("relay create %s failed: %s", pair[0], errOut.String())
		}
	}

	// Reset counters before running `relay destroy --force`.
	st.mu.Lock()
	st.runLocationsHits = 0
	st.sqlListHits = 0
	st.mu.Unlock()

	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "west-sql", "--force"}); code != 0 {
		t.Fatalf("relay destroy --force failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "kept endpoints for regions: us-east1") {
		t.Fatalf("expected pruned firewalls keeping us-east1, got:\n%s", out.String())
	}
	if st.runLocationsHits != 1 {
		t.Fatalf("expected 1 Cloud Run locations scan during relay destroy (reusing remainingRegions), got %d", st.runLocationsHits)
	}
	if st.sqlListHits != 1 {
		t.Fatalf("expected 1 Cloud SQL list call (skipping shared-warning discovery under --force and hoisting project-wide list), got %d", st.sqlListHits)
	}
	allowFW := st.firewalls[relay.AllowIPv4FirewallName("vpc-main")]
	if len(allowFW.DestinationRanges) != 1 || allowFW.DestinationRanges[0] != "10.0.3.10/32" {
		t.Fatalf("expected AllowIPv4 pruned to [10.0.3.10/32], got %v", allowFW.DestinationRanges)
	}
}

func TestConnectAndProxyOfflineSession(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)
	st := newBaseFakeGCPState()

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed")
	}

	// 1. Missing relay fails fast with remediation without invoking ConnectorDialer.
	var dialerCalls atomic.Int32
	app, _, errOut := newTestApp(srv, "", false)
	app.ConnectorDialer = func(_ context.Context, _ *auth.Credentials, _ relay.DiscoveredTarget, _ gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		dialerCalls.Add(1)
		return nil, nil
	}
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 || !strings.Contains(errOut.String(), "gcpg relay create") {
		t.Fatalf("expected missing relay error with remediation, code=%d stderr=%q", code, errOut.String())
	}
	if dialerCalls.Load() != 0 {
		t.Fatalf("ConnectorDialer should not be called when relay is missing")
	}

	// Provision relay cleanly.
	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("b", 64)
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// 2. Fail closed if invokerIamDisabled == true.
	st.mu.Lock()
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.InvokerIAMDisabled = true
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	app.ConnectorDialer = func(_ context.Context, _ *auth.Credentials, _ relay.DiscoveredTarget, _ gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		dialerCalls.Add(1)
		return nil, nil
	}
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 || !strings.Contains(errOut.String(), "invokerIamDisabled") {
		t.Fatalf("expected invokerIamDisabled refusal, code=%d stderr=%q", code, errOut.String())
	}
	if dialerCalls.Load() != 0 {
		t.Fatalf("ConnectorDialer should not be called when invokerIamDisabled is true")
	}

	// 3. Fail fast if customAudiences misses caller client_id.
	st.mu.Lock()
	svc.InvokerIAMDisabled = false
	svc.CustomAudiences = []string{"other-client-id"}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	app.ConnectorDialer = func(_ context.Context, _ *auth.Credentials, _ relay.DiscoveredTarget, _ gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		dialerCalls.Add(1)
		return nil, nil
	}
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 || !strings.Contains(errOut.String(), "gcpg relay create") {
		t.Fatalf("expected customAudiences failure with remediation, code=%d stderr=%q", code, errOut.String())
	}
	if dialerCalls.Load() != 0 {
		t.Fatalf("ConnectorDialer should not be called when audience validation fails")
	}

	// Restore valid customAudiences.
	st.mu.Lock()
	svc.CustomAudiences = []string{"caller-client-id"}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	// 4. `connect` executes child with sanitized PG* env, propagates exit code, and closes ConnectorDialer.
	var connectClosed atomic.Bool
	app, out, errOut := newTestApp(srv, "", false)
	app.ConnectorDialer = func(_ context.Context, _ *auth.Credentials, dt relay.DiscoveredTarget, gotSvc gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		if dt.VPC != "vpc-main" || gotSvc.URI == "" {
			t.Errorf("unexpected dialer inputs: dt=%+v svc=%+v", dt, gotSvc)
		}
		return tunnel.NewCustomConnectorDialer(
			func(_ context.Context) (net.Conn, error) {
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
			func() error {
				connectClosed.Store(true)
				return nil
			},
		), nil
	}
	code := app.Run(context.Background(), []string{
		"--config", cfgPath, "connect", "my-sql", "--db-name", "customdb", "--",
		"/bin/sh", "-c", `printf '%s|%s|%s|%s|%s\n' "$PGHOST" "$PGPORT" "$PGUSER" "$PGDATABASE" "$PGSSLMODE"; exit 7`,
	})
	if code != 7 {
		t.Fatalf("connect exit code = %d, want 7 (stderr=%s)", code, errOut.String())
	}
	if !connectClosed.Load() {
		t.Fatal("expected connect to close ConnectorDialer on exit")
	}
	fields := strings.Split(strings.TrimSpace(out.String()), "|")
	if len(fields) != 5 || fields[0] != "127.0.0.1" || fields[1] == "" || fields[1] == "0" || fields[2] != "dev@example.com" || fields[3] != "customdb" || fields[4] != "disable" {
		t.Fatalf("unexpected sanitized PG* child env output: %q", out.String())
	}

	// 5. `proxy --port 0` drops non-Postgres probes AND wrong-user StartupMessages before
	//    dialing, bridges valid IAM-user StartupMessages through LocalProxy + ConnectorDialer,
	//    prints target identity in banner, and exits cleanly on cancel.
	var proxyDialCalls atomic.Int32
	var proxyClosed atomic.Bool
	pgStartup := buildTestPGStartup("dev@example.com", "proxydb")
	pr, pw := io.Pipe()
	proxyCtx, cancelProxy := context.WithCancel(context.Background())
	defer cancelProxy()

	app, _, errOut = newTestApp(srv, "", false)
	app.Stdout = pw
	app.ConnectorDialer = func(_ context.Context, _ *auth.Credentials, _ relay.DiscoveredTarget, _ gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		return tunnel.NewCustomConnectorDialer(
			func(_ context.Context) (net.Conn, error) {
				proxyDialCalls.Add(1)
				clientConn, serverConn := net.Pipe()
				go func() {
					defer serverConn.Close() //nolint:errcheck // net.Pipe.Close always returns nil
					buf := make([]byte, len(pgStartup))
					if _, err := io.ReadFull(serverConn, buf); err == nil && bytes.Equal(buf, pgStartup) {
						_, _ = serverConn.Write([]byte("PG_OK\n"))
					}
				}()
				return clientConn, nil
			},
			func() error {
				proxyClosed.Store(true)
				return nil
			},
		), nil
	}

	doneCh := make(chan int, 1)
	go func() {
		defer pw.Close() //nolint:errcheck // io.PipeWriter.Close always returns nil
		doneCh <- app.Run(proxyCtx, []string{"--config", cfgPath, "proxy", "my-sql", "--port", "0", "--db-name", "proxydb"})
	}()

	reader := bufio.NewReader(pr)
	firstLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read proxy startup line: %v (stderr=%s)", err, errOut.String())
	}
	addr, ok := strings.CutPrefix(strings.TrimSpace(firstLine), "Listening on ")
	if !ok || !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("unexpected proxy listen line: %q", firstLine)
	}
	// Drain remaining startup banner lines so proxy stdout writes never block.
	bannerDone := make(chan string, 1)
	go func() {
		rest, _ := io.ReadAll(reader)
		bannerDone <- string(rest)
	}()

	// Non-Postgres cross-protocol probe must be dropped before dialing upstream.
	probeConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local proxy for probe %s: %v", addr, err)
	}
	_ = probeConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\n"))
	probeBuf := make([]byte, 16)
	if n, err := probeConn.Read(probeBuf); err == nil || n != 0 {
		t.Fatalf("expected non-Postgres probe to be closed immediately, got n=%d err=%v", n, err)
	}
	_ = probeConn.Close()
	if proxyDialCalls.Load() != 0 {
		t.Fatalf("non-Postgres probe unexpectedly triggered %d upstream dials", proxyDialCalls.Load())
	}

	// Wrong PostgreSQL user (e.g. local app connecting as "postgres") must be rejected
	// locally with a Postgres ErrorResponse (28000) without dialing upstream.
	wrongUserConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local proxy for wrong user %s: %v", addr, err)
	}
	_ = wrongUserConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := wrongUserConn.Write(buildTestPGStartup("postgres", "proxydb")); err != nil {
		t.Fatalf("write wrong-user StartupMessage: %v", err)
	}
	errWire, _ := io.ReadAll(wrongUserConn)
	_ = wrongUserConn.Close()
	if len(errWire) == 0 || errWire[0] != 'E' || !bytes.Contains(errWire, []byte("C28000\x00")) || !bytes.Contains(errWire, []byte("dev@example.com")) {
		t.Fatalf("expected Postgres ErrorResponse (28000) naming dev@example.com, got %q", errWire)
	}
	if proxyDialCalls.Load() != 0 {
		t.Fatalf("wrong-user StartupMessage unexpectedly triggered %d upstream dials", proxyDialCalls.Load())
	}

	// Valid Postgres greeting with matching IAM user bridges bytes end-to-end through ConnectorDialer.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local proxy %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(pgStartup); err != nil {
		t.Fatalf("write Postgres greeting to proxy: %v", err)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if err != nil || reply != "PG_OK\n" {
		t.Fatalf("proxy bridged reply = %q (err=%v), want PG_OK\\n", reply, err)
	}
	if proxyDialCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream dial, got %d", proxyDialCalls.Load())
	}

	cancelProxy()
	if exitCode := <-doneCh; exitCode != 0 {
		t.Fatalf("proxy exited with %d (stderr=%s)", exitCode, errOut.String())
	}
	banner := <-bannerDone
	if !strings.Contains(banner, "target:     my-sql (proj-a:us-west1:sql-1)") || !strings.Contains(banner, "dbname:     proxydb") || !strings.Contains(banner, "user:       dev@example.com") {
		t.Fatalf("unexpected proxy banner:\n%s", banner)
	}
	if !proxyClosed.Load() {
		t.Fatal("expected proxy to close ConnectorDialer on shutdown")
	}

	// 6. `proxy` with pg_options binds a distinct deterministic port, displays pg_options
	//    in its banner, and injects the GUC parameters into the upstream StartupMessage.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql-ro",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
		"--pg-options", "default_transaction_read_only=on statement_timeout=30s",
	}); code != 0 {
		t.Fatalf("config add my-sql-ro failed: %s", errOut.String())
	}
	wantPort := tunnel.DefaultProxyPort("proj-a:us-west1:sql-1", "", adcPath, "default_transaction_read_only=on\x00statement_timeout=30s")
	basePort := tunnel.DefaultProxyPort("proj-a:us-west1:sql-1", "", adcPath, "")
	if wantPort == basePort {
		t.Fatalf("expected distinct deterministic proxy port for pg_options entry, both got %d", wantPort)
	}
	pr2, pw2 := io.Pipe()
	proxyCtx2, cancelProxy2 := context.WithCancel(context.Background())
	defer cancelProxy2()

	receivedStartupCh := make(chan []byte, 1)
	app2, _, errOut2 := newTestApp(srv, "", false)
	app2.Stdout = pw2
	app2.ConnectorDialer = func(_ context.Context, _ *auth.Credentials, _ relay.DiscoveredTarget, _ gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		return tunnel.NewCustomConnectorDialer(func(_ context.Context) (net.Conn, error) {
			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close() //nolint:errcheck // net.Pipe.Close always returns nil
				var hdr [8]byte
				if _, err := io.ReadFull(serverConn, hdr[:]); err != nil {
					return
				}
				n := int(hdr[2])<<8 | int(hdr[3])
				full := make([]byte, n)
				copy(full[:8], hdr[:])
				if n > 8 {
					if _, err := io.ReadFull(serverConn, full[8:]); err != nil {
						return
					}
				}
				receivedStartupCh <- full
				_, _ = serverConn.Write([]byte("OPT_OK\n"))
			}()
			return clientConn, nil
		}, nil), nil
	}
	doneCh2 := make(chan int, 1)
	go func() {
		defer pw2.Close() //nolint:errcheck // io.PipeWriter.Close always returns nil
		doneCh2 <- app2.Run(proxyCtx2, []string{"--config", cfgPath, "proxy", "my-sql-ro"})
	}()
	reader2 := bufio.NewReader(pr2)
	line2, err := reader2.ReadString('\n')
	if err != nil {
		t.Fatalf("read deterministic proxy startup line: %v (stderr=%s)", err, errOut2.String())
	}
	banner2Done := make(chan string, 1)
	go func() {
		rest, _ := io.ReadAll(reader2)
		banner2Done <- string(rest)
	}()
	wantListen := "Listening on 127.0.0.1:" + strconv.Itoa(wantPort)
	if strings.TrimSpace(line2) != wantListen {
		t.Fatalf("deterministic proxy listen line = %q, want %q", strings.TrimSpace(line2), wantListen)
	}

	roConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(wantPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial ro proxy: %v", err)
	}
	_ = roConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := roConn.Write(pgStartup); err != nil {
		t.Fatalf("write startup to ro proxy: %v", err)
	}
	roReply, err := bufio.NewReader(roConn).ReadString('\n')
	_ = roConn.Close()
	if err != nil || roReply != "OPT_OK\n" {
		t.Fatalf("ro proxy reply = %q (err=%v), want OPT_OK\\n", roReply, err)
	}
	gotUpstreamStartup := <-receivedStartupCh
	if !bytes.Contains(gotUpstreamStartup, []byte("default_transaction_read_only\x00on\x00")) ||
		!bytes.Contains(gotUpstreamStartup, []byte("statement_timeout\x0030s\x00")) {
		t.Fatalf("expected pg_options injected into upstream StartupMessage, got %q", gotUpstreamStartup)
	}

	cancelProxy2()
	if exitCode := <-doneCh2; exitCode != 0 {
		t.Fatalf("deterministic proxy exited with %d (stderr=%s)", exitCode, errOut2.String())
	}
	banner2 := <-banner2Done
	if !strings.Contains(banner2, "pg_options: default_transaction_read_only=on statement_timeout=30s") {
		t.Fatalf("expected pg_options in proxy banner, got:\n%s", banner2)
	}
}

func TestConnectGuardsPGEnvSanitizationAndDirectExec(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	// Bare trailing positional args without '--' must be rejected cleanly.
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"connect", "my-sql", "psql", "-c", "SELECT 1"}); code == 0 || !strings.Contains(errOut.String(), "--") {
		t.Fatalf("expected '--' guard error, code=%d stderr=%q", code, errOut.String())
	}

	// Space-separated --pg-options before '--' must NOT be miscounted as a 2nd positional arg.
	if cleaned, clientArgs, err := splitAndValidateConnectArgs([]string{
		"connect", "my-sql", "--pg-options", "default_transaction_read_only=on", "--", "psql", "-c", "SELECT 1",
	}); err != nil || len(cleaned) != 4 || len(clientArgs) != 3 {
		t.Fatalf("splitAndValidateConnectArgs with --pg-options failed: cleaned=%v client=%v err=%v", cleaned, clientArgs, err)
	}

	// Inherited PGOPTIONS triggers a clear warning on stderr (bold yellow on TTY, plain on non-TTY).
	var warnPlain bytes.Buffer
	plainWarnApp := &App{Stderr: &warnPlain}
	warnStrippedPGOptions(plainWarnApp, []string{"PATH=/usr/bin", "PGOPTIONS=-c default_transaction_read_only=on"}, "prod")
	if !strings.Contains(warnPlain.String(), "Warning: ignoring inherited PGOPTIONS=") || !strings.Contains(warnPlain.String(), "--pg-options=") {
		t.Fatalf("expected stripped PGOPTIONS warning, got %q", warnPlain.String())
	}
	warnPlain.Reset()
	warnStrippedPGOptions(plainWarnApp, []string{"PATH=/usr/bin", "PGOPTIONS="}, "prod")
	if warnPlain.Len() != 0 {
		t.Fatalf("empty PGOPTIONS should not warn, got %q", warnPlain.String())
	}

	// Sanitized PG* environment strips ALL inherited PG* variables.
	env := buildSanitizedPGEnv([]string{
		"PATH=/usr/bin",
		"PGHOST=evil.example",
		"PGPASSWORD=leaked",
		"PGSSLMODE=require",
		"PGOPTIONS=-c foo=bar",
		"HOME=/tmp",
	}, 54321, "dev@example.com", "mydb")

	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	if _, leaked := envMap["PGPASSWORD"]; leaked {
		t.Fatal("PGPASSWORD leaked into sanitized child env")
	}
	if _, leaked := envMap["PGOPTIONS"]; leaked {
		t.Fatal("PGOPTIONS leaked into sanitized child env")
	}
	if envMap["PGHOST"] != "127.0.0.1" || envMap["PGPORT"] != "54321" || envMap["PGUSER"] != "dev@example.com" || envMap["PGDATABASE"] != "mydb" || envMap["PGSSLMODE"] != "disable" {
		t.Fatalf("unexpected sanitized PG* env: %+v", envMap)
	}

	// Verify runChildClient executes directly (no shell expansion) and propagates exit code & SIG_DFL for SIGINT.
	var stdout, stderr bytes.Buffer
	code, err := runChildClient(context.Background(), "/bin/sh", []string{"-c", "echo \"$1\"; exit 42", "--", "$(echo NO_EXPAND)"}, env, strings.NewReader(""), &stdout, &stderr, false)
	if err != nil || code != 42 {
		t.Fatalf("expected exit 42, got code=%d err=%v", code, err)
	}
	if strings.TrimSpace(stdout.String()) != "$(echo NO_EXPAND)" {
		t.Fatalf("shell unexpectedly expanded argument: %q", stdout.String())
	}
}

func TestFDIsTerminalRejectsDevNullAndPipe(t *testing.T) {
	t.Parallel()

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer devNull.Close() //nolint:errcheck // test fixture cleanup
	if fdIsTerminal(devNull.Fd()) {
		t.Fatalf("fdIsTerminal(%s) = true, want false (char device is not a TTY)", os.DevNull)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer r.Close() //nolint:errcheck // test fixture cleanup
	defer w.Close() //nolint:errcheck // test fixture cleanup
	if fdIsTerminal(r.Fd()) {
		t.Fatal("fdIsTerminal(pipe) = true, want false")
	}
}

func TestStatusCatchesUntaggedRelayTamperedFirewallAndEffectiveFirewallError(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)
	st := newBaseFakeGCPState()

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed")
	}
	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("d", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// Baseline: all checks pass.
	app, out, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code != 0 {
		t.Fatalf("expected baseline status ready, got code=%d out=%s", code, out.String())
	}

	// 1. Untagged Cloud Run relay must fail status.
	st.mu.Lock()
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	origTags := svc.Template.VPCAccess.NetworkInterfaces[0].Tags
	svc.Template.VPCAccess.NetworkInterfaces[0].Tags = nil
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code == 0 || !strings.Contains(out.String(), "missing required network tag") {
		t.Fatalf("expected untagged relay failure, code=%d out=%s", code, out.String())
	}

	// Restore tags; tamper allow firewall to 0.0.0.0/0 + priority 500.
	st.mu.Lock()
	svc.Template.VPCAccess.NetworkInterfaces[0].Tags = origTags
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	fwName := relay.AllowIPv4FirewallName("vpc-main")
	origAllow := st.firewalls[fwName]
	tampered := origAllow
	tampered.DestinationRanges = []string{"0.0.0.0/0"}
	tampered.Priority = 500
	st.firewalls[fwName] = tampered
	st.mu.Unlock()

	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code == 0 || !strings.Contains(out.String(), "0.0.0.0/0") {
		t.Fatalf("expected 0.0.0.0/0 tampered allow rule to fail status, code=%d out=%s", code, out.String())
	}
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "my-sql", "--json"}); code != 0 || !strings.Contains(out.String(), `"MISCONFIGURED"`) {
		t.Fatalf("expected relay status to mark tampered allow rule MISCONFIGURED, code=%d out=%s", code, out.String())
	}

	// Restore allow firewall; inject priority-105 ALLOW shadowing rule.
	st.mu.Lock()
	st.firewalls[fwName] = origAllow
	st.effectiveFW = gcp.EffectiveFirewallsResponse{
		Firewalls: []gcp.Firewall{
			{Name: "bypass-105", Direction: "EGRESS", Priority: 105, TargetTags: []string{relay.NetworkTag("vpc-main")}, Allowed: []gcp.FirewallRule{{IPProtocol: "all"}}},
		},
	}
	st.mu.Unlock()

	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code == 0 || !strings.Contains(out.String(), "bypass-105") {
		t.Fatalf("expected priority-105 shadow rule to fail status, code=%d out=%s", code, out.String())
	}

	// Simulate getEffectiveFirewalls 403 error: neither status nor relay status may swallow it!
	st.mu.Lock()
	st.effectiveFWErr = true
	st.mu.Unlock()

	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code == 0 || !strings.Contains(out.String(), "roles/compute.viewer") {
		t.Fatalf("expected getEffectiveFirewalls 403 to fail status with compute.viewer fix, code=%d out=%s", code, out.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "my-sql", "--json"}); code == 0 || !strings.Contains(errOut.String(), "effective VPC firewalls") {
		t.Fatalf("expected relay status to surface getEffectiveFirewalls error, code=%d stderr=%q", code, errOut.String())
	}
}

func TestMediumFixesFailClosedOrderRegionCheckCredCacheAnd403Remediation(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)

	st := newBaseFakeGCPState()
	st.nilTerminalOnce = true // M9: first GET returns TerminalCondition == nil; must keep polling!
	st.sqlInstances["sql-2"] = gcp.CloudSQLInstance{
		Name:            "sql-2",
		Region:          "us-west1",
		State:           "RUNNABLE",
		DatabaseVersion: "POSTGRES_18",
		IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.2.11"}},
		Settings: gcp.CloudSQLSettings{
			DatabaseFlags:   []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
			IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-a/global/networks/vpc-main"},
		},
	}

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	for _, pair := range [][2]string{{"db-1", "proj-a:us-west1:sql-1"}, {"db-2", "proj-a:us-west1:sql-2"}} {
		if code := app.Run(context.Background(), []string{
			"--config", cfgPath, "config", "add", pair[0],
			"--connection-uri", pair[1], "--credentials-path", adcPath,
		}); code != 0 {
			t.Fatalf("config add %s failed", pair[0])
		}
	}

	// M5: wrong region for Cloud SQL must fail fast with corrected URI.
	app, out, _ := newTestApp(srv, "", false)
	app.AuthOptions.DefaultADCPath = adcPath
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "proj-a:us-east1:sql-1", "--json"}); code == 0 || !strings.Contains(out.String(), "proj-a:us-west1:sql-1") {
		t.Fatalf("expected M5 region mismatch error with corrected URI, code=%d out=%s", code, out.String())
	}

	// H4 & M9: relay create must create DENY firewalls BEFORE ALLOW and BEFORE Cloud Run service,
	// and must keep polling past a nil TerminalCondition!
	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("e", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "db-1", "--image", customMirror}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}
	wantOrder := []string{
		"fw:" + relay.DenyIPv4FirewallName("vpc-main"),
		"fw:" + relay.DenyIPv6FirewallName("vpc-main"),
		"fw:" + relay.AllowIPv4FirewallName("vpc-main"),
		"run:gcpg-relay-vpc-main",
	}
	if strings.Join(st.createOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("H4 fail-closed order violated:\n got: %v\nwant: %v", st.createOrder, wantOrder)
	}
	if st.nilTerminalOnce {
		t.Fatal("expected waitCloudRunServiceReady to poll past nil TerminalCondition")
	}

	// M4c + Low 3: multi-target `gcpg status` sharing one ADC file must hit /token and /userinfo ONCE total.
	st.mu.Lock()
	st.tokenHits = 0
	st.userinfoHits = 0
	st.mu.Unlock()
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code != 0 {
		t.Fatalf("status failed (code=%d): %s", code, out.String())
	}
	if st.tokenHits != 1 {
		t.Fatalf("expected 1 shared /token refresh across 2 targets, got %d", st.tokenHits)
	}
	if st.userinfoHits != 1 {
		t.Fatalf("expected 1 shared /userinfo call across 2 targets, got %d", st.userinfoHits)
	}

	// M7: 403 on GetCloudRunService must suggest roles/run.viewer + roles/run.invoker
	// AND report Cloud Run service-level IAM as not checked (not falsely "all granted").
	st.mu.Lock()
	st.runGetForbidden = true
	st.mu.Unlock()
	app, out, _ = newTestApp(srv, "", false)
	code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "db-1", "--json"})
	if code == 0 {
		t.Fatal("expected non-zero status on Cloud Run 403")
	}
	if !strings.Contains(out.String(), "roles/run.viewer") || !strings.Contains(out.String(), "roles/run.invoker") {
		t.Fatalf("expected roles/run.viewer and roles/run.invoker fix commands on 403, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "not checked: relay unavailable") {
		t.Fatalf("expected accurate iam detail when relay unavailable, got:\n%s", out.String())
	}

	// L7: non-JSON `relay status` prints PermissionWarning on 0644 ADC file and strips ANSI from CustomAudiences.
	st.mu.Lock()
	st.runGetForbidden = false
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.CustomAudiences = []string{"caller-client-id", "bad\x1b[31mRED"}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()
	if err := os.Chmod(adcPath, 0o644); err != nil {
		t.Fatal(err)
	}
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "db-1"}); code != 0 {
		t.Fatalf("human relay status failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "chmod 600") {
		t.Fatalf("expected PermissionWarning on human relay status stderr, got %q", errOut.String())
	}
	if strings.Contains(out.String(), "\x1b[31m") {
		t.Fatalf("expected ANSI sequence stripped from relay status output, got %q", out.String())
	}
}

func TestVerifyClientExecutableExpandsTilde(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "my-psql")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	resolved, err := verifyClientExecutable("~/bin/my-psql")
	if err != nil {
		t.Fatalf("verifyClientExecutable with ~ failed: %v", err)
	}
	if resolved != binPath {
		t.Fatalf("got %q, want %q", resolved, binPath)
	}
}

func TestFinalReviewFixesCrossVPCFirewallMultiSubnetAndDualPSAPSC(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)

	st := newBaseFakeGCPState()
	st.subnets = []gcp.Subnetwork{
		{Name: "sub-v4", Network: "projects/proj-a/global/networks/vpc-main", IPCidrRange: "10.0.2.0/24", StackType: "IPV4_ONLY"},
		{Name: "sub-v6", Network: "projects/proj-a/global/networks/vpc-main", IPCidrRange: "10.0.3.0/26", StackType: "IPV4_IPV6", IPv6AccessType: "INTERNAL"},
	}

	// H1: pre-seed deny-all firewall attached to vpc-other (cross-VPC name collision).
	denyName := relay.DenyIPv4FirewallName("vpc-main")
	st.firewalls[denyName] = gcp.Firewall{
		Name:              denyName,
		Network:           "https://www.googleapis.com/compute/v1/projects/proj-a/global/networks/vpc-other",
		Direction:         "EGRESS",
		Priority:          relay.FirewallDenyPriority,
		TargetTags:        []string{relay.NetworkTag("vpc-main")},
		DestinationRanges: []string{"0.0.0.0/0"},
		Denied:            []gcp.FirewallRule{{IPProtocol: "all"}},
	}

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed")
	}

	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("f", 64)

	// H1: relay create must fail closed on wrong-VPC firewall collision without deploying relay.
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "my-sql", "--subnet", "sub-v4", "--image", customMirror,
	}); code == 0 || !strings.Contains(errOut.String(), "vpc-other") {
		t.Fatalf("expected H1 cross-VPC firewall collision error, code=%d stderr=%q", code, errOut.String())
	}
	if len(st.runServices) != 0 {
		t.Fatal("Cloud Run relay must not be created when firewall collides on another VPC")
	}

	// Remove colliding rule; create relay cleanly on multi-subnet VPC with --subnet sub-v4.
	st.mu.Lock()
	delete(st.firewalls, denyName)
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "my-sql", "--subnet", "sub-v4", "--image", customMirror,
	}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// M1a: re-running `relay create` WITHOUT --subnet on a multi-subnet VPC must preserve sub-v4
	// and report Verified (no drift)!
	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql"}); code != 0 {
		t.Fatalf("M1 multi-subnet reconcile without --subnet failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Verified (no drift)") || !strings.Contains(out.String(), "subnet:          sub-v4") {
		t.Fatalf("expected zero-drift reconcile preserving sub-v4, got:\n%s", out.String())
	}

	// H1 audit: if a managed firewall is attached to vpc-other, `status --json` must fail firewalls check.
	st.mu.Lock()
	origDeny := st.firewalls[denyName]
	tamperedDeny := origDeny
	tamperedDeny.Network = "https://www.googleapis.com/compute/v1/projects/proj-a/global/networks/vpc-other"
	st.firewalls[denyName] = tamperedDeny
	st.mu.Unlock()

	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code == 0 || !strings.Contains(out.String(), "vpc-other") {
		t.Fatalf("expected H1 status audit to catch wrong-VPC firewall, code=%d out=%s", code, out.String())
	}

	st.mu.Lock()
	st.firewalls[denyName] = origDeny

	// M3 + M1b: add a dual PSA(Shared VPC)+PSC Cloud SQL instance with an IPv6 PSC endpoint on vpc-main!
	st.sqlInstances["sql-dual"] = gcp.CloudSQLInstance{
		Name:                     "sql-dual",
		Region:                   "us-west1",
		State:                    "RUNNABLE",
		DatabaseVersion:          "POSTGRES_18",
		DNSName:                  "dual.us-west1.sql.goog.",
		PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/dual-sa",
		Settings: gcp.CloudSQLSettings{
			DatabaseFlags:   []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
			IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/host-proj/global/networks/shared-vpc"},
		},
	}
	st.forwardingRules = append(st.forwardingRules, gcp.ForwardingRule{
		Name:       "fr-dual-v6",
		Network:    "https://www.googleapis.com/compute/v1/projects/proj-a/global/networks/vpc-main",
		Subnetwork: "https://www.googleapis.com/compute/v1/projects/proj-a/regions/us-west1/subnetworks/sub-v6",
		Target:     "https://www.googleapis.com/compute/v1/projects/prod/regions/us-west1/serviceAttachments/dual-sa",
		IPAddress:  "fd20::55",
	})
	st.mu.Unlock()

	// Reconciling via IPv4 target `my-sql` (without --subnet) must:
	// 1. Discover dual PSA+PSC instance `sql-dual` endpoint [fd20::55]:3307 in vpc-main (M3),
	// 2. Detect sibling IPv6 CIDR before subnet selection and upgrade from IPV4_ONLY sub-v4 to IPV4_IPV6 sub-v6 (M1b)!
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql"}); code != 0 {
		t.Fatalf("reconcile with dual PSA+PSC IPv6 sibling failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "[fd20::55]:3307") {
		t.Fatalf("expected M3 dual PSA+PSC endpoint [fd20::55]:3307 in allowed_targets, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "subnet:          sub-v6") {
		t.Fatalf("expected M1b automatic upgrade from sub-v4 to IPv6-capable sub-v6, got:\n%s", out.String())
	}

	// M3 direct target discovery: targeting `sql-dual` (Shared-VPC PSA + local PSC) must succeed via local PSC!
	app, _, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "dual-sql",
		"--connection-uri", "proj-a:us-west1:sql-dual", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add dual-sql failed")
	}
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "dual-sql", "--json"}); code != 0 {
		t.Fatalf("expected M3 direct status on dual Shared-VPC PSA + local PSC target to pass, code=%d out=%s", code, out.String())
	}
}

func TestLowPolishFixesAudienceHintCredFixesHelpAndFirewallConflict(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)
	st := newBaseFakeGCPState()
	st.forceFWConflict = true // 6b: simulate concurrent CreateFirewall 409 race

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	// 6a: `gcpg connect --help` documents `-- <cmd> [args...]`.
	app, out, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"connect", "--help"}); code != 0 || !strings.Contains(out.String(), "-- <cmd> [args...]") {
		t.Fatalf("expected connect --help to mention '-- <cmd> [args...]', code=%d out=%q", code, out.String())
	}

	// 3: credentialFixCommands omits `gcloud auth application-default login` for SA and custom paths.
	if cmds := credentialFixCommands(&auth.Credentials{Type: auth.TypeServiceAccount}, ""); len(cmds) != 0 {
		t.Fatalf("expected no ADC login hint for service_account, got %v", cmds)
	}
	if cmds := credentialFixCommands(nil, "/custom/creds.json"); len(cmds) != 0 {
		t.Fatalf("expected no ADC login hint for missing custom credentials_path, got %v", cmds)
	}
	if cmds := credentialFixCommands(&auth.Credentials{Type: auth.TypeAuthorizedUser}, ""); len(cmds) != 1 || !strings.Contains(cmds[0], "application-default login") {
		t.Fatalf("expected ADC login hint for authorized_user, got %v", cmds)
	}

	// 6b: relay create converges cleanly when CreateFirewall hits a 409 race.
	app, _, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed")
	}
	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("a", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror}); code != 0 {
		t.Fatalf("expected relay create to recover from 409 CreateFirewall race, code=%d stderr=%q", code, errOut.String())
	}
	if st.forceFWConflict {
		t.Fatal("expected 409 CreateFirewall race path to be exercised")
	}

	// 2: non-audience RelayIDToken error (missing id_token) must NOT suggest `Reconcile relay customAudiences`.
	st.mu.Lock()
	st.omitIDToken = true
	st.mu.Unlock()
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 {
		t.Fatal("expected connect to fail when /token omits id_token")
	}
	if strings.Contains(errOut.String(), "customAudiences") {
		t.Fatalf("non-audience RelayIDToken failure should not suggest customAudiences remediation, got stderr=%q", errOut.String())
	}

	// PSC forwardingRules.list 403 must recommend roles/compute.viewer (not roles/cloudsql.client).
	st.mu.Lock()
	st.omitIDToken = false
	st.forwardingRulesDeny = true
	st.sqlInstances["sql-psc"] = gcp.CloudSQLInstance{
		Name:                     "sql-psc",
		Region:                   "us-west1",
		State:                    "RUNNABLE",
		DatabaseVersion:          "POSTGRES_18",
		PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/psc-sa",
	}
	st.mu.Unlock()
	app, _, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "psc-sql",
		"--connection-uri", "proj-a:us-west1:sql-psc", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add psc-sql failed")
	}
	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "psc-sql", "--json"}); code == 0 {
		t.Fatal("expected status to fail on forwardingRules.list 403")
	}
	if !strings.Contains(out.String(), "roles/compute.viewer") || strings.Contains(out.String(), "roles/cloudsql.client") {
		t.Fatalf("expected roles/compute.viewer fix (not cloudsql.client) on PSC forwardingRules 403, got:\n%s", out.String())
	}

	// Low 2: disabled gcpg-relay runtime SA must fail fast in `relay create` with enable command.
	st.mu.Lock()
	saEmail := relay.ServiceAccountEmail("proj-a")
	sa := st.serviceAccounts[saEmail]
	sa.Disabled = true
	st.serviceAccounts[saEmail] = sa
	st.mu.Unlock()
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql"}); code == 0 || !strings.Contains(errOut.String(), "gcloud iam service-accounts enable") {
		t.Fatalf("expected disabled runtime SA error with enable command, code=%d stderr=%q", code, errOut.String())
	}
}

func TestColorEnabledForWriterPolicy(t *testing.T) {
	t.Parallel()

	alwaysTTY := func(io.Writer) bool { return true }
	neverTTY := func(io.Writer) bool { return false }
	envOf := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	cases := []struct {
		name string
		tty  func(io.Writer) bool
		env  map[string]string
		want bool
	}{
		{name: "tty_default", tty: alwaysTTY, env: nil, want: true},
		{name: "non_tty_default", tty: neverTTY, env: nil, want: false},
		{name: "tty_no_color_set", tty: alwaysTTY, env: map[string]string{"NO_COLOR": "1"}, want: false},
		{name: "tty_no_color_empty_allowed", tty: alwaysTTY, env: map[string]string{"NO_COLOR": ""}, want: true},
		{name: "tty_term_dumb", tty: alwaysTTY, env: map[string]string{"TERM": "dumb"}, want: false},
		{name: "tty_term_xterm", tty: alwaysTTY, env: map[string]string{"TERM": "xterm-256color"}, want: true},
	}

	var buf bytes.Buffer
	for _, tc := range cases {
		if got := colorEnabledForWriter(&buf, tc.tty, envOf(tc.env)); got != tc.want {
			t.Errorf("%s: colorEnabledForWriter = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestWarningColorFormattingAcrossCommands(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	var ttyOut, ttyErr bytes.Buffer
	ttyApp := &App{
		Stdout:      &ttyOut,
		Stderr:      &ttyErr,
		IsOutputTTY: func(io.Writer) bool { return true },
	}

	// 1. Credential permission warning uses bold yellow on TTY.
	warnCredPermissions(ttyApp, &auth.Credentials{PermissionWarning: "file has mode 0644"})
	if !strings.Contains(ttyErr.String(), ansiBoldYellow+"Warning: file has mode 0644"+ansiReset) {
		t.Fatalf("expected colored credential warning on TTY, got %q", ttyErr.String())
	}

	// 2. Relay destroy warnings use bold yellow on TTY; plain text on non-TTY.
	ttyErr.Reset()
	dt := relay.DiscoveredTarget{
		Target: uri.Target{Type: uri.TypeCloudSQL, Project: "proj-a", Region: "us-west1", Instance: "sql-1"},
		VPC:    "vpc-main",
	}
	printRelayDestroyNotice(ttyApp, &ttyErr, dt, "gcpg-relay-vpc-main", []string{"live database other shares VPC"})
	if !strings.Contains(ttyErr.String(), ansiBoldYellow+"Warning: active gcpg sessions") ||
		!strings.Contains(ttyErr.String(), ansiBoldYellow+"Warning: relay gcpg-relay-vpc-main") ||
		!strings.Contains(ttyErr.String(), ansiBoldYellow+"  - live database other shares VPC"+ansiReset) {
		t.Fatalf("expected colored relay destroy warnings on TTY, got %q", ttyErr.String())
	}

	// 3. Status human output colors --database-flags warning, bold header, dim tags & note on TTY without coloring table cells.
	results := []statusResultJSON{{
		Target:       "proj-a:us-west1:sql-1",
		Name:         "my-sql",
		Type:         "cloudsql",
		VPC:          "vpc-main",
		Connectivity: "psa",
		Ready:        false,
		Checks: []statusCheckJSON{{
			Name:        "database",
			OK:          false,
			Detail:      iamFlagDisabledIssue(uri.TypeCloudSQL),
			FixCommands: []string{"gcloud sql instances patch sql-1 --project=proj-a --database-flags=cloudsql.iam_authentication=on"},
		}},
	}}
	if err := renderStatusHuman(ttyApp, results); err != nil {
		t.Fatalf("renderStatusHuman failed: %v", err)
	}
	outStr := ttyOut.String()
	headerMarker := "\n" + ansiBold + "Suggested fix commands:" + ansiReset + "\n"
	beforeFixes, afterFixes, found := strings.Cut(outStr, headerMarker)
	if !found {
		t.Fatalf("expected bold Suggested fix commands header, got:\n%s", outStr)
	}
	if strings.Contains(beforeFixes, "\x1b[") {
		t.Fatalf("ANSI escape codes must not appear inside tabwriter table:\n%s", beforeFixes)
	}
	if !strings.Contains(afterFixes, ansiDim+"[my-sql/database]"+ansiReset+" gcloud sql instances patch") {
		t.Fatalf("expected dim [target/check] prefix with plain copy-pasteable command, got:\n%s", afterFixes)
	}
	if !strings.Contains(afterFixes, ansiBoldYellow+"Warning: --database-flags restarts") || !strings.Contains(afterFixes, ansiReset) {
		t.Fatalf("expected bold yellow --database-flags warning on TTY, got:\n%s", afterFixes)
	}
	if !strings.Contains(afterFixes, ansiDim+"Note: `gcpg status` verifies") {
		t.Fatalf("expected dim Note footer on TTY, got:\n%s", afterFixes)
	}

	// 4. Error prefix, interactive confirmation prompt, and relay status security/health colors on TTY.
	ttyErr.Reset()
	ttyApp.printError(errors.New("boom"))
	if got := ttyErr.String(); got != ansiBoldRed+"Error:"+ansiReset+" boom\n" {
		t.Fatalf("expected bold red Error: prefix, got %q", got)
	}

	ttyErr.Reset()
	ttyApp.Stdin = strings.NewReader("n\n")
	if ok, err := confirmInteractive(ttyApp, "Destroy Cloud Run relay gcpg-relay-vpc-main?"); err != nil || ok {
		t.Fatalf("expected confirmInteractive=false, got ok=%v err=%v", ok, err)
	}
	if !strings.Contains(ttyErr.String(), ansiBold+"Destroy Cloud Run relay gcpg-relay-vpc-main? [y/N]: "+ansiReset) {
		t.Fatalf("expected bold confirmation prompt on TTY, got %q", ttyErr.String())
	}

	ttyOut.Reset()
	rs := relayStatusJSON{
		Project:           "proj-a",
		VPC:               "vpc-main",
		Region:            "us-west1",
		Service:           "gcpg-relay-vpc-main",
		URI:               "https://gcpg-relay-vpc-main-abc.a.run.app",
		Image:             "ghcr.io/ryboe/gcpg-relay:latest",
		Status:            "NOT_READY",
		Subnet:            "sub-1",
		ServiceAccount:    "gcpg-relay@proj-a.iam.gserviceaccount.com",
		CustomAudiences:   []string{"extra-aud"},
		AllowedTargets:    []string{"10.0.1.2:3307"},
		InvokerIAMEnabled: false,
		TrafficLatest:     true,
		Firewalls: []relayFirewallStatusJSON{
			{Name: "gcpg-allow-db-egress-v4-vpc-main", Status: "OK", Detail: "prio=100"},
			{Name: "gcpg-allow-db-egress-v6-vpc-main", Status: "ABSENT", Detail: "not present"},
			{Name: "gcpg-deny-all-egress-v4-vpc-main", Status: "MISSING", Detail: "not present"},
		},
		ShadowingRules: []string{`vpc firewall "evil" (priority 50, action allow)`},
	}
	renderRelayStatusHuman(ttyApp, rs, &auth.Credentials{Type: auth.TypeAuthorizedUser, ClientID: "caller-cid"}, false, false)
	rsOut := ttyOut.String()
	for _, want := range []string{
		ansiBoldRed + "NOT_READY" + ansiReset,
		ansiBoldRed + "UNPINNED (missing @sha256: digest)" + ansiReset,
		ansiBoldRed + "false" + ansiReset,
		ansiYellow + "Audience Audit Note: extra/unrecognized entries: extra-aud" + ansiReset,
		ansiGreen + "OK           " + ansiReset,
		ansiDim + "ABSENT       " + ansiReset,
		ansiBoldRed + "MISSING      " + ansiReset,
		ansiBoldYellow + `Shadowing Rules:     vpc firewall "evil" (priority 50, action allow)` + ansiReset,
	} {
		if !strings.Contains(rsOut, want) {
			t.Fatalf("relay status TTY output missing %q:\n%s", want, rsOut)
		}
	}

	// Healthy relay status uses green for READY, up-to-date, and Invoker IAM true.
	ttyOut.Reset()
	rs.Status = "READY"
	rs.InvokerIAMEnabled = true
	rs.ImageUpToDate = true
	rs.ShadowingRules = nil
	renderRelayStatusHuman(ttyApp, rs, &auth.Credentials{Type: auth.TypeAuthorizedUser, ClientID: "extra-aud"}, true, false)
	healthyOut := ttyOut.String()
	for _, want := range []string{
		ansiGreen + "READY" + ansiReset,
		ansiGreen + "up-to-date" + ansiReset,
		ansiGreen + "true" + ansiReset,
	} {
		if !strings.Contains(healthyOut, want) {
			t.Fatalf("healthy relay status TTY output missing %q:\n%s", want, healthyOut)
		}
	}

	// 5. NO_COLOR=1 disables all ANSI codes even on a TTY.
	t.Setenv("NO_COLOR", "1")
	ttyOut.Reset()
	ttyErr.Reset()
	warnCredPermissions(ttyApp, &auth.Credentials{PermissionWarning: "file has mode 0644"})
	ttyApp.printError(errors.New("boom"))
	renderRelayStatusHuman(ttyApp, rs, &auth.Credentials{Type: auth.TypeAuthorizedUser, ClientID: "caller-cid"}, false, false)
	if err := renderStatusHuman(ttyApp, results); err != nil {
		t.Fatalf("renderStatusHuman with NO_COLOR failed: %v", err)
	}
	if strings.Contains(ttyErr.String(), "\x1b[") || strings.Contains(ttyOut.String(), "\x1b[") {
		t.Fatalf("NO_COLOR=1 must suppress all ANSI escape sequences: out=%q err=%q", ttyOut.String(), ttyErr.String())
	}

	// 6. Non-TTY writers (default writerIsTerminal on bytes.Buffer) never emit ANSI codes.
	t.Setenv("NO_COLOR", "")
	var plainOut, plainErr bytes.Buffer
	plainApp := &App{Stdin: strings.NewReader("n\n"), Stdout: &plainOut, Stderr: &plainErr}
	warnCredPermissions(plainApp, &auth.Credentials{PermissionWarning: "file has mode 0644"})
	plainApp.printError(errors.New("boom"))
	_, _ = confirmInteractive(plainApp, "Destroy?")
	printRelayDestroyNotice(plainApp, &plainErr, dt, "gcpg-relay-vpc-main", []string{"live database other"})
	renderRelayStatusHuman(plainApp, rs, &auth.Credentials{Type: auth.TypeAuthorizedUser, ClientID: "caller-cid"}, false, false)
	if err := renderStatusHuman(plainApp, results); err != nil {
		t.Fatalf("renderStatusHuman non-TTY failed: %v", err)
	}
	if strings.Contains(plainErr.String(), "\x1b[") || strings.Contains(plainOut.String(), "\x1b[") {
		t.Fatalf("non-TTY writers must not emit ANSI escape sequences: out=%q err=%q", plainOut.String(), plainErr.String())
	}
}

func buildTestPGStartup(user, dbName string) []byte {
	payload := "user\x00" + user + "\x00database\x00" + dbName + "\x00\x00"
	total := 8 + len(payload)
	buf := make([]byte, total)
	buf[2] = byte(total >> 8)
	buf[3] = byte(total)
	buf[5] = 3
	copy(buf[8:], payload)
	return buf
}

func TestConnectFailFastAndRelayOwnershipProtection(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)
	st := newBaseFakeGCPState()

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed")
	}
	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("e", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	var dialerCalls atomic.Int32
	noopDialer := func(_ context.Context, _ *auth.Credentials, _ relay.DiscoveredTarget, _ gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		dialerCalls.Add(1)
		return tunnel.NewCustomConnectorDialer(func(_ context.Context) (net.Conn, error) {
			return nil, errors.New("unused")
		}, nil), nil
	}

	// 1. Fail fast when DB state is not RUNNABLE/READY.
	st.mu.Lock()
	sqlInst := st.sqlInstances["sql-1"]
	sqlInst.State = "STOPPED"
	st.sqlInstances["sql-1"] = sqlInst
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	app.ConnectorDialer = noopDialer
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 || !strings.Contains(errOut.String(), "STOPPED") {
		t.Fatalf("expected STOPPED fail-fast error, code=%d stderr=%q", code, errOut.String())
	}
	if dialerCalls.Load() != 0 {
		t.Fatal("ConnectorDialer must not be called when DB is STOPPED")
	}

	// 2. Fail fast when IAM database auth flag is disabled, printing fix command + restart warning.
	st.mu.Lock()
	sqlInst.State = "RUNNABLE"
	sqlInst.Settings.DatabaseFlags = []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "off"}}
	st.sqlInstances["sql-1"] = sqlInst
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	app.ConnectorDialer = noopDialer
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 ||
		!strings.Contains(errOut.String(), "gcloud sql instances patch") ||
		!strings.Contains(errOut.String(), "restarts the instance") {
		t.Fatalf("expected IAM flag disabled fail-fast with fix + restart warning, code=%d stderr=%q", code, errOut.String())
	}
	if dialerCalls.Load() != 0 {
		t.Fatal("ConnectorDialer must not be called when IAM auth flag is off")
	}

	// Restore IAM flag on.
	st.mu.Lock()
	sqlInst.Settings.DatabaseFlags = []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}}
	st.sqlInstances["sql-1"] = sqlInst

	// 3. Fail fast when relay GCPG_ALLOWED_TARGETS is missing the target endpoint.
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	origEnv := svc.Template.Containers[0].Env
	svc.Template.Containers[0].Env = []gcp.CloudRunEnvVar{{Name: relay.AllowedTargetsEnvVarName, Value: "10.0.2.99:3307"}}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	app.ConnectorDialer = noopDialer
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 ||
		!strings.Contains(errOut.String(), "GCPG_ALLOWED_TARGETS is missing 10.0.2.10:3307") ||
		!strings.Contains(errOut.String(), "gcpg relay create") {
		t.Fatalf("expected missing GCPG_ALLOWED_TARGETS fail-fast, code=%d stderr=%q", code, errOut.String())
	}
	if dialerCalls.Load() != 0 {
		t.Fatal("ConnectorDialer must not be called when GCPG_ALLOWED_TARGETS misses target")
	}

	// 4. Terraform-managed relay (managed-by=terraform):
	//    - `gcpg connect` MUST still succeed.
	//    - `gcpg relay create` MUST refuse without modifying Cloud Run or firewalls.
	//    - `gcpg relay destroy --force` MUST refuse without deleting Cloud Run or firewalls.
	st.mu.Lock()
	svc.Template.Containers[0].Env = origEnv
	svc.Labels = map[string]string{"managed-by": "terraform"}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	app.ConnectorDialer = noopDialer
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code != 0 {
		t.Fatalf("connect through Terraform-managed relay should succeed, code=%d stderr=%q", code, errOut.String())
	}

	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql"}); code == 0 || !strings.Contains(errOut.String(), "not labeled managed-by=gcpg") {
		t.Fatalf("relay create must refuse unmanaged/Terraform service, code=%d stderr=%q", code, errOut.String())
	}

	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql", "--force"}); code == 0 || !strings.Contains(errOut.String(), "not labeled managed-by=gcpg") {
		t.Fatalf("relay destroy --force must refuse unmanaged/Terraform service, code=%d stderr=%q", code, errOut.String())
	}
	if _, exists := st.runServices["us-west1/gcpg-relay-vpc-main"]; !exists {
		t.Fatal("Terraform-managed relay must remain intact after refused destroy")
	}

	// 5. Cross-VPC firewall ownership check on DeleteVPCFirewalls:
	//    Restore managed-by=gcpg on relay, attach deny-v4 firewall to vpc-other -> destroy must refuse to delete it!
	denyName := relay.DenyIPv4FirewallName("vpc-main")
	st.mu.Lock()
	svc.Labels = map[string]string{relay.ManagedByLabelKey: relay.ManagedByLabelValue}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	fw := st.firewalls[denyName]
	fw.Network = "https://www.googleapis.com/compute/v1/projects/proj-a/global/networks/vpc-other"
	st.firewalls[denyName] = fw
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql", "--force"}); code == 0 || !strings.Contains(errOut.String(), "vpc-other") {
		t.Fatalf("relay destroy must refuse deleting cross-VPC firewall, code=%d stderr=%q", code, errOut.String())
	}
	if _, exists := st.firewalls[denyName]; !exists {
		t.Fatal("cross-VPC firewall must NOT be deleted by DeleteVPCFirewalls")
	}

	// Re-running destroy after relay is already deleted must STILL refuse touching the cross-VPC firewall.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql", "--force"}); code == 0 || !strings.Contains(errOut.String(), "vpc-other") {
		t.Fatalf("absent-relay destroy must still refuse cross-VPC firewall, code=%d stderr=%q", code, errOut.String())
	}
	if _, exists := st.firewalls[denyName]; !exists {
		t.Fatal("cross-VPC firewall must NOT be deleted during absent-relay orphan check")
	}
}

func TestConfigRemoveIfExists(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	srv := newFakeGCPServer(t, newBaseFakeGCPState())
	defer srv.Close()

	// 1. Missing config file: strict remove fails; --if-exists succeeds without creating config.yaml.
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", "missing"}); code == 0 || !strings.Contains(errOut.String(), "not found") {
		t.Fatalf("expected strict remove on missing config to fail, code=%d stderr=%q", code, errOut.String())
	}

	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", "missing", "--if-exists"}); code != 0 || !strings.Contains(out.String(), "nothing to remove") {
		t.Fatalf("expected --if-exists remove on missing config to succeed, code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing config file not to be created by --if-exists, stat err=%v", err)
	}

	// 2. Add, remove, then re-run remove with --if-exists (no-op) vs without (error).
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql", "--connection-uri", "proj-a:us-west1:sql-1",
	}); code != 0 {
		t.Fatalf("config add failed: %s", errOut.String())
	}
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", "my-sql", "--if-exists"}); code != 0 || !strings.Contains(out.String(), "Removed") {
		t.Fatalf("first config remove --if-exists failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", "my-sql", "--if-exists"}); code != 0 || !strings.Contains(out.String(), "nothing to remove") {
		t.Fatalf("second config remove --if-exists should be a no-op: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", "my-sql"}); code == 0 || !strings.Contains(errOut.String(), "not found") {
		t.Fatalf("strict config remove after deletion should fail: code=%d stderr=%q", code, errOut.String())
	}

	// 3. Ambiguous raw URI MUST still error even with --if-exists.
	for _, pair := range [][2]string{{"db-a", "app"}, {"db-b", "analytics"}} {
		app, _, errOut = newTestApp(srv, "", false)
		if code := app.Run(context.Background(), []string{
			"--config", cfgPath, "config", "add", pair[0],
			"--connection-uri", "proj-a:us-west1:sql-1", "--db-name", pair[1],
		}); code != 0 {
			t.Fatalf("config add %s failed: %s", pair[0], errOut.String())
		}
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "remove", "proj-a:us-west1:sql-1", "--if-exists",
	}); code == 0 || !strings.Contains(errOut.String(), "ambiguous connection URI") {
		t.Fatalf("expected ambiguous URI error even with --if-exists, code=%d stderr=%q", code, errOut.String())
	}
}

func TestRelayDestroyIdempotentAndOrphanRecovery(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)
	st := newBaseFakeGCPState()

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("f", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1", "--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed: %s", errOut.String())
	}

	// 1. Destroying before any relay exists is a clean no-op (even on non-TTY without --force).
	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code != 0 || !strings.Contains(out.String(), "already absent; nothing to destroy") {
		t.Fatalf("expected absent relay destroy to succeed as no-op, code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	// 2. Create relay, simulate concurrent 404 on DELETE -> still cleans up firewalls cleanly!
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}
	st.mu.Lock()
	st.forceRunDelete404 = true
	st.mu.Unlock()

	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql", "--force"}); code != 0 ||
		!strings.Contains(out.String(), "was already absent; deleted VPC vpc-main egress firewalls") {
		t.Fatalf("expected concurrent-404 relay destroy to clean up firewalls, code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if len(st.runServices) != 0 || len(st.firewalls) != 0 {
		t.Fatalf("expected relay & firewalls deleted, services=%d firewalls=%d", len(st.runServices), len(st.firewalls))
	}

	// 3. Re-running destroy right after is an idempotent no-op (with and without --force).
	for _, args := range [][]string{
		{"--config", cfgPath, "relay", "destroy", "my-sql"},
		{"--config", cfgPath, "relay", "destroy", "my-sql", "--force"},
	} {
		app, out, errOut = newTestApp(srv, "", false)
		if code := app.Run(context.Background(), args); code != 0 || !strings.Contains(out.String(), "already absent; nothing to destroy") {
			t.Fatalf("expected idempotent re-run %v to succeed, code=%d stdout=%q stderr=%q", args, code, out.String(), errOut.String())
		}
	}

	// 4. Partial-failure recovery: relay already deleted, orphaned VPC firewalls remain.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", customMirror}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}
	st.mu.Lock()
	delete(st.runServices, "us-west1/gcpg-relay-vpc-main")
	st.mu.Unlock()

	// Non-TTY without --force must refuse before deleting orphaned firewalls.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code == 0 ||
		!strings.Contains(errOut.String(), "orphaned VPC vpc-main egress firewalls") {
		t.Fatalf("expected non-TTY refusal for orphaned firewalls, code=%d stderr=%q", code, errOut.String())
	}
	if len(st.firewalls) == 0 {
		t.Fatal("orphaned firewalls must remain intact after non-TTY refusal")
	}

	// Interactive TTY answering 'n' aborts cleanly.
	app, _, errOut = newTestApp(srv, "n\n", true)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code != 0 || !strings.Contains(errOut.String(), "Aborted.") {
		t.Fatalf("expected clean abort on 'n', code=%d stderr=%q", code, errOut.String())
	}
	if len(st.firewalls) == 0 {
		t.Fatal("orphaned firewalls must remain intact after abort")
	}

	// Interactive TTY answering 'y' cleans up all orphaned firewalls.
	app, out, errOut = newTestApp(srv, "y\n", true)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"}); code != 0 ||
		!strings.Contains(out.String(), "was already absent; deleted orphaned VPC vpc-main egress firewalls") {
		t.Fatalf("expected TTY orphan cleanup to succeed, code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if len(st.firewalls) != 0 {
		t.Fatalf("expected all orphaned firewalls deleted, left=%d", len(st.firewalls))
	}
}

func TestRelayDestroyMultiRegionIdempotentAndPartialRecovery(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	adcPath := writeTestADC(t, tmp, 0o600)

	st := newBaseFakeGCPState()
	st.runRegions = []string{"us-west1", "us-east1"}
	st.sqlInstances["sql-east"] = gcp.CloudSQLInstance{
		Name:            "sql-east",
		Region:          "us-east1",
		State:           "RUNNABLE",
		DatabaseVersion: "POSTGRES_18",
		IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.3.10"}},
		Settings: gcp.CloudSQLSettings{
			DatabaseFlags:   []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
			IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-a/global/networks/vpc-main"},
		},
	}

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	customMirror := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("1", 64)
	for _, pair := range [][2]string{{"west-sql", "proj-a:us-west1:sql-1"}, {"east-sql", "proj-a:us-east1:sql-east"}} {
		app, _, errOut := newTestApp(srv, "", false)
		if code := app.Run(context.Background(), []string{
			"--config", cfgPath, "config", "add", pair[0],
			"--connection-uri", pair[1], "--credentials-path", adcPath,
		}); code != 0 {
			t.Fatalf("config add %s failed: %s", pair[0], errOut.String())
		}
		app, _, errOut = newTestApp(srv, "", false)
		if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", pair[0], "--image", customMirror}); code != 0 {
			t.Fatalf("relay create %s failed: %s", pair[0], errOut.String())
		}
	}

	// Simulate partial destroy failure: us-west1 relay deleted, but AllowIPv4 still retains 10.0.2.10/32.
	st.mu.Lock()
	delete(st.runServices, "us-west1/gcpg-relay-vpc-main")
	st.mu.Unlock()

	// 1. Non-TTY without --force refuses before reconciling stale VPC firewalls.
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "west-sql"}); code == 0 ||
		!strings.Contains(errOut.String(), "reconcile VPC vpc-main egress firewalls") {
		t.Fatalf("expected non-TTY refusal for stale multi-region firewalls, code=%d stderr=%q", code, errOut.String())
	}

	// 2. With --force: reconciles AllowIPv4 down to only us-east1's 10.0.3.10/32.
	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "west-sql", "--force"}); code != 0 ||
		!strings.Contains(out.String(), "reconciled VPC vpc-main egress firewalls (kept endpoints for regions: us-east1)") {
		t.Fatalf("expected absent-relay multi-region firewall reconcile, code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	allowFW := st.firewalls[relay.AllowIPv4FirewallName("vpc-main")]
	if len(allowFW.DestinationRanges) != 1 || allowFW.DestinationRanges[0] != "10.0.3.10/32" {
		t.Fatalf("expected AllowIPv4 pruned to [10.0.3.10/32], got %v", allowFW.DestinationRanges)
	}

	// 3. Re-running destroy without --force on non-TTY is now a clean no-op (firewalls already converged).
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "west-sql"}); code != 0 ||
		!strings.Contains(out.String(), "already converged for remaining regions (us-east1)") {
		t.Fatalf("expected converged multi-region absent-relay no-op, code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestStatusAlloyDBLoginPermissionUserProjectDeniedAndCompute403(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	adcPath := writeTestADC(t, dir, 0o600)

	// 1. AlloyDB missing alloydb.users.login must fail status with roles/alloydb.databaseUser.
	st := newBaseFakeGCPState()
	st.alloyDisabled = false
	st.alloyClusters = map[string]gcp.AlloyDBCluster{
		"projects/proj-a/locations/us-west1/clusters/c1": {
			Name:          "projects/proj-a/locations/us-west1/clusters/c1",
			State:         "READY",
			NetworkConfig: gcp.AlloyDBNetworkConfig{Network: "projects/proj-a/global/networks/vpc-main"},
		},
	}
	st.alloyInstances = map[string]gcp.AlloyDBInstance{
		"projects/proj-a/locations/us-west1/clusters/c1/instances/primary": {
			Name:          "projects/proj-a/locations/us-west1/clusters/c1/instances/primary",
			State:         "READY",
			IPAddress:     "10.0.2.20",
			DatabaseFlags: map[string]string{"alloydb.iam_authentication": "on"},
		},
	}
	// Grant alloydb.client permissions, but intentionally omit alloydb.users.login!
	st.projPerms = []string{
		"alloydb.instances.get", "alloydb.instances.connect", "alloydb.clusters.get",
		"compute.subnetworks.list", "compute.firewalls.get", "compute.networks.getEffectiveFirewalls",
		"serviceusage.services.use",
	}

	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-alloy",
		"--connection-uri", "projects/proj-a/locations/us-west1/clusters/c1/instances/primary",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add alloy failed: %s", errOut.String())
	}

	customImg := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("f", 64)
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-alloy", "--image", customImg}); code != 0 {
		t.Fatalf("relay create alloy failed: %s", errOut.String())
	}

	app, out, _ := newTestApp(srv, "", false)
	code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "my-alloy"})
	if code == 0 || !strings.Contains(out.String(), "alloydb.users.login") || !strings.Contains(out.String(), "roles/alloydb.databaseUser") {
		t.Fatalf("expected missing alloydb.users.login to fail status with roles/alloydb.databaseUser, code=%d out=%s", code, out.String())
	}
	if strings.Contains(out.String(), "roles/alloydb.client") {
		t.Fatalf("should only recommend roles/alloydb.databaseUser when client perms are present, got:\n%s", out.String())
	}

	// 2. USER_PROJECT_DENIED on DB lookup must recommend roles/serviceusage.serviceUsageConsumer (not cloudsql.client).
	st2 := newBaseFakeGCPState()
	st2.sqlUserProjectDenied = true
	srv2 := newFakeGCPServer(t, st2)
	defer srv2.Close()

	cfgPath2 := filepath.Join(dir, "config2.yaml")
	app2, _, _ := newTestApp(srv2, "", false)
	_ = app2.Run(context.Background(), []string{
		"--config", cfgPath2, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
	})
	app2, out2, _ := newTestApp(srv2, "", false)
	code2 := app2.Run(context.Background(), []string{"--config", cfgPath2, "status", "my-sql"})
	if code2 == 0 || !strings.Contains(out2.String(), "roles/serviceusage.serviceUsageConsumer") || strings.Contains(out2.String(), "roles/cloudsql.client") {
		t.Fatalf("expected USER_PROJECT_DENIED to suggest serviceUsageConsumer only, code=%d out=%s", code2, out2.String())
	}

	// 3. Compute 403 on GetFirewall and ListSubnetworks must suggest roles/compute.viewer (NOT gcpg relay create).
	st.mu.Lock()
	st.projPerms = append(st.projPerms, "alloydb.users.login")
	st.firewallGetForbidden = true
	st.subnetListForbidden = true
	st.mu.Unlock()
	app, out, _ = newTestApp(srv, "", false)
	code = app.Run(context.Background(), []string{"--config", cfgPath, "status", "my-alloy"})
	if code == 0 || !strings.Contains(out.String(), "roles/compute.viewer") || strings.Contains(out.String(), "gcpg relay create") {
		t.Fatalf("expected Compute 403 to suggest roles/compute.viewer instead of relay create, code=%d out=%s", code, out.String())
	}
}

func TestCloudRunTrafficPinningAndCLITerminalSanitization(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	adcPath := writeTestADC(t, dir, 0o600)

	st := newBaseFakeGCPState()
	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatal("config add failed")
	}

	img := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("2", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", img}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// Pin traffic to an older revision and inject ANSI/OSC escape sequences into remote service fields.
	st.mu.Lock()
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.Traffic = []gcp.CloudRunTrafficTarget{
		{Type: "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", Revision: "gcpg-relay-vpc-main-00001-old", Percent: 100},
	}
	svc.Template.Containers[0].Env[0].Value = "10.0.2.10:3307,\x1b]52;c;evil\x0710.0.9.9:3307"
	svc.URI = "https://gcpg-relay-vpc-main-abc.a.run.app\x1b[31m"
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	// 1. `gcpg relay list` must strip ANSI escapes from remote URI/fields.
	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "list"}); code != 0 {
		t.Fatalf("relay list failed: %s", errOut.String())
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Fatalf("relay list leaked raw ANSI escape: %q", out.String())
	}

	// 2. `gcpg relay destroy` (non-TTY refused after warning) must strip OSC/ANSI escapes from GCPG_ALLOWED_TARGETS.
	app, _, errOut = newTestApp(srv, "", false)
	_ = app.Run(context.Background(), []string{"--config", cfgPath, "relay", "destroy", "my-sql"})
	if strings.Contains(errOut.String(), "\x1b") || strings.Contains(errOut.String(), "\x07") {
		t.Fatalf("relay destroy warning leaked raw escape sequence: %q", errOut.String())
	}

	// 3. `gcpg status` must flag pinned traffic routing and sanitize remote strings.
	app, out, _ = newTestApp(srv, "", false)
	code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "my-sql"})
	if code == 0 || !strings.Contains(out.String(), "latest revision") {
		t.Fatalf("expected status to fail on pinned traffic revision, code=%d out=%s", code, out.String())
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Fatalf("status leaked raw ANSI escape: %q", out.String())
	}

	// 4. `gcpg relay status` must report traffic_latest=false.
	app, out, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "my-sql"}); code != 0 || !strings.Contains(out.String(), "Traffic Routing:") {
		t.Fatalf("expected relay status to warn about pinned traffic, code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	// 5. `gcpg relay create` must reconcile traffic back to 100% LATEST!
	st.mu.Lock()
	svc = st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.URI = "https://gcpg-relay-vpc-main-abc.a.run.app"
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", img}); code != 0 {
		t.Fatalf("relay create traffic reconcile failed: %s", errOut.String())
	}
	st.mu.Lock()
	reconciled := st.runServices["us-west1/gcpg-relay-vpc-main"]
	mask := st.lastPatchMask
	st.mu.Unlock()
	if !strings.Contains(mask, "traffic") {
		t.Fatalf("expected 'traffic' in PATCH updateMask, got %q", mask)
	}
	if msg := relay.AuditServiceTraffic(reconciled); msg != "" {
		t.Fatalf("reconciled service failed traffic audit: %s", msg)
	}
}

func TestMediumBugsStatusSubnetworkMalformedConfigURIAndNonTTYSIGINT(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	adcPath := writeTestADC(t, dir, 0o600)

	st := newBaseFakeGCPState()
	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatal("config add failed")
	}
	img := "us-west1-docker.pkg.dev/proj-a/gcpg/gcpg-relay@sha256:" + strings.Repeat("3", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", img}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// 1. Empty Subnetwork on single-subnet VPC must FAIL status (no fallback to autoSelectSubnet).
	st.mu.Lock()
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.Template.VPCAccess.NetworkInterfaces[0].Subnetwork = ""
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, out, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "my-sql"}); code == 0 || !strings.Contains(out.String(), "empty subnetwork") {
		t.Fatalf("expected empty subnetwork to fail status, code=%d out=%s", code, out.String())
	}

	// 2. Cross-region Subnetwork with matching short name must FAIL status.
	st.mu.Lock()
	svc = st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.Template.VPCAccess.NetworkInterfaces[0].Subnetwork = "projects/proj-a/regions/us-east1/subnetworks/good-sub"
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()

	app, out, _ = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "my-sql"}); code == 0 || !strings.Contains(out.String(), "us-east1") {
		t.Fatalf("expected cross-region subnetwork to fail status, code=%d out=%s", code, out.String())
	}

	// 3. Malformed raw URI in config remove --if-exists and config update must report URI error, not not-found.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "remove", "--if-exists", "proj-a:us-west1:sql-1:extra"}); code == 0 || strings.Contains(errOut.String(), "not found") {
		t.Fatalf("expected malformed URI parse error on config remove --if-exists, code=%d stderr=%q", code, errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "update", "proj-a:us-west1:sql-1:extra", "--db-name", "app"}); code == 0 || strings.Contains(errOut.String(), "gcpg config add") {
		t.Fatalf("expected malformed URI parse error on config update (not config add hint), code=%d stderr=%q", code, errOut.String())
	}
}

func TestRunChildClientForwardsSIGINTWhenNonTTY(t *testing.T) {
	// Not t.Parallel(): sends SIGINT to the current test process.
	dir := t.TempDir()
	readyFile := filepath.Join(dir, "ready")
	script := filepath.Join(dir, "wait-sigint.sh")
	scriptSrc := "#!/bin/sh\ntrap 'exit 77' INT\ntouch " + readyFile + "\nwhile true; do sleep 1; done\n"
	if err := os.WriteFile(script, []byte(scriptSrc), 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		code, _ := runChildClient(context.Background(), script, nil, os.Environ(), strings.NewReader(""), io.Discard, io.Discard, false)
		done <- code
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	select {
	case code := <-done:
		if code != 77 && code != 130 {
			t.Fatalf("expected non-TTY child to receive forwarded SIGINT (exit 77 or 130), got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("non-TTY runChildClient swallowed SIGINT and hung")
	}
}

func TestUXFixesConnectProxyRelayStatusAndIsTTY(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	adcPath := writeTestADC(t, dir, 0o600)

	st := newBaseFakeGCPState()
	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	// Configure two targets sharing the same URI differing only by default_db_name,
	// plus one read-only target with pg_options.
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "app-a",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--db-name", "app_a",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add app-a failed: %s", errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "app-b",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--db-name", "app_b",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add app-b failed: %s", errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "sql-ro",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
		"--pg-options", "default_transaction_read_only=on",
	}); code != 0 {
		t.Fatalf("config add sql-ro failed: %s", errOut.String())
	}

	// Deploy official pinned relay image for tests below.
	officialImg := relay.OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "sql-ro", "--image", officialImg,
	}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// UX #3a: shared-URI entries differing only by default_db_name get distinct deterministic proxy ports.
	app, out, _ := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "config", "list", "--json"}); code != 0 {
		t.Fatal("config list --json failed")
	}
	var listed []listItemJSON
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil {
		t.Fatalf("unmarshal config list: %v", err)
	}
	ports := make(map[string]int, len(listed))
	for _, it := range listed {
		ports[it.Name] = it.ProxyPort
	}
	wantA := tunnel.DefaultProxyPort("proj-a:us-west1:sql-1", "app_a", adcPath, "")
	wantB := tunnel.DefaultProxyPort("proj-a:us-west1:sql-1", "app_b", adcPath, "")
	if ports["app-a"] != wantA || ports["app-b"] != wantB || wantA == wantB {
		t.Fatalf("expected distinct ports for app-a (%d vs want %d) and app-b (%d vs want %d)", ports["app-a"], wantA, ports["app-b"], wantB)
	}

	// UX #3b: `proxy` binds loopback port BEFORE hitting GCP APIs (fails fast on busy/invalid port).
	busyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close() //nolint:errcheck // test cleanup
	busyPort := busyLn.Addr().(*net.TCPAddr).Port

	var apiHits atomic.Int32
	countingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apiHits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer countingSrv.Close()

	app, _, errOut = newTestApp(countingSrv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "proxy", "app-a", "--port", strconv.Itoa(busyPort),
	}); code == 0 || !strings.Contains(errOut.String(), "port may be in use") {
		t.Fatalf("expected busy port error, code=%d stderr=%q", code, errOut.String())
	}
	app, _, errOut = newTestApp(countingSrv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "proxy", "app-a", "--port", "70000",
	}); code == 0 || !strings.Contains(errOut.String(), "invalid local port") {
		t.Fatalf("expected invalid local port error, code=%d stderr=%q", code, errOut.String())
	}
	if hits := apiHits.Load(); hits != 0 {
		t.Fatalf("proxy hit GCP API %d times despite invalid/busy local port, want 0", hits)
	}

	// UX #1: `--pg-options=""` clears configured pg_options in both `proxy` and `connect`.
	pr, pw := io.Pipe()
	proxyCtx, cancelProxy := context.WithCancel(context.Background())
	defer cancelProxy()
	startupCh := make(chan []byte, 2)
	captureDialer := func(_ context.Context, _ *auth.Credentials, _ relay.DiscoveredTarget, _ gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
		return tunnel.NewCustomConnectorDialer(func(_ context.Context) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close() //nolint:errcheck // net.Pipe cleanup
				var hdr [8]byte
				if _, err := io.ReadFull(c2, hdr[:]); err != nil {
					return
				}
				n := int(hdr[2])<<8 | int(hdr[3])
				full := make([]byte, n)
				copy(full[:8], hdr[:])
				if n > 8 {
					if _, err := io.ReadFull(c2, full[8:]); err != nil {
						return
					}
				}
				startupCh <- full
				_, _ = c2.Write([]byte("OK\n"))
			}()
			return c1, nil
		}, nil), nil
	}

	proxyApp, _, proxyErrOut := newTestApp(srv, "", false)
	proxyApp.Stdout = pw
	proxyApp.ConnectorDialer = captureDialer
	proxyDone := make(chan int, 1)
	go func() {
		defer pw.Close() //nolint:errcheck // io.Pipe cleanup
		proxyDone <- proxyApp.Run(proxyCtx, []string{"--config", cfgPath, "proxy", "sql-ro", "--pg-options=", "--port", "0"})
	}()
	reader := bufio.NewReader(pr)
	var banner strings.Builder
	var boundProxyPort int
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("reading proxy banner failed (stderr=%q): %v", proxyErrOut.String(), err)
		}
		banner.WriteString(line)
		if strings.HasPrefix(line, "Listening on 127.0.0.1:") {
			pStr := strings.TrimSpace(strings.TrimPrefix(line, "Listening on 127.0.0.1:"))
			boundProxyPort, _ = strconv.Atoi(pStr)
		}
		if strings.Contains(line, "sslmode:") {
			break
		}
	}
	if strings.Contains(banner.String(), "pg_options:") {
		t.Fatalf("proxy --pg-options=\"\" should omit pg_options banner line, got:\n%s", banner.String())
	}
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(boundProxyPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	_, _ = conn.Write(buildTestPGStartup("dev@example.com", "postgres"))
	_, _ = io.ReadAll(conn)
	_ = conn.Close()
	cancelProxy()
	<-proxyDone
	gotProxyStartup := <-startupCh
	if bytes.Contains(gotProxyStartup, []byte("default_transaction_read_only")) {
		t.Fatalf("proxy --pg-options=\"\" did not clear configured pg_options: %q", gotProxyStartup)
	}

	// Verify `connect --pg-options=""` also clears configured pg_options using
	// a pure-Go helper subprocess (no external python3/psql dependency).
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	connApp, _, connErrOut := newTestApp(srv, "", false)
	connApp.ConnectorDialer = captureDialer
	if code := connApp.Run(context.Background(), []string{
		"--config", cfgPath, "connect", "sql-ro", "--pg-options=", "--",
		"/bin/sh", "-c", `GCPG_HELPER_PG_PROBE=1 exec "$1" -test.run=^TestHelperPGProbe$`, "_", testExe,
	}); code != 0 {
		t.Fatalf("connect --pg-options=\"\" failed: code=%d stderr=%q", code, connErrOut.String())
	}
	gotConnectStartup := <-startupCh
	if bytes.Contains(gotConnectStartup, []byte("default_transaction_read_only")) {
		t.Fatalf("connect --pg-options=\"\" did not clear configured pg_options: %q", gotConnectStartup)
	}

	// UX #2: unknown space-separated flags in `connect` report unknown flag (not `--` error),
	// while bare trailing client commands still recommend `--`.
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"connect", "sql-ro", "--port", "5432"}); code != 2 || !strings.Contains(errOut.String(), "unknown flag --port") || strings.Contains(errOut.String(), "use '--'") {
		t.Fatalf("expected unknown flag --port error, code=%d stderr=%q", code, errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"connect", "sql-ro", "--dbname", "app"}); code != 2 || !strings.Contains(errOut.String(), "unknown flag --dbname") {
		t.Fatalf("expected unknown flag --dbname error, code=%d stderr=%q", code, errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"connect", "sql-ro", "psql", "-c", "SELECT 1"}); code != 2 || !strings.Contains(errOut.String(), "use '--'") {
		t.Fatalf("expected `--` hint for bare trailing psql command, code=%d stderr=%q", code, errOut.String())
	}

	// UX #5: dev builds show clear non-warning note in `relay status` and JSON exposes image_pinned/image_custom_mirror.
	devApp, devOut, devErr := newTestApp(srv, "", false)
	devApp.OfficialPinnedImage = relay.DefaultPinnedImage
	if code := devApp.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "sql-ro"}); code != 0 {
		t.Fatalf("relay status (dev build) failed: code=%d stderr=%q", code, devErr.String())
	}
	if !strings.Contains(devOut.String(), "pinned official image (dev build; latest digest unknown)") || strings.Contains(devOut.String(), "outdated official image") {
		t.Fatalf("unexpected dev-build relay status output:\n%s", devOut.String())
	}
	devApp, devOut, _ = newTestApp(srv, "", false)
	devApp.OfficialPinnedImage = relay.DefaultPinnedImage
	if code := devApp.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "sql-ro", "--json"}); code != 0 {
		t.Fatal("relay status --json failed")
	}
	var rsJSON relayStatusJSON
	if err := json.Unmarshal(devOut.Bytes(), &rsJSON); err != nil {
		t.Fatalf("unmarshal relay status JSON: %v", err)
	}
	if !rsJSON.ImagePinned || rsJSON.ImageUpToDate || rsJSON.ImageCustomMirror {
		t.Fatalf("unexpected relay status JSON image flags: pinned=%v upToDate=%v mirror=%v", rsJSON.ImagePinned, rsJSON.ImageUpToDate, rsJSON.ImageCustomMirror)
	}

	relApp, relOut, _ := newTestApp(srv, "", false)
	relApp.OfficialPinnedImage = relay.OfficialImageRepo + "@sha256:" + strings.Repeat("b", 64)
	if code := relApp.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "sql-ro"}); code != 0 {
		t.Fatal("relay status (release build) failed")
	}
	if !strings.Contains(relOut.String(), "outdated official image") {
		t.Fatalf("expected release-build outdated official image warning, got:\n%s", relOut.String())
	}

	// UX #7: `gcpg status` deduplicates identical fix commands across targets.
	var statusBuf bytes.Buffer
	statusApp := &App{Stdout: &statusBuf, Stderr: io.Discard}
	statusResults := []statusResultJSON{
		{
			Name: "db-1", Type: "cloudsql", Ready: false,
			Checks: []statusCheckJSON{
				{Name: "credentials", OK: false, Detail: "missing", FixCommands: []string{"gcloud auth application-default login"}},
				{Name: "iam", OK: false, Detail: "missing", FixCommands: []string{"gcloud projects add-iam-policy-binding proj-a --role=roles/cloudsql.client"}},
			},
		},
		{
			Name: "db-2", Type: "cloudsql", Ready: false,
			Checks: []statusCheckJSON{
				{Name: "credentials", OK: false, Detail: "missing", FixCommands: []string{"gcloud auth application-default login"}},
				{Name: "iam", OK: false, Detail: "missing", FixCommands: []string{"gcloud projects add-iam-policy-binding proj-a --role=roles/cloudsql.client"}},
			},
		},
		{
			Name: "db-3", Type: "alloydb", Ready: false,
			Checks: []statusCheckJSON{
				{Name: "credentials", OK: false, Detail: "missing", FixCommands: []string{"gcloud auth application-default login"}},
				{Name: "relay", OK: false, Detail: "missing", FixCommands: []string{"gcpg relay create db-3"}},
			},
		},
	}
	if err := renderStatusHuman(statusApp, statusResults); err != nil {
		t.Fatalf("renderStatusHuman failed: %v", err)
	}
	gotStatus := statusBuf.String()
	if strings.Count(gotStatus, "gcloud auth application-default login") != 1 || !strings.Contains(gotStatus, "[all/credentials] gcloud auth application-default login") {
		t.Fatalf("expected deduplicated [all/credentials] fix command, got:\n%s", gotStatus)
	}
	if strings.Count(gotStatus, "roles/cloudsql.client") != 1 || !strings.Contains(gotStatus, "[db-1, db-2/iam] gcloud projects add-iam-policy-binding proj-a --role=roles/cloudsql.client") {
		t.Fatalf("expected deduplicated [db-1, db-2/iam] fix command, got:\n%s", gotStatus)
	}
	if !strings.Contains(gotStatus, "[db-3/relay] gcpg relay create db-3") {
		t.Fatalf("expected [db-3/relay] fix command, got:\n%s", gotStatus)
	}

	// UX #8: App.IsTTY inspects App.Stdin rather than process-global os.Stdin.
	defApp := DefaultApp("v1", "abc")
	defApp.Stdin = strings.NewReader("y\n")
	if defApp.IsTTY() {
		t.Fatal("DefaultApp.IsTTY() must return false when Stdin is overridden to a non-TTY reader")
	}
	litApp := &App{Stdin: strings.NewReader("y\n")}
	litApp.ensureDefaults()
	if litApp.IsTTY() {
		t.Fatal("App.ensureDefaults().IsTTY() must return false for non-TTY Stdin")
	}
}

func TestCredentialFixCommandsRespectsEnvVar(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/nonexistent/sa.json")
	if cmds := credentialFixCommands(nil, ""); len(cmds) != 0 {
		t.Fatalf("expected no ADC login hint when GOOGLE_APPLICATION_CREDENTIALS is set, got %v", cmds)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	if cmds := credentialFixCommands(nil, ""); len(cmds) != 1 || cmds[0] != "gcloud auth application-default login" {
		t.Fatalf("expected ADC login hint when no custom path or env var is set, got %v", cmds)
	}
}

func TestHelperPGProbe(t *testing.T) {
	if os.Getenv("GCPG_HELPER_PG_PROBE") != "1" {
		return
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort(os.Getenv("PGHOST"), os.Getenv("PGPORT")), 2*time.Second)
	if err != nil {
		t.Fatalf("dial PGHOST:PGPORT failed: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test cleanup
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(buildTestPGStartup(os.Getenv("PGUSER"), os.Getenv("PGDATABASE"))); err != nil {
		t.Fatalf("write StartupMessage failed: %v", err)
	}
	_, _ = io.ReadAll(conn)
}

func TestOperationalCLIOrphanedRelayShadowingAndVPCFlags(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	adcPath := writeTestADC(t, dir, 0o600)

	st := newBaseFakeGCPState()
	// Add a higher-priority shadowing egress rule on vpc-main so `relay create` warns.
	st.effectiveFW.Firewalls = []gcp.Firewall{
		{
			Name:       "allow-all-egress-prio-50",
			Network:    "projects/proj-a/global/networks/vpc-main",
			Direction:  "EGRESS",
			Priority:   50,
			TargetTags: []string{"gcpg-relay-vpc-main"},
			Allowed:    []gcp.FirewallRule{{IPProtocol: "all"}},
		},
	}
	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add failed: %s", errOut.String())
	}

	// 1. `relay create` emits non-fatal shadowing warning on stderr.
	img := relay.OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", img}); code != 0 {
		t.Fatalf("relay create failed: code=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "allow-all-egress-prio-50") {
		t.Fatalf("expected relay create stderr shadowing warning, got %q", errOut.String())
	}

	// 2. Delete the DB instance in GCP (simulating orphaned relay after DB deletion).
	st.mu.Lock()
	delete(st.sqlInstances, "sql-1")
	st.effectiveFW.Firewalls = nil
	st.mu.Unlock()

	// DB-target lookup now 404s, while explicit --project/--region/--vpc succeeds!
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "status", "my-sql"}); code == 0 {
		t.Fatal("expected relay status <deleted-db> to fail")
	}

	app, out, errOut := newTestApp(srv, "", false)
	app.AuthOptions.DefaultADCPath = adcPath
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "status",
		"--project", "proj-a", "--region", "us-west1", "--vpc", "vpc-main", "--json",
	}); code != 0 {
		t.Fatalf("orphaned relay status --json failed: code=%d stderr=%q", code, errOut.String())
	}
	var rs relayStatusJSON
	if err := json.Unmarshal(out.Bytes(), &rs); err != nil {
		t.Fatalf("unmarshal orphaned relay status JSON: %v", err)
	}
	if rs.Service != "gcpg-relay-vpc-main" || rs.VPC != "vpc-main" || rs.Status != "READY" {
		t.Fatalf("unexpected orphaned relay status JSON: %+v", rs)
	}

	// 3. Invalid selector combinations on relay status / destroy fail clearly.
	for _, badArgs := range [][]string{
		{"--config", cfgPath, "relay", "status"},
		{"--config", cfgPath, "relay", "status", "my-sql", "--vpc", "vpc-main"},
		{"--config", cfgPath, "relay", "status", "--project", "proj-a"},
		{"--config", cfgPath, "relay", "destroy"},
		{"--config", cfgPath, "relay", "destroy", "my-sql", "--project", "proj-a", "--region", "us-west1", "--vpc", "vpc-main"},
		{"--config", cfgPath, "relay", "destroy", "--project", "proj-a", "--region", "us-west1"},
	} {
		app, _, errOut = newTestApp(srv, "", false)
		if code := app.Run(context.Background(), badArgs); code == 0 {
			t.Fatalf("expected selector error for %v, got code 0", badArgs)
		}
	}

	// 4. Orphaned `relay destroy --project --region --vpc --force` removes service & firewalls,
	//    and re-running is an idempotent no-op.
	app, out, errOut = newTestApp(srv, "", false)
	app.AuthOptions.DefaultADCPath = adcPath
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "destroy",
		"--project", "proj-a", "--region", "us-west1", "--vpc", "vpc-main", "--force",
	}); code != 0 {
		t.Fatalf("orphaned relay destroy failed: code=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Destroyed Cloud Run relay gcpg-relay-vpc-main") {
		t.Fatalf("unexpected orphaned relay destroy stdout: %q", out.String())
	}
	st.mu.Lock()
	remServices := len(st.runServices)
	remFirewalls := len(st.firewalls)
	st.mu.Unlock()
	if remServices != 0 || remFirewalls != 0 {
		t.Fatalf("expected 0 services and 0 firewalls after orphaned destroy, got services=%d firewalls=%d", remServices, remFirewalls)
	}

	app, out, errOut = newTestApp(srv, "", false)
	app.AuthOptions.DefaultADCPath = adcPath
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "destroy",
		"--project", "proj-a", "--region", "us-west1", "--vpc", "vpc-main", "--force",
	}); code != 0 || !strings.Contains(out.String(), "already absent; nothing to destroy") {
		t.Fatalf("expected idempotent no-op on second orphaned destroy, code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 5. `relay create <psc-db> --vpc <vpc>` disambiguates multi-VPC PSC targets.
	st.mu.Lock()
	st.sqlInstances["sql-multi-psc"] = gcp.CloudSQLInstance{
		Name:                     "sql-multi-psc",
		Region:                   "us-west1",
		State:                    "RUNNABLE",
		DatabaseVersion:          "POSTGRES_18",
		PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sa-multi",
	}
	st.forwardingRules = append(st.forwardingRules,
		gcp.ForwardingRule{
			Name:                "fr-multi-a",
			Network:             "projects/proj-a/global/networks/vpc-main",
			Target:              "projects/prod/regions/us-west1/serviceAttachments/sa-multi",
			IPAddress:           "10.0.1.30",
			PSCConnectionStatus: "ACCEPTED",
		},
		gcp.ForwardingRule{
			Name:                "fr-multi-b",
			Network:             "projects/proj-a/global/networks/vpc-alt",
			Target:              "projects/prod/regions/us-west1/serviceAttachments/sa-multi",
			IPAddress:           "10.0.2.30",
			PSCConnectionStatus: "ACCEPTED",
		},
	)
	st.subnets = append(st.subnets, gcp.Subnetwork{
		Name:        "alt-sub",
		Network:     "projects/proj-a/global/networks/vpc-alt",
		IPCidrRange: "10.0.2.0/24",
		StackType:   "IPV4_ONLY",
	})
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	app.AuthOptions.DefaultADCPath = adcPath
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "proj-a:us-west1:sql-multi-psc", "--image", img,
	}); code == 0 || !strings.Contains(errOut.String(), "--vpc=") {
		t.Fatalf("expected multi-VPC PSC error without --vpc, code=%d stderr=%q", code, errOut.String())
	}

	app, out, errOut = newTestApp(srv, "", false)
	app.AuthOptions.DefaultADCPath = adcPath
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "relay", "create", "proj-a:us-west1:sql-multi-psc", "--vpc", "vpc-alt", "--image", img,
	}); code != 0 {
		t.Fatalf("expected relay create --vpc vpc-alt to succeed, code=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "gcpg-relay-vpc-alt") {
		t.Fatalf("expected relay in vpc-alt, got stdout:\n%s", out.String())
	}
}

func TestPerformanceStatusAndRelayListDeduplicateCalls(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	adcPath := writeTestADC(t, dir, 0o600)

	st := newBaseFakeGCPState()
	st.sqlInstances["sql-2"] = gcp.CloudSQLInstance{
		Name:            "sql-2",
		Region:          "us-west1",
		State:           "RUNNABLE",
		DatabaseVersion: "POSTGRES_18",
		IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.2.11"}},
		Settings: gcp.CloudSQLSettings{
			DatabaseFlags:   []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
			IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-a/global/networks/vpc-main"},
		},
	}
	st.sqlInstances["sql-3"] = gcp.CloudSQLInstance{
		Name:            "sql-3",
		Region:          "us-west1",
		State:           "RUNNABLE",
		DatabaseVersion: "POSTGRES_18",
		IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.2.12"}},
		Settings: gcp.CloudSQLSettings{
			DatabaseFlags:   []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
			IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-a/global/networks/vpc-main"},
		},
	}
	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	for _, name := range []string{"sql-1", "sql-2", "sql-3"} {
		app, _, errOut := newTestApp(srv, "", false)
		if code := app.Run(context.Background(), []string{
			"--config", cfgPath, "config", "add", "db-" + name,
			"--connection-uri", "proj-a:us-west1:" + name,
			"--credentials-path", adcPath,
		}); code != 0 {
			t.Fatalf("config add %s failed: %s", name, errOut.String())
		}
	}

	img := relay.OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)
	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "db-sql-1", "--image", img}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// Reset counters and run `gcpg status` across all 3 targets sharing the same VPC & ADC.
	st.mu.Lock()
	st.tokenHits = 0
	st.userinfoHits = 0
	st.runServiceGetHits = 0
	st.runPermHits = 0
	st.subnetListHits = 0
	st.mu.Unlock()

	app, out, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "status", "--json"}); code != 0 {
		t.Fatalf("status --json across 3 targets failed: code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	st.mu.Lock()
	tokHits, uiHits, runGetHits, runPermHits, subHits := st.tokenHits, st.userinfoHits, st.runServiceGetHits, st.runPermHits, st.subnetListHits
	st.mu.Unlock()
	if tokHits != 1 || uiHits != 1 || runGetHits != 1 || runPermHits != 1 || subHits != 1 {
		t.Fatalf("expected deduplicated status calls (1 each across 3 shared-VPC targets), got token=%d userinfo=%d runGet=%d runPerm=%d subnets=%d",
			tokHits, uiHits, runGetHits, runPermHits, subHits)
	}

	// Add a 4th DB in a second region sharing the SAME ADC and verify `relay list`
	// shares credentials (1 /token hit instead of 2).
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "db-east",
		"--connection-uri", "proj-a:us-east1:sql-east",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add db-east failed: %s", errOut.String())
	}
	st.mu.Lock()
	st.tokenHits = 0
	st.mu.Unlock()

	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "list", "--json"}); code != 0 {
		t.Fatalf("relay list --json failed: code=%d stderr=%q", code, errOut.String())
	}
	st.mu.Lock()
	listTokHits := st.tokenHits
	st.mu.Unlock()
	if listTokHits != 1 {
		t.Fatalf("expected relay list across 2 regions with same creds to hit /token once, got %d", listTokHits)
	}
}

func TestConsistencyProxyPortCanonicalCredsAndConnectPreflight(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	adcPath := writeTestADC(t, dir, 0o600)

	// 1. Canonical credentials_path yields identical deterministic proxy_port for ~/sa.json and <home>/sa.json.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("os.UserHomeDir: %v", err)
	}
	cfgTilde := filepath.Join(dir, "tilde.yaml")
	cfgAbs := filepath.Join(dir, "abs.yaml")
	st := newBaseFakeGCPState()
	srv := newFakeGCPServer(t, st)
	defer srv.Close()

	app, _, errOut := newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgTilde, "config", "add", "db-1",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", "~/gcpg-port-test.json",
	}); code != 0 {
		t.Fatalf("config add tilde failed: %s", errOut.String())
	}
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgAbs, "config", "add", "db-1",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", filepath.Join(home, "gcpg-port-test.json"),
	}); code != 0 {
		t.Fatalf("config add abs failed: %s", errOut.String())
	}
	listPort := func(path string) int {
		a, o, e := newTestApp(srv, "", false)
		if code := a.Run(context.Background(), []string{"--config", path, "config", "list", "--json"}); code != 0 {
			t.Fatalf("config list failed: %s", e.String())
		}
		var items []listItemJSON
		if err := json.Unmarshal(o.Bytes(), &items); err != nil {
			t.Fatalf("unmarshal list: %v", err)
		}
		return items[0].ProxyPort
	}
	if pTilde, pAbs := listPort(cfgTilde), listPort(cfgAbs); pTilde != pAbs {
		t.Fatalf("expected identical proxy_port for ~/ and expanded home path: %d != %d", pTilde, pAbs)
	}

	// 2. Connect preflight checks: empty PrivateIPs, relay NOT_READY, and invalid relay URI fail fast.
	cfgPath := filepath.Join(dir, "connect.yaml")
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{
		"--config", cfgPath, "config", "add", "my-sql",
		"--connection-uri", "proj-a:us-west1:sql-1",
		"--credentials-path", adcPath,
	}); code != 0 {
		t.Fatalf("config add my-sql failed: %s", errOut.String())
	}
	img := relay.OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "relay", "create", "my-sql", "--image", img}); code != 0 {
		t.Fatalf("relay create failed: %s", errOut.String())
	}

	// 2a. Relay NOT_READY fails fast before opening tunnel.
	st.mu.Lock()
	svc := st.runServices["us-west1/gcpg-relay-vpc-main"]
	svc.TerminalCondition = &gcp.CloudRunCondition{Type: "Ready", State: "CONDITION_FAILED", Message: "revision crashed"}
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 || !strings.Contains(errOut.String(), "is not ready") || !strings.Contains(errOut.String(), "revision crashed") {
		t.Fatalf("expected NOT_READY relay failure, code=%d stderr=%q", code, errOut.String())
	}

	// 2b. Invalid relay URI fails fast before opening tunnel.
	st.mu.Lock()
	svc.TerminalCondition = &gcp.CloudRunCondition{Type: "Ready", State: "CONDITION_SUCCEEDED"}
	svc.URI = "http://not-run-app.example.com"
	st.runServices["us-west1/gcpg-relay-vpc-main"] = svc
	st.mu.Unlock()
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 || !strings.Contains(errOut.String(), "invalid service URI") {
		t.Fatalf("expected invalid relay URI failure, code=%d stderr=%q", code, errOut.String())
	}

	// 2c. Empty discovered PrivateIPs fails fast with actionable message.
	st.mu.Lock()
	sqlInst := st.sqlInstances["sql-1"]
	sqlInst.IPAddresses = nil
	st.sqlInstances["sql-1"] = sqlInst
	st.mu.Unlock()
	app, _, errOut = newTestApp(srv, "", false)
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "connect", "my-sql", "--", "/bin/sh", "-c", "exit 0"}); code == 0 || !strings.Contains(errOut.String(), "no discovered private or PSC endpoint IP") {
		t.Fatalf("expected empty PrivateIPs preflight failure, code=%d stderr=%q", code, errOut.String())
	}
}
