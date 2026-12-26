package relay

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/relayserver"
	"github.com/ryboe/gcpg/internal/shellquote"
	"github.com/ryboe/gcpg/internal/uri"
)

// ConnectivityMode is either "psa" or "psc".
type ConnectivityMode string

const (
	ModePSA ConnectivityMode = "psa"
	ModePSC ConnectivityMode = "psc"
)

// ErrPSCForwardingRuleDiscovery wraps errors returned when querying Compute
// forwarding rules during PSC target discovery.
var ErrPSCForwardingRuleDiscovery = errors.New("list PSC forwarding rules")

// DiscoveredTarget contains full network, IAM flag, and endpoint metadata for a
// Cloud SQL or AlloyDB PostgreSQL target.
type DiscoveredTarget struct {
	Target            uri.Target
	ProjectNumber     string
	Connectivity      ConnectivityMode
	VPC               string
	State             string
	IAMAuthEnabled    bool
	PrivateIPs        []string // Private IP (PSA) or consumer PSC forwarding-rule IP(s).
	PSCDNSNames       []string // Canonical lowercased DNS names without trailing dot.
	UniquePSCEndpoint string   // Non-empty when exactly 1 PSC forwarding rule exists in VPC.
	UsesInternalIPv6  bool

	// Raw flag slices/maps preserved for safe remediation generation.
	CloudSQLFlags []gcp.CloudSQLDatabaseFlag
	AlloyDBFlags  map[string]string
}

// EndpointSet holds sorted relay allowlist entries (<host>:<port>) and narrowed
// firewall /32 & /128 destinations.
type EndpointSet struct {
	AllowedTargets []string
	IPv4CIDRs      []string
	IPv6CIDRs      []string
	InstanceNames  []string
}

// DiscoverOptions customizes database target discovery.
type DiscoverOptions struct {
	// PreferredVPC selects a specific consumer VPC when a PSC database has
	// ACCEPTED forwarding rules in multiple VPCs and no unique relay exists yet.
	PreferredVPC string
}

// DiscoverTarget resolves connectivity mode (PSA/PSC), VPC, endpoint IPs,
// PSC DNS names, health state, and IAM flag status for target.
func DiscoverTarget(ctx context.Context, client *gcp.Client, target uri.Target) (DiscoveredTarget, error) {
	return DiscoverTargetWithOptions(ctx, client, target, DiscoverOptions{})
}

// DiscoverTargetWithOptions resolves database target metadata with optional
// consumer VPC disambiguation for multi-VPC PSC deployments.
func DiscoverTargetWithOptions(ctx context.Context, client *gcp.Client, target uri.Target, opts DiscoverOptions) (DiscoveredTarget, error) {
	projNum := ResolveProjectNumberBestEffort(ctx, client, target.Project)
	if target.Type == uri.TypeCloudSQL {
		return discoverCloudSQLTarget(ctx, client, target, projNum, opts.PreferredVPC)
	}
	return discoverAlloyDBTarget(ctx, client, target, projNum, opts.PreferredVPC)
}

// ResolveProjectNumberBestEffort fetches the numeric project ID for projectID,
// returning "" if the caller lacks resourcemanager.projects.get or the API fails.
func ResolveProjectNumberBestEffort(ctx context.Context, client *gcp.Client, projectID string) string {
	proj, err := client.GetProject(ctx, projectID)
	if err != nil {
		return ""
	}
	return proj.Number()
}

func discoverCloudSQLTarget(ctx context.Context, client *gcp.Client, target uri.Target, projNum, preferredVPC string) (DiscoveredTarget, error) {
	inst, err := client.GetCloudSQLInstance(ctx, target.Project, target.Instance)
	if err != nil {
		return DiscoveredTarget{}, err
	}
	if inst.Region != "" && inst.Region != target.Region {
		return DiscoveredTarget{}, fmt.Errorf(
			"target Cloud SQL instance %q is in region %q, not %q (use connection URI %s:%s:%s)",
			target.Instance, inst.Region, target.Region, target.Project, inst.Region, target.Instance,
		)
	}
	if !strings.HasPrefix(inst.DatabaseVersion, "POSTGRES_") {
		return DiscoveredTarget{}, fmt.Errorf("target Cloud SQL instance %q runs %q: gcpg supports PostgreSQL only", target.Instance, inst.DatabaseVersion)
	}

	out := DiscoveredTarget{
		Target:         target,
		ProjectNumber:  projNum,
		State:          inst.State,
		IAMAuthEnabled: hasCloudSQLIAMFlag(inst.Settings.DatabaseFlags),
		CloudSQLFlags:  inst.Settings.DatabaseFlags,
	}

	if privNet := inst.Settings.IPConfiguration.PrivateNetwork; privNet != "" {
		vpc, err := ParseVPCFromSelfLink(privNet, target.Project, projNum)
		if err == nil {
			out.Connectivity = ModePSA
			out.VPC = vpc
			out.PrivateIPs = extractCloudSQLPrivateIPs(inst.IPAddresses)
			out.UsesInternalIPv6 = anyIPv6(out.PrivateIPs)
			return out, nil
		}
		// If PSA targets another project (e.g. Shared VPC) while PSC is also enabled,
		// fall back to discovering a local-project consumer PSC forwarding rule.
		if inst.PSCServiceAttachmentLink != "" {
			pscOut, pscErr := populatePSCTarget(ctx, client, out, inst.PSCServiceAttachmentLink, collectCloudSQLPSCDNS(inst), preferredVPC)
			if pscErr == nil {
				return pscOut, nil
			}
			return DiscoveredTarget{}, fmt.Errorf("%v; PSC fallback also failed: %w", err, pscErr)
		}
		return DiscoveredTarget{}, err
	}

	if inst.PSCServiceAttachmentLink != "" {
		dnsNames := collectCloudSQLPSCDNS(inst)
		return populatePSCTarget(ctx, client, out, inst.PSCServiceAttachmentLink, dnsNames, preferredVPC)
	}
	return DiscoveredTarget{}, fmt.Errorf("target Cloud SQL instance %q has neither private IP (PSA) nor Private Service Connect configured (public IP is unsupported)", target.Instance)
}

func discoverAlloyDBTarget(ctx context.Context, client *gcp.Client, target uri.Target, projNum, preferredVPC string) (DiscoveredTarget, error) {
	cluster, err := client.GetAlloyDBCluster(ctx, target.Project, target.Region, target.Cluster)
	if err != nil {
		return DiscoveredTarget{}, err
	}
	inst, err := client.GetAlloyDBInstance(ctx, target.Project, target.Region, target.Cluster, target.Instance)
	if err != nil {
		return DiscoveredTarget{}, err
	}

	out := DiscoveredTarget{
		Target:         target,
		ProjectNumber:  projNum,
		State:          inst.State,
		IAMAuthEnabled: strings.EqualFold(inst.DatabaseFlags["alloydb.iam_authentication"], "on"),
		AlloyDBFlags:   inst.DatabaseFlags,
	}

	if privNet := alloyDBClusterNetwork(cluster); privNet != "" {
		vpc, err := ParseVPCFromSelfLink(privNet, target.Project, projNum)
		if err == nil {
			out.Connectivity = ModePSA
			out.VPC = vpc
			if inst.IPAddress != "" {
				out.PrivateIPs = []string{canonicalIP(inst.IPAddress)}
			}
			out.UsesInternalIPv6 = anyIPv6(out.PrivateIPs)
			return out, nil
		}
		// If PSA targets another project (e.g. Shared VPC) while PSC is also enabled,
		// fall back to discovering a local-project consumer PSC forwarding rule.
		if inst.PSCInstanceConfig.ServiceAttachmentLink != "" {
			pscOut, pscErr := populatePSCTarget(ctx, client, out, inst.PSCInstanceConfig.ServiceAttachmentLink, collectAlloyDBPSCDNS(inst), preferredVPC)
			if pscErr == nil {
				return pscOut, nil
			}
			return DiscoveredTarget{}, fmt.Errorf("%v; PSC fallback also failed: %w", err, pscErr)
		}
		return DiscoveredTarget{}, err
	}

	if inst.PSCInstanceConfig.ServiceAttachmentLink != "" {
		dnsNames := collectAlloyDBPSCDNS(inst)
		return populatePSCTarget(ctx, client, out, inst.PSCInstanceConfig.ServiceAttachmentLink, dnsNames, preferredVPC)
	}
	return DiscoveredTarget{}, fmt.Errorf("AlloyDB instance %q has neither private VPC network (PSA) nor Private Service Connect configured", target.String())
}

func populatePSCTarget(ctx context.Context, client *gcp.Client, out DiscoveredTarget, serviceAttachmentLink string, dnsNames []string, preferredVPC string) (DiscoveredTarget, error) {
	rules, err := client.ListForwardingRules(ctx, out.Target.Project, out.Target.Region)
	if err != nil {
		return DiscoveredTarget{}, fmt.Errorf("%w in %s/%s: %w", ErrPSCForwardingRuleDiscovery, out.Target.Project, out.Target.Region, err)
	}
	wantTarget := NormalizeComputeResourcePath(serviceAttachmentLink)
	byVPC := make(map[string][]gcp.ForwardingRule)
	var inactiveRules []string
	for _, r := range rules {
		if NormalizeComputeResourcePath(r.Target) != wantTarget {
			continue
		}
		vpc, err := ParseVPCFromSelfLink(r.Network, out.Target.Project, out.ProjectNumber)
		if err != nil {
			continue
		}
		if !isActivePSCForwardingRule(r) {
			inactiveRules = append(inactiveRules, fmt.Sprintf("%s (%s)", shellquote.Sanitize(r.Name), shellquote.Sanitize(r.PSCConnectionStatus)))
			continue
		}
		byVPC[vpc] = append(byVPC[vpc], r)
	}
	if len(byVPC) == 0 {
		if len(inactiveRules) > 0 {
			return DiscoveredTarget{}, fmt.Errorf("no ACCEPTED consumer PSC forwarding rule found in %s/%s targeting %s (found inactive rules: %s)",
				out.Target.Project, out.Target.Region, wantTarget, strings.Join(dedupSorted(inactiveRules), ", "))
		}
		return DiscoveredTarget{}, fmt.Errorf("no consumer PSC forwarding rule found in %s/%s targeting %s",
			out.Target.Project, out.Target.Region, wantTarget)
	}

	chosenVPC, err := choosePSCConsumerVPC(ctx, client, out.Target.Project, out.Target.Region, byVPC, preferredVPC)
	if err != nil {
		return DiscoveredTarget{}, err
	}
	matchedRules := byVPC[chosenVPC]
	ips := make([]string, 0, len(matchedRules))
	for _, r := range matchedRules {
		if addr, ok := parseEndpointIP(r.IPAddress); ok {
			ips = append(ips, addr.String())
		}
	}
	ips = dedupSorted(ips)

	out.Connectivity = ModePSC
	out.VPC = chosenVPC
	if len(matchedRules) == 1 && len(ips) == 1 {
		out.UniquePSCEndpoint = ips[0]
	}
	out.PrivateIPs = ips
	out.PSCDNSNames = dedupSorted(dnsNames)
	out.UsesInternalIPv6 = anyIPv6(ips)
	return out, nil
}

func choosePSCConsumerVPC(ctx context.Context, client *gcp.Client, project, region string, byVPC map[string][]gcp.ForwardingRule, preferredVPC string) (string, error) {
	vpcs := slices.Sorted(maps.Keys(byVPC))
	if preferredVPC != "" {
		if _, ok := byVPC[preferredVPC]; ok {
			return preferredVPC, nil
		}
		return "", fmt.Errorf("consumer VPC %q has no ACCEPTED PSC forwarding rule for this database in %s/%s (found: %s)",
			shellquote.Sanitize(preferredVPC), project, region, strings.Join(vpcs, ", "))
	}
	if len(byVPC) == 1 {
		return vpcs[0], nil
	}

	// Prefer the unique VPC that already has a gcpg relay deployed.
	var withRelay []string
	for _, vpc := range vpcs {
		svc, err := client.GetCloudRunService(ctx, project, region, ServiceName(vpc))
		if err == nil && IsManagedRelayService(svc) {
			withRelay = append(withRelay, vpc)
		}
	}
	if len(withRelay) == 1 {
		return withRelay[0], nil
	}
	if len(withRelay) > 1 {
		return "", fmt.Errorf("multiple consumer VPCs have both PSC forwarding rules and gcpg relays (%s); pass --vpc=<vpc> on `gcpg relay create` or destroy extra relays",
			strings.Join(withRelay, ", "))
	}
	return "", fmt.Errorf("multiple consumer VPCs have PSC forwarding rules for this database (%s); run `gcpg relay create <target> --vpc=<vpc>` to deploy a relay in one VPC first",
		strings.Join(vpcs, ", "))
}

// DiscoverVPCEndpoints discovers all PostgreSQL Cloud SQL (:3307) and AlloyDB
// (:5433) endpoints attached to (project, vpc, region). requiredType's Admin API
// must succeed; the sibling DB Admin API treats SERVICE_DISABLED as 0 instances
// while failing cleanly on 403 PERMISSION_DENIED so existing DBs are never
// silently dropped from GCPG_ALLOWED_TARGETS or egress firewalls.
func DiscoverVPCEndpoints(ctx context.Context, client *gcp.Client, project, projectNumber, vpc, region string, requiredType uri.DBType) (EndpointSet, error) {
	return discoverVPCEndpointsWithSQLCache(ctx, client, project, projectNumber, vpc, region, requiredType, nil, false, nil)
}

func discoverVPCEndpointsWithSQLCache(
	ctx context.Context,
	client *gcp.Client,
	project, projectNumber, vpc, region string,
	requiredType uri.DBType,
	preloadedSQL []gcp.CloudSQLInstance,
	hasPreloadedSQL bool,
	preloadedSQLErr error,
) (EndpointSet, error) {
	rules, err := client.ListForwardingRules(ctx, project, region)
	if err != nil {
		return EndpointSet{}, fmt.Errorf("list forwarding rules in %s/%s: %w", project, region, err)
	}
	rulesByTarget := indexForwardingRulesForVPC(rules, project, projectNumber, vpc)

	var acc endpointAccumulator

	sqlErr := collectCloudSQLRegionEndpoints(ctx, client, project, projectNumber, vpc, region, rulesByTarget, preloadedSQL, hasPreloadedSQL, preloadedSQLErr, &acc)
	if sqlErr != nil {
		if requiredType == uri.TypeCloudSQL || !gcp.IsServiceDisabled(sqlErr) {
			return EndpointSet{}, fmt.Errorf("enumerate Cloud SQL instances in %s/%s: %w", project, region, sqlErr)
		}
	}

	alloyErr := collectAlloyDBRegionEndpoints(ctx, client, project, projectNumber, vpc, region, rulesByTarget, &acc)
	if alloyErr != nil {
		if requiredType == uri.TypeAlloyDB || !gcp.IsServiceDisabled(alloyErr) {
			return EndpointSet{}, fmt.Errorf("enumerate AlloyDB instances in %s/%s: %w", project, region, alloyErr)
		}
	}

	return acc.finish(), nil
}

func isActivePSCForwardingRule(r gcp.ForwardingRule) bool {
	status := strings.TrimSpace(r.PSCConnectionStatus)
	return status == "" || strings.EqualFold(status, "ACCEPTED")
}

func indexForwardingRulesForVPC(rules []gcp.ForwardingRule, project, projNum, vpc string) map[string][]gcp.ForwardingRule {
	out := make(map[string][]gcp.ForwardingRule)
	for _, r := range rules {
		if !isActivePSCForwardingRule(r) {
			continue
		}
		rVPC, err := ParseVPCFromSelfLink(r.Network, project, projNum)
		if err != nil || rVPC != vpc {
			continue
		}
		key := NormalizeComputeResourcePath(r.Target)
		if key != "" {
			out[key] = append(out[key], r)
		}
	}
	return out
}

func collectCloudSQLRegionEndpoints(
	ctx context.Context,
	client *gcp.Client,
	project, projNum, vpc, region string,
	rulesByTarget map[string][]gcp.ForwardingRule,
	preloaded []gcp.CloudSQLInstance,
	hasPreloaded bool,
	preloadedErr error,
	acc *endpointAccumulator,
) error {
	instances, err := preloaded, preloadedErr
	if !hasPreloaded {
		instances, err = client.ListCloudSQLInstances(ctx, project)
	}
	if err != nil {
		return err
	}
	for _, inst := range instances {
		if inst.Region != region || !strings.HasPrefix(inst.DatabaseVersion, "POSTGRES_") {
			continue
		}
		instID := fmt.Sprintf("%s:%s:%s", project, region, inst.Name)
		if privNet := inst.Settings.IPConfiguration.PrivateNetwork; privNet != "" {
			if instVPC, err := ParseVPCFromSelfLink(privNet, project, projNum); err == nil && instVPC == vpc {
				for _, ip := range extractCloudSQLPrivateIPs(inst.IPAddresses) {
					acc.addIP(ip, 3307)
				}
				acc.addInstance(instID)
			}
		}
		if inst.PSCServiceAttachmentLink != "" {
			acc.addPSCInstance(inst.PSCServiceAttachmentLink, rulesByTarget, collectCloudSQLPSCDNS(inst), 3307, instID)
		}
	}
	return nil
}

func collectAlloyDBRegionEndpoints(ctx context.Context, client *gcp.Client, project, projNum, vpc, region string, rulesByTarget map[string][]gcp.ForwardingRule, acc *endpointAccumulator) error {
	clusters, err := client.ListAlloyDBClusters(ctx, project, region)
	if err != nil {
		return err
	}
	if len(clusters) == 0 {
		return nil
	}
	clusterVPCByID := make(map[string]string, len(clusters))
	for _, cluster := range clusters {
		clusterID := ExtractServiceShortName(cluster.Name)
		if privNet := alloyDBClusterNetwork(cluster); privNet != "" {
			if parsedVPC, err := ParseVPCFromSelfLink(privNet, project, projNum); err == nil {
				clusterVPCByID[clusterID] = parsedVPC
			}
		}
	}

	// AlloyDB Admin v1 supports wildcard clusters/-/instances so all clusters
	// in region are enumerated in a single paginated request instead of N+1 calls.
	instances, err := client.ListAlloyDBInstances(ctx, project, region, "-")
	if err != nil {
		return err
	}
	for _, inst := range instances {
		clusterID := extractAlloyDBClusterID(inst.Name)
		if clusterID == "" {
			continue
		}
		instID := fmt.Sprintf("projects/%s/locations/%s/clusters/%s/instances/%s",
			project, region, clusterID, ExtractServiceShortName(inst.Name))
		if clusterVPCByID[clusterID] == vpc && inst.IPAddress != "" {
			acc.addIP(inst.IPAddress, 5433)
			acc.addInstance(instID)
		}
		if inst.PSCInstanceConfig.ServiceAttachmentLink != "" {
			acc.addPSCInstance(inst.PSCInstanceConfig.ServiceAttachmentLink, rulesByTarget, collectAlloyDBPSCDNS(inst), 5433, instID)
		}
	}
	return nil
}

func extractAlloyDBClusterID(instanceName string) string {
	parts := strings.Split(strings.Trim(instanceName, "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "clusters" {
			return parts[i+1]
		}
	}
	return ""
}

func alloyDBClusterNetwork(cluster gcp.AlloyDBCluster) string {
	if cluster.NetworkConfig.Network != "" {
		return cluster.NetworkConfig.Network
	}
	return cluster.Network
}

type endpointAccumulator struct {
	targets   []string
	v4CIDRs   []string
	v6CIDRs   []string
	instances []string
}

func (a *endpointAccumulator) addPSCInstance(serviceAttachmentLink string, rulesByTarget map[string][]gcp.ForwardingRule, dnsNames []string, port int, instID string) {
	if serviceAttachmentLink == "" {
		return
	}
	matched := rulesByTarget[NormalizeComputeResourcePath(serviceAttachmentLink)]
	if len(matched) == 0 {
		return
	}
	for _, r := range matched {
		if r.IPAddress != "" {
			a.addIP(r.IPAddress, port)
		}
	}
	for _, dns := range dnsNames {
		a.addDNS(dns, port)
	}
	a.addInstance(instID)
}

func (a *endpointAccumulator) addIP(rawIP string, port int) {
	addr, ok := parseEndpointIP(rawIP)
	if !ok {
		return
	}
	a.targets = append(a.targets, net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	cidr := hostCIDR(addr)
	if addr.Is4() {
		a.v4CIDRs = append(a.v4CIDRs, cidr)
	} else {
		a.v6CIDRs = append(a.v6CIDRs, cidr)
	}
}

func hostCIDR(addr netip.Addr) string {
	if addr.Is4() {
		return addr.String() + "/32"
	}
	return addr.String() + "/128"
}

func (a *endpointAccumulator) addDNS(rawDNS string, port int) {
	canon, err := relayserver.CanonicalizeHost(rawDNS)
	if err != nil {
		return
	}
	a.targets = append(a.targets, net.JoinHostPort(canon, strconv.Itoa(port)))
}

func (a *endpointAccumulator) addInstance(name string) {
	if name != "" {
		a.instances = append(a.instances, name)
	}
}

func (a *endpointAccumulator) finish() EndpointSet {
	return EndpointSet{
		AllowedTargets: dedupSorted(a.targets),
		IPv4CIDRs:      dedupSorted(a.v4CIDRs),
		IPv6CIDRs:      dedupSorted(a.v6CIDRs),
		InstanceNames:  dedupSorted(a.instances),
	}
}

func hasCloudSQLIAMFlag(flags []gcp.CloudSQLDatabaseFlag) bool {
	for _, f := range flags {
		if f.Name == "cloudsql.iam_authentication" && strings.EqualFold(f.Value, "on") {
			return true
		}
	}
	return false
}

func extractCloudSQLPrivateIPs(addrs []gcp.CloudSQLIPAddress) []string {
	var out []string
	for _, a := range addrs {
		if strings.EqualFold(a.Type, "PRIVATE") && a.IPAddress != "" {
			out = append(out, canonicalIP(a.IPAddress))
		}
	}
	return dedupSorted(out)
}

func collectCloudSQLPSCDNS(inst gcp.CloudSQLInstance) []string {
	var raw []string
	if inst.DNSName != "" {
		raw = append(raw, inst.DNSName)
	}
	for _, d := range inst.DNSNames {
		if d.Name != "" && (d.ConnectionType == "" || strings.EqualFold(d.ConnectionType, "PRIVATE_SERVICE_CONNECT")) {
			raw = append(raw, d.Name)
		}
	}
	return canonicalizeDNSList(raw)
}

func collectAlloyDBPSCDNS(inst gcp.AlloyDBInstance) []string {
	var raw []string
	if inst.PSCInstanceConfig.PSCDNSName != "" {
		raw = append(raw, inst.PSCInstanceConfig.PSCDNSName)
	}
	raw = append(raw, inst.PSCInstanceInfo.PSCAutoDNSNames...)
	return canonicalizeDNSList(raw)
}

func canonicalizeDNSList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if c, err := relayserver.CanonicalizeHost(s); err == nil {
			out = append(out, c)
		}
	}
	return dedupSorted(out)
}

// parseEndpointIP parses a raw database or PSC forwarding-rule IP address,
// accepting both bare IP addresses and CIDR-formatted ranges (such as Compute
// Engine v1 IPv6 PSC forwarding rules returning "<ipv6>/96"). IPv4-mapped IPv6
// addresses are rejected.
func parseEndpointIP(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil && addr.IsValid() && !addr.Is4In6() {
		return addr, true
	}
	if prefix, err := netip.ParsePrefix(trimmed); err == nil && prefix.IsValid() {
		addr := prefix.Addr()
		if addr.IsValid() && !addr.Is4In6() {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

func canonicalIP(raw string) string {
	if addr, ok := parseEndpointIP(raw); ok {
		return addr.String()
	}
	return strings.TrimSpace(raw)
}

func anyIPv6(ips []string) bool {
	for _, ip := range ips {
		if addr, ok := parseEndpointIP(ip); ok && addr.Is6() {
			return true
		}
	}
	return false
}

func dedupSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	copied := slices.Clone(items)
	slices.Sort(copied)
	return slices.Compact(copied)
}

// TargetEndpoints returns the expected <host>:<port> entries for a single
// DiscoveredTarget so status checks can verify GCPG_ALLOWED_TARGETS membership.
func (d DiscoveredTarget) TargetEndpoints() []string {
	port := strconv.Itoa(d.Target.DefaultPort())
	var out []string
	for _, ip := range d.PrivateIPs {
		out = append(out, net.JoinHostPort(ip, port))
	}
	for _, dns := range d.PSCDNSNames {
		out = append(out, net.JoinHostPort(dns, port))
	}
	return dedupSorted(out)
}

// IsHealthyState reports whether the DB instance state is RUNNABLE (Cloud SQL)
// or READY (AlloyDB).
func (d DiscoveredTarget) IsHealthyState() bool {
	if d.Target.Type == uri.TypeCloudSQL {
		return strings.EqualFold(d.State, "RUNNABLE")
	}
	return strings.EqualFold(d.State, "READY")
}

// RequiredHostCIDRs returns the narrowed /32 or /128 CIDR strings for d's IPs.
func (d DiscoveredTarget) RequiredHostCIDRs() ([]string, error) {
	if len(d.PrivateIPs) == 0 {
		return nil, errors.New("database target has no discovered private or PSC endpoint IP")
	}
	out := make([]string, 0, len(d.PrivateIPs))
	for _, ip := range d.PrivateIPs {
		addr, ok := parseEndpointIP(ip)
		if !ok {
			return nil, fmt.Errorf("invalid discovered database endpoint IP %q", ip)
		}
		out = append(out, hostCIDR(addr))
	}
	return dedupSorted(out), nil
}
