package check

// Infrastructure-as-code checks (v0.4.0): Terraform, Ansible, Docker,
// and docker-compose are measured by the same gate as application
// code. The parsing is deliberately line/block based (stdlib only,
// no HCL/YAML dependency): it recognises the launch-blocking shapes
// — public exposure, wildcard IAM, committed state, unencrypted
// storage, plaintext secrets, privileged containers — and stays
// quiet on everything else. Only launch-blocking risks block;
// mediums follow the normal profile rules. Secret values are never
// printed: evidence names the key and location, redacted.
//
// References are paraphrased with citation, never copied: CIS
// Benchmarks (AWS/Docker), HashiCorp Terraform and Ansible vendor
// documentation, Docker/Compose vendor documentation.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

const (
	srcCISAWS      = "CIS AWS Foundations Benchmark (paraphrased): no public admin access, encrypt storage, least-privilege IAM"
	srcTerraform   = "HashiCorp Terraform documentation (paraphrased): state holds secrets, pin versions, never hardcode credentials"
	srcAnsible     = "Ansible documentation (paraphrased): vault for secrets, no_log for sensitive tasks, verify host keys"
	srcCISDocker   = "CIS Docker Benchmark (paraphrased): least privilege, no privileged containers, pinned images, no secrets in images"
	srcCompose     = "Docker Compose documentation (paraphrased): privileged/host-network/socket mounts break container isolation"
	srcSupplyChain = "SLSA / supply-chain practice (paraphrased): verify downloaded code before executing it"
)

// sec001Lines indexes existing SEC-001 findings by "path:line" so IaC
// secret checks never double-report a line the secret scanner owns.
func (s *scanner) sec001Lines() map[string]bool {
	out := map[string]bool{}
	for _, f := range s.findings {
		if f.ID != "PQH-SEC-001" {
			continue
		}
		// Evidence starts "path:line ...".
		if idx := strings.Index(f.Evidence, " "); idx > 0 {
			out[f.Evidence[:idx]] = true
		}
	}
	return out
}

// iacSeverity (IAC-010/013/014 calibration): compose/Dockerfile in
// test/testing/sample/example/integration/fixture paths is info,
// not critical/high — those stacks are local fixtures. Root/prod
// compose and Dockerfiles keep full severity (awesome-compose-style
// example defaults at non-example paths stay as-is: documented
// noise, not a false-positive fix).
func iacSeverity(rel string, base finding.Severity) finding.Severity {
	if inShippingTree(rel) {
		return base // dist/build/.next ships, even a testdata/ segment inside it
	}
	if isDowngradeContext(rel) {
		return finding.SeverityInfo
	}
	return base
}

// iacTestdataSeverity: IaC checks now also iterate provider-scan
// dirs (dist/build/.next/testdata). Shipping trees keep full
// severity; a testdata/ fixture segment downgrades to info, so
// scanning this repo (whose testdata/iac-bad seeds faults) stays
// clean while scanning testdata/iac-bad directly still FAILs
// (no testdata segment relative to that root).
func iacTestdataSeverity(rel string, base finding.Severity) finding.Severity {
	if inShippingTree(rel) {
		return base
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "testdata" {
			return finding.SeverityInfo
		}
	}
	return base
}

// iacFiles: IaC in provider-scan dirs is checked too — a privileged
// compose or public Terraform rule in dist/ ships just like source.
func (s *scanner) iacFiles() []fileInfo {
	return append(append([]fileInfo{}, s.files...), s.providerFiles...)
}

// iacSecretSeverity: a placeholder value (replace-me / change-me /
// example / your-…) is info at most even in prod compose; a literal
// secret in a downgrade-context stack is info; otherwise critical.
func iacSecretSeverity(rel, value string) (finding.Severity, string) {
	if placeholderishValue(value) || placeholderPrefixValue(value) {
		return finding.SeverityInfo, " (placeholder value, not blocking)"
	}
	if inShippingTree(rel) {
		return finding.SeverityCritical, ""
	}
	if isDowngradeContext(rel) {
		return finding.SeverityInfo, " in test/sample/example context (downgraded, not blocking)"
	}
	return finding.SeverityCritical, ""
}

// joinedLine is a logical line with backslash continuations joined,
// keeping the first physical line number for evidence.
type joinedLine struct {
	text string
	no   int
}

// joinContinuations joins lines ending in a backslash (Dockerfile
// RUN, Ansible shell) so a curl download split across lines before
// "| sh" is still one command to the checks.
func joinContinuations(lines []string) []joinedLine {
	var out []joinedLine
	for i := 0; i < len(lines); i++ {
		text, no := lines[i], i+1
		for strings.HasSuffix(strings.TrimRight(text, " \t\r"), "\\") && i+1 < len(lines) {
			text = strings.TrimSuffix(strings.TrimRight(text, " \t\r"), "\\") + " " + strings.TrimSpace(lines[i+1])
			i++
		}
		out = append(out, joinedLine{text: text, no: no})
	}
	return out
}

func (s *scanner) checkIaC() {
	s.checkTerraform()
	s.checkAnsible()
	s.checkDockerIaC()
	s.checkCompose()
}

// --- Terraform ---

var (
	tfResourceRe  = regexp.MustCompile(`^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{`)
	tfBlockRe     = regexp.MustCompile(`^\s*(ingress|egress)\s*\{`)
	tfAssignRe    = regexp.MustCompile(`^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$`)
	tfCredRe      = regexp.MustCompile(`(?i)^\s*(access_key|secret_key|password|passwd|api_key|token|private_key)\s*=\s*"([^"]+)"`)
	tfIAMActionRe = regexp.MustCompile(`(?i)"?(actions?)"?\s*[:=]`)
	tfIAMResRe    = regexp.MustCompile(`(?i)"?(resources?)"?\s*[:=]`)
	tfQuotedRe    = regexp.MustCompile(`"([^"]*)"`)
	// Public S3 principal shapes: Principal = "*", "Principal": "*",
	// principals { identifiers = ["*"] } in a bucket-policy file.
	tfPrincipalStarRe   = regexp.MustCompile(`(?i)"?principal"?\s*[:=]\s*"\*"`)
	tfIdentifiersStarRe = regexp.MustCompile(`(?i)identifiers\s*=\s*\[\s*"\*"\s*\]`)
	tfPrincipalAWSRe    = regexp.MustCompile(`(?i)\bAWS\s*[:=]\s*"\*"`)
)

func (s *scanner) checkTerraform() {
	// Committed state: state files contain resource attributes and
	// often secrets in plain text. Presence in the tree is critical
	// wherever it sits, including provider-scanned dirs.
	// testdata/ fixtures are exempt (they seed faults on purpose);
	// state in dist/build still counts — that tree ships.
	stateCandidates := append([]fileInfo{}, s.files...)
	for _, f := range s.providerFiles {
		for _, seg := range strings.Split(f.rel, "/") {
			if seg == "dist" || seg == "build" || seg == ".next" {
				stateCandidates = append(stateCandidates, f)
				break
			}
		}
	}
	for _, f := range stateCandidates {
		base := filepath.Base(f.rel)
		if strings.HasSuffix(base, ".tfstate") || strings.HasSuffix(base, ".tfstate.backup") {
			s.addPath("PQH-IAC-003", iacTestdataSeverity(f.rel, finding.SeverityCritical),
				"Terraform state file committed to the tree", f.rel,
				f.rel+" is a Terraform state file; state stores attributes and frequently secrets in plain text",
				"Remove state from version control, rotate anything it contained, use a remote backend with locking and encryption, and gitignore *.tfstate*.",
				srcTerraform)
		}
	}

	dirsWithTF := map[string]bool{}
	dirsPinned := map[string]bool{}
	for _, f := range s.iacFiles() {
		if !strings.HasSuffix(f.rel, ".tf") && !strings.HasSuffix(f.rel, ".tfvars") {
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(f.rel))
		if strings.HasSuffix(f.rel, ".tf") {
			dirsWithTF[dir] = true
			if strings.Contains(content, "required_version") || strings.Contains(content, "required_providers") {
				dirsPinned[dir] = true
			}
		}
		s.scanTerraformFile(f.rel, content)
	}
	for dir := range dirsWithTF {
		if !dirsPinned[dir] {
			path := joinRel(dir, "main.tf")
			s.addPath("PQH-IAC-005", iacTestdataSeverity(path, finding.SeverityMedium),
				"Terraform has no version pinning", path,
				"Terraform files in "+dir+"/ declare neither required_version nor required_providers; provider behaviour can change without a commit",
				"Pin required_version and each provider version in required_providers, and commit .terraform.lock.hcl.",
				srcTerraform)
		}
	}
}

type tfIngress struct {
	public   bool
	cidrLow  bool // 0.0.0.0/1 or ::/1
	cidrHigh bool // 128.0.0.0/1 or 8000::/1 — together they are the whole internet
	fromPort int
	toPort   int
	protocol string
	line     int
	egress   bool  // flat rule type = "egress" / Azure Outbound / Deny
	ports    []int // explicit port list (GCP allow.ports, Azure ranges list)
}

// applyPortSpec records one port spec: "*", "22", or "20-30".
func (in *tfIngress) applyPortSpec(spec string) {
	spec = strings.TrimSpace(spec)
	if spec == "*" {
		in.protocol = "all"
		return
	}
	if lo, hi, ok := strings.Cut(spec, "-"); ok {
		loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
		hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 == nil && err2 == nil {
			if in.fromPort < 0 || loN < in.fromPort {
				in.fromPort = loN
			}
			if hiN > in.toPort {
				in.toPort = hiN
			}
		}
		return
	}
	if n, err := strconv.Atoi(spec); err == nil {
		in.ports = append(in.ports, n)
	}
}

// noteCIDRs records public and split-CIDR exposure from one line.
func (in *tfIngress) noteCIDRs(raw string) {
	if strings.Contains(raw, "0.0.0.0/0") || strings.Contains(raw, "::/0") {
		in.public = true
	}
	if strings.Contains(raw, "0.0.0.0/1") || strings.Contains(raw, "::/1") {
		in.cidrLow = true
	}
	if strings.Contains(raw, "128.0.0.0/1") || strings.Contains(raw, "8000::/1") {
		in.cidrHigh = true
	}
	if in.cidrLow && in.cidrHigh {
		in.public = true
	}
}

// tfValue strips a trailing comment and surrounding quotes from an
// HCL assignment value: `22 # ssh`, `"tcp" // web`, `true # prod`.
func tfValue(raw string) string {
	v := strings.TrimSpace(raw)
	if strings.HasPrefix(v, "\"") {
		if end := strings.Index(v[1:], "\""); end >= 0 {
			return v[1 : 1+end]
		}
		return strings.Trim(v, "\"")
	}
	for _, sep := range []string{" #", " //", "\t#"} {
		if idx := strings.Index(v, sep); idx >= 0 {
			v = strings.TrimSpace(v[:idx])
		}
	}
	return strings.Trim(v, "\"")
}

func tfInt(raw string) int {
	n, _ := strconv.Atoi(tfValue(raw))
	return n
}

func (s *scanner) scanTerraformFile(rel, content string) {
	lines := strings.Split(content, "\n")
	secLines := s.sec001Lines()
	resource := ""    // current resource type
	resourceLine := 0 // where it started
	depth := 0        // brace depth inside resource
	storageEncrypted := false
	ebsEncrypted := false
	var ingress *tfIngress
	ingressDepth := 0
	iamActionStar, iamResourceStar := false, false
	iamLine := 0
	iamContext := "" // "action"/"resource" inside a multiline list
	bucketPolicyFile := strings.Contains(content, "aws_s3_bucket_policy") ||
		strings.Contains(content, "aws_s3_bucket")
	principalReported := false
	evaluateIAM := func() {
		if iamActionStar && iamResourceStar {
			s.addPath("PQH-IAC-002", iacTestdataSeverity(rel, finding.SeverityCritical),
				"IAM policy grants wildcard action on Resource *", rel,
				fmt.Sprintf("%s:%d IAM policy allows a wildcard action (* or service:*) on every resource", rel, iamLine),
				"Scope the policy to the exact actions and resource ARNs the workload needs; wildcard admin in code becomes wildcard admin in production.",
				srcCISAWS)
		}
		iamActionStar, iamResourceStar = false, false
	}
	scanIAMQuoted := func(text, kind string, lineNo int) {
		for _, m := range tfQuotedRe.FindAllStringSubmatch(text, -1) {
			v := m[1]
			switch {
			case kind == "action" && (v == "*" || strings.HasSuffix(v, ":*")):
				iamActionStar, iamLine = true, lineNo
			case kind == "resource" && v == "*":
				iamResourceStar = true
			}
		}
	}

	closeResource := func() {
		switch resource {
		case "aws_db_instance":
			if !storageEncrypted {
				s.addPath("PQH-IAC-004", iacTestdataSeverity(rel, finding.SeverityHigh),
					"RDS instance storage is not encrypted", rel,
					fmt.Sprintf("%s:%d aws_db_instance does not set storage_encrypted = true", rel, resourceLine),
					"Set storage_encrypted = true (with a KMS key where required). Existing unencrypted instances must be snapshotted and restored encrypted.",
					srcCISAWS)
			}
		case "aws_ebs_volume":
			if !ebsEncrypted {
				s.addPath("PQH-IAC-004", iacTestdataSeverity(rel, finding.SeverityHigh),
					"EBS volume is not encrypted", rel,
					fmt.Sprintf("%s:%d aws_ebs_volume does not set encrypted = true", rel, resourceLine),
					"Set encrypted = true (with a KMS key where required) and enable EBS encryption by default for the account.",
					srcCISAWS)
			}
		}
		resource, storageEncrypted, ebsEncrypted = "", false, false
	}

	// Flat firewall resources (no ingress {} block): AWS security
	// group rules, GCP google_compute_firewall, Azure NSG rules.
	flatResource := func() bool {
		switch resource {
		case "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
			"google_compute_firewall", "azurerm_network_security_rule",
			"azurerm_network_security_group":
			return true
		}
		return false
	}
	inPortList := false
	applyFlatLine := func(raw string, lineNo int) {
		if ingress == nil {
			ingress = &tfIngress{line: lineNo, fromPort: -1, toPort: -1}
		}
		ingress.noteCIDRs(raw)
		if strings.Contains(raw, "source_address_prefix") &&
			(strings.Contains(raw, "\"*\"") || strings.Contains(raw, "\"Internet\"")) {
			ingress.public = true
		}
		if inPortList {
			for _, q := range tfQuotedRe.FindAllStringSubmatch(raw, -1) {
				ingress.applyPortSpec(q[1])
			}
			if strings.Contains(raw, "]") {
				inPortList = false
			}
			return
		}
		m := tfAssignRe.FindStringSubmatch(raw)
		if m == nil {
			return
		}
		switch m[1] {
		case "from_port":
			ingress.fromPort = tfInt(m[2])
		case "to_port":
			ingress.toPort = tfInt(m[2])
		case "port":
			ingress.fromPort = tfInt(m[2])
			ingress.toPort = ingress.fromPort
		case "protocol", "ip_protocol":
			ingress.protocol = tfValue(m[2])
		case "type":
			if tfValue(m[2]) == "egress" {
				ingress.egress = true
			}
		case "direction":
			if strings.EqualFold(tfValue(m[2]), "Outbound") {
				ingress.egress = true
			}
		case "access":
			if strings.EqualFold(tfValue(m[2]), "Deny") {
				ingress.egress = true
			}
		case "destination_port_range":
			ingress.applyPortSpec(tfValue(m[2]))
		case "destination_port_ranges", "ports":
			for _, q := range tfQuotedRe.FindAllStringSubmatch(m[2], -1) {
				ingress.applyPortSpec(q[1])
			}
			if strings.Contains(m[2], "[") && !strings.Contains(m[2], "]") {
				inPortList = true
			}
		case "source_address_prefix":
			if v := tfValue(m[2]); v == "*" || strings.EqualFold(v, "Internet") {
				ingress.public = true
			}
		}
	}

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		lineNo := i + 1
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if m := tfResourceRe.FindStringSubmatch(raw); m != nil && resource == "" {
			resource, resourceLine = m[1], lineNo
			depth = strings.Count(raw, "{") - strings.Count(raw, "}")
			if depth <= 0 {
				// Single-line resource: scan its flat attributes
				// from the same line, then close it.
				depth = 1
				if flatResource() {
					applyFlatLine(raw, lineNo)
					s.reportIngress(rel, ingress)
					ingress = nil
				}
				closeResource()
			}
			continue
		}
		// Hardcoded credentials anywhere in .tf/.tfvars (provider
		// blocks, variable defaults). SEC-001 owns lines it caught.
		if m := tfCredRe.FindStringSubmatch(raw); m != nil {
			value := m[2]
			if !dummyValue(value) && !placeholderPrefixValue(value) &&
				!strings.Contains(value, "${") && !secLines[fmt.Sprintf("%s:%d", rel, lineNo)] {
				s.addPath("PQH-IAC-003", iacTestdataSeverity(rel, finding.SeverityCritical),
					"Hardcoded credential in Terraform", rel,
					fmt.Sprintf("%s:%d assigns a literal value to %s (value redacted)", rel, lineNo, m[1]),
					"Remove the credential, rotate it, and supply it via environment variables, a secret manager, or instance/workload identity — never in .tf/.tfvars.",
					srcTerraform)
			}
		}
		// IAM wildcard pairing, per statement where statements are
		// explicit: actions=["*"]/["s3:*"] with resources=["*"], in
		// HCL (aws_iam_policy_document) or JSON policy shapes, single
		// or multiline lists.
		if strings.Contains(line, "statement") && strings.Contains(line, "{") {
			evaluateIAM()
			iamContext = ""
		}
		actionLoc := tfIAMActionRe.FindStringIndex(raw)
		resourceLoc := tfIAMResRe.FindStringIndex(raw)
		if actionLoc != nil {
			seg := raw[actionLoc[1]:]
			if resourceLoc != nil && resourceLoc[0] > actionLoc[0] {
				seg = raw[actionLoc[1]:resourceLoc[0]]
			}
			scanIAMQuoted(seg, "action", lineNo)
			if strings.Contains(seg, "[") && !strings.Contains(seg, "]") {
				iamContext = "action"
			} else if iamContext == "action" {
				iamContext = ""
			}
		}
		if resourceLoc != nil {
			seg := raw[resourceLoc[1]:]
			if actionLoc != nil && actionLoc[0] > resourceLoc[0] {
				seg = raw[resourceLoc[1]:actionLoc[0]]
			}
			scanIAMQuoted(seg, "resource", lineNo)
			if strings.Contains(seg, "[") && !strings.Contains(seg, "]") {
				iamContext = "resource"
			} else if iamContext == "resource" {
				iamContext = ""
			}
		}
		if actionLoc == nil && resourceLoc == nil && iamContext != "" {
			scanIAMQuoted(raw, iamContext, lineNo)
			if strings.Contains(raw, "]") {
				iamContext = ""
			}
		}
		// Public S3 bucket-policy principal.
		if bucketPolicyFile && !principalReported &&
			(tfPrincipalStarRe.MatchString(raw) || tfIdentifiersStarRe.MatchString(raw) ||
				tfPrincipalAWSRe.MatchString(raw)) {
			principalReported = true
			s.addPath("PQH-IAC-001", iacTestdataSeverity(rel, finding.SeverityCritical),
				"S3 bucket policy grants a public principal", rel,
				fmt.Sprintf("%s:%d bucket policy principal is \"*\" (anyone, including unauthenticated)", rel, lineNo),
				"Scope the principal to specific IAM roles/accounts, enable S3 Block Public Access, and grant public reads only through signed URLs or a CDN origin identity.",
				srcCISAWS)
		}

		if resource != "" {
			depth += strings.Count(raw, "{") - strings.Count(raw, "}")
			if m := tfBlockRe.FindStringSubmatch(raw); m != nil && m[1] == "ingress" && ingress == nil {
				ingress = &tfIngress{line: lineNo, fromPort: -1, toPort: -1}
				ingressDepth = strings.Count(raw, "{") - strings.Count(raw, "}")
				if ingressDepth <= 0 {
					ingressDepth = 1
				}
				continue
			}
			if ingress != nil && !flatResource() {
				ingress.noteCIDRs(raw)
				if m := tfAssignRe.FindStringSubmatch(raw); m != nil {
					switch m[1] {
					case "from_port":
						ingress.fromPort = tfInt(m[2])
					case "to_port":
						ingress.toPort = tfInt(m[2])
					case "port":
						ingress.fromPort = tfInt(m[2])
						ingress.toPort = ingress.fromPort
					case "protocol", "ip_protocol":
						ingress.protocol = tfValue(m[2])
					}
				}
				ingressDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
				if ingressDepth <= 0 {
					s.reportIngress(rel, ingress)
					ingress = nil
				}
			}
			if flatResource() {
				applyFlatLine(raw, lineNo)
			}
			if m := tfAssignRe.FindStringSubmatch(raw); m != nil {
				key, value := m[1], tfValue(m[2])
				switch {
				case (resource == "aws_s3_bucket" || resource == "aws_s3_bucket_acl") && key == "acl" &&
					(strings.Contains(value, "public-read")):
					s.addPath("PQH-IAC-001", iacTestdataSeverity(rel, finding.SeverityCritical),
						"S3 bucket ACL is public", rel,
						fmt.Sprintf("%s:%d sets acl to a public-read value on %s", rel, lineNo, resource),
						"Make the bucket private, enable S3 Block Public Access, and grant access through IAM policies or signed URLs only.",
						srcCISAWS)
				case resource == "aws_db_instance" && key == "publicly_accessible" && value == "true":
					s.addPath("PQH-IAC-001", iacTestdataSeverity(rel, finding.SeverityCritical),
						"RDS instance is publicly accessible", rel,
						fmt.Sprintf("%s:%d sets publicly_accessible = true on aws_db_instance", rel, lineNo),
						"Set publicly_accessible = false and place the database in private subnets reachable only from the application tier.",
						srcCISAWS)
				case resource == "aws_db_instance" && key == "storage_encrypted" && value == "true":
					storageEncrypted = true
				case resource == "aws_ebs_volume" && key == "encrypted" && value == "true":
					ebsEncrypted = true
				case key == "encrypted" && value == "false" &&
					(resource == "aws_ebs_volume" || strings.Contains(resource, "volume")):
					s.addPath("PQH-IAC-004", iacTestdataSeverity(rel, finding.SeverityHigh),
						"Storage encryption explicitly disabled", rel,
						fmt.Sprintf("%s:%d sets encrypted = false on %s", rel, lineNo, resource),
						"Enable encryption at rest; unencrypted volumes leak data through snapshots and discarded media.",
						srcCISAWS)
					ebsEncrypted = true // already reported; don't double-report at close
				case key == "storage_encrypted" && value == "false":
					s.addPath("PQH-IAC-004", iacTestdataSeverity(rel, finding.SeverityHigh),
						"Storage encryption explicitly disabled", rel,
						fmt.Sprintf("%s:%d sets storage_encrypted = false on %s", rel, lineNo, resource),
						"Enable storage encryption; existing unencrypted instances must be snapshotted and restored encrypted.",
						srcCISAWS)
					storageEncrypted = true
				}
			}
			if depth <= 0 {
				if ingress != nil && flatResource() {
					s.reportIngress(rel, ingress)
					ingress = nil
				}
				closeResource()
			}
		}
	}
	if resource != "" {
		if ingress != nil && flatResource() {
			s.reportIngress(rel, ingress)
			ingress = nil
		}
		closeResource()
	}
	evaluateIAM()
}

// sensitiveIngressPorts: admin/database/service ports that must
// never face the whole internet.
var sensitiveIngressPorts = []struct {
	port int
	name string
}{
	{22, "SSH"}, {3389, "RDP"}, {5432, "PostgreSQL"}, {3306, "MySQL"},
	{6379, "Redis"}, {27017, "MongoDB"}, {9200, "Elasticsearch"},
	{2375, "Docker daemon"}, {1433, "MSSQL"}, {11211, "Memcached"},
	{5984, "CouchDB"}, {9042, "Cassandra"},
	{2376, "Docker daemon TLS"}, {6443, "Kubernetes API"},
	{10250, "kubelet"}, {2379, "etcd"}, {8200, "Vault"},
	{8500, "Consul"},
}

func (s *scanner) reportIngress(rel string, in *tfIngress) {
	if !in.public || in.egress {
		return
	}
	allPorts := in.protocol == "-1" || strings.EqualFold(in.protocol, "all") ||
		(in.fromPort == 0 && in.toPort >= 65535)
	var exposed []string
	if !allPorts {
		for _, sp := range sensitiveIngressPorts {
			inRange := in.fromPort >= 0 && in.toPort >= in.fromPort &&
				in.fromPort <= sp.port && sp.port <= in.toPort
			inList := false
			for _, port := range in.ports {
				if port == sp.port {
					inList = true
				}
			}
			if inRange || inList {
				exposed = append(exposed, fmt.Sprintf("%d (%s)", sp.port, sp.name))
			}
		}
	}
	if allPorts || len(exposed) > 0 {
		what := "admin/database ports " + strings.Join(exposed, ", ")
		if allPorts {
			what = "all ports/protocols"
		}
		s.addPath("PQH-IAC-001", iacTestdataSeverity(rel, finding.SeverityCritical),
			"Security group opens "+what+" to the internet", rel,
			fmt.Sprintf("%s:%d ingress allows a public source (0.0.0.0/0, ::/0, or split /1 CIDRs) to %s", rel, in.line, what),
			"Restrict ingress to known admin/app CIDRs or a bastion/SSM path; admin and database ports must never face the whole internet.",
			srcCISAWS)
	}
}

// --- Ansible ---

var (
	ansibleShellRe = regexp.MustCompile(`^\s*-?\s*(shell|command|raw)\s*:\s*(.*)$`)
	// curl/wget piped to a shell in any spelling: | sh, | /bin/sh,
	// | env bash, | sudo /usr/bin/bash, | env FOO=1 sh.
	curlPipeShellRe = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(env\s+([A-Za-z_][A-Za-z0-9_]*=\S+\s+)*)?(/(usr/)?bin/)?(sh|bash|zsh|dash)\b`)
	// sh -c "$(curl ...)", eval "$(wget ...)", bash <(curl ...)
	downloadSubstRe = regexp.MustCompile(`(?i)\b(sh|bash|zsh|dash|eval|source|\.)\b[^;&|]*(\$\(\s*(curl|wget)\b|<\s*\(\s*(curl|wget)\b)`)
	downloadOutRe   = regexp.MustCompile(`(?i)\b(curl|wget)\b[^;&|]*?(?:\s-o\s*|\s-O\s*|\s--output[= ]\s*|\s--output-document[= ]\s*)([^\s;&|]+)`)
	ansibleModeRe   = regexp.MustCompile(`(?i)^\s*mode\s*:\s*["']?0?777["']?\s*$`)
	ansiblePassRe   = regexp.MustCompile(`(?i)^\s*-?\s*([A-Za-z0-9_]*(?:password|passwd|secret|api_key|token)[A-Za-z0-9_]*)\s*:\s*["']?([^"'\s#]+)["']?\s*$`)
)

// downloadExecutes reports whether a command downloads code and
// executes it without verification: pipe-to-shell, command
// substitution, or download-to-file then execute that same file
// (curl -o x && sh x). A checksum/signature verification step in
// the same command clears the download-then-exec form (the
// recommended pattern); pipe/substitution forms cannot verify.
func downloadExecutes(cmd string) bool {
	if curlPipeShellRe.MatchString(cmd) || downloadSubstRe.MatchString(cmd) {
		return true
	}
	m := downloadOutRe.FindStringSubmatchIndex(cmd)
	if m == nil {
		return false
	}
	file := strings.Trim(cmd[m[4]:m[5]], "\"'")
	if file == "" || file == "-" || strings.HasPrefix(file, "/dev/") {
		return false
	}
	lower := strings.ToLower(cmd)
	for _, verify := range []string{"sha256sum", "sha512sum", "shasum", "gpg --verify", "cosign verify", "minisign"} {
		if strings.Contains(lower, verify) {
			return false
		}
	}
	rest := cmd[m[1]:]
	quoted := regexp.QuoteMeta(file)
	execRe := regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:sudo\s+)?(?:(?:sh|bash|zsh|dash|source|\.)\s+["']?` + quoted + `\b|\./` + quoted + `\b|["']?` + quoted + `["']?\s*(?:$|[;&|]))`)
	return execRe.MatchString(rest)
}

func isAnsibleFile(rel, content string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	if ext != ".yml" && ext != ".yaml" {
		return false
	}
	if strings.Contains(rel, "roles/") && (strings.Contains(rel, "/tasks/") || strings.Contains(rel, "/handlers/")) {
		return true
	}
	return strings.Contains(content, "hosts:") && strings.Contains(content, "tasks:")
}

func (s *scanner) checkAnsible() {
	secLines := s.sec001Lines()
	for _, f := range s.iacFiles() {
		base := filepath.Base(f.rel)
		if base == "ansible.cfg" {
			if content, ok := s.read(f.rel); ok {
				for i, raw := range strings.Split(content, "\n") {
					lower := strings.ToLower(strings.TrimSpace(raw))
					if strings.HasPrefix(lower, "host_key_checking") &&
						(strings.Contains(lower, "false") || strings.Contains(lower, "no")) {
						s.addPath("PQH-IAC-006", iacTestdataSeverity(f.rel, finding.SeverityHigh),
							"Ansible host key checking disabled", f.rel,
							fmt.Sprintf("%s:%d sets host_key_checking off; SSH connections are not verified", f.rel, i+1),
							"Enable host key checking and manage known_hosts; without it a spoofed host receives your playbook and credentials.",
							srcAnsible)
					}
				}
			}
			continue
		}
		content, ok := s.read(f.rel)
		if !ok || !isAnsibleFile(f.rel, content) {
			continue
		}
		lines := strings.Split(content, "\n")
		// Task blocks start at "- name:"; evaluate block-level rules
		// (no_log, ignore_errors on security tasks) per block.
		type block struct {
			start int
			lines []string
		}
		var blocks []block
		for i, raw := range lines {
			if strings.HasPrefix(strings.TrimSpace(raw), "- name:") {
				blocks = append(blocks, block{start: i + 1})
			}
			if len(blocks) > 0 {
				blocks[len(blocks)-1].lines = append(blocks[len(blocks)-1].lines, raw)
			}
		}
		for _, b := range blocks {
			joined := strings.Join(b.lines, "\n")
			lower := strings.ToLower(joined)
			sensitive := strings.Contains(lower, "password") || strings.Contains(lower, "secret") ||
				strings.Contains(lower, "token") || strings.Contains(lower, "credential")
			if sensitive && !strings.Contains(lower, "no_log:") {
				s.addPath("PQH-IAC-007", iacTestdataSeverity(f.rel, finding.SeverityHigh),
					"Ansible task handling secrets has no no_log", f.rel,
					fmt.Sprintf("%s:%d task references a password/secret without no_log: true; values can land in logs", f.rel, b.start),
					"Add no_log: true to tasks that handle passwords, tokens, or credentials.",
					srcAnsible)
			}
			securityTask := sensitive || strings.Contains(lower, "ssl") || strings.Contains(lower, "cert") ||
				strings.Contains(lower, "firewall") || strings.Contains(lower, "permission") ||
				strings.Contains(lower, "auth")
			if securityTask && strings.Contains(lower, "ignore_errors:") &&
				(strings.Contains(lower, "ignore_errors: true") || strings.Contains(lower, "ignore_errors: yes")) {
				s.addPath("PQH-IAC-007", iacTestdataSeverity(f.rel, finding.SeverityMedium),
					"Ansible security task ignores errors", f.rel,
					fmt.Sprintf("%s:%d security-related task sets ignore_errors; a failed hardening step would pass silently", f.rel, b.start),
					"Remove ignore_errors from security tasks, or handle the failure explicitly with failed_when and an alert.",
					srcAnsible)
			}
		}
		for _, jl := range joinContinuations(lines) {
			raw, lineNo := jl.text, jl.no
			if m := ansibleShellRe.FindStringSubmatch(raw); m != nil {
				cmd := strings.TrimSpace(m[2])
				if cmd == "|" || cmd == ">" || cmd == "|-" || cmd == ">-" ||
					cmd == "|+" || cmd == ">+" {
					// Block scalar: the command is the following
					// indented lines; scan them as one command.
					indent := len(raw) - len(strings.TrimLeft(raw, " "))
					var body []string
					for j := lineNo; j < len(lines); j++ {
						next := lines[j]
						if strings.TrimSpace(next) == "" {
							body = append(body, next)
							continue
						}
						if len(next)-len(strings.TrimLeft(next, " ")) <= indent {
							break
						}
						body = append(body, strings.TrimSpace(next))
					}
					cmd = strings.Join(body, " ")
				}
				if downloadExecutes(cmd) {
					s.addPath("PQH-IAC-006", iacTestdataSeverity(f.rel, finding.SeverityHigh),
						"Ansible task pipes a download into a shell", f.rel,
						fmt.Sprintf("%s:%d %s task downloads and executes code without verification", f.rel, lineNo, m[1]),
						"Download to a file, verify its checksum/signature, then execute — or use a package module. curl|sh runs whatever the network returns, as your deploy user.",
						srcSupplyChain)
				} else if strings.Contains(cmd, "{{") {
					s.addPath("PQH-IAC-006", iacTestdataSeverity(f.rel, finding.SeverityMedium),
						"Ansible shell/command interpolates variables directly", f.rel,
						fmt.Sprintf("%s:%d %s task embeds {{ }} variables in a shell string (injection if a value is attacker-influenced)", f.rel, lineNo, m[1]),
						"Prefer a purpose-built module, or pass values via environment/argv with quoting instead of string interpolation into a shell.",
						srcAnsible)
				}
			}
			if ansibleModeRe.MatchString(raw) {
				s.addPath("PQH-IAC-006", iacTestdataSeverity(f.rel, finding.SeverityHigh),
					"Ansible sets world-writable file mode 0777", f.rel,
					fmt.Sprintf("%s:%d sets mode 0777; any local user can modify the file", f.rel, lineNo),
					"Use least-privilege modes (0644 files, 0755 directories, 0600 secrets) with explicit owner/group.",
					srcAnsible)
			}
			if m := ansiblePassRe.FindStringSubmatch(raw); m != nil {
				value := m[2]
				if !strings.Contains(value, "{{") && !strings.Contains(value, "vault") &&
					!dummyValue(value) && !placeholderPrefixValue(value) && len(value) >= 6 &&
					!secLines[fmt.Sprintf("%s:%d", f.rel, lineNo)] {
					s.addPath("PQH-IAC-008", iacTestdataSeverity(f.rel, finding.SeverityCritical),
						"Plain-text password in Ansible variables", f.rel,
						fmt.Sprintf("%s:%d assigns a literal value to %s (value redacted)", f.rel, lineNo, m[1]),
						"Move secrets into Ansible Vault (or a secret manager), rotate the exposed value, and reference it as a variable.",
						srcAnsible)
				}
			}
		}
	}
}

// --- Docker (extends SEC-006 / REL-005 / REL-006) ---

var (
	dockerEnvRe     = regexp.MustCompile(`^\s*(ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[= ]\s*"?([^"\s]+)"?`)
	dockerAddURLRe  = regexp.MustCompile(`^\s*ADD\s+(--\S+\s+)*(https?://\S+)`)
	dockerCopyAllRe = regexp.MustCompile(`^\s*COPY\s+(--\S+\s+)*\.\s+\S+`)
)

func (s *scanner) checkDockerIaC() {
	secLines := s.sec001Lines()
	for _, f := range s.iacFiles() {
		if !isDockerfile(f.rel) {
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(f.rel))
		hasDockerignore := s.has(joinRel(dir, ".dockerignore")) || s.has(".dockerignore")
		aptReported := false
		for _, jl := range joinContinuations(strings.Split(content, "\n")) {
			raw, lineNo := jl.text, jl.no
			trimmed := strings.TrimSpace(raw)
			upper := strings.ToUpper(trimmed)
			if strings.HasPrefix(upper, "RUN ") && downloadExecutes(trimmed) {
				s.addPath("PQH-IAC-009", iacTestdataSeverity(f.rel, finding.SeverityHigh),
					"Dockerfile pipes a download into a shell", f.rel,
					fmt.Sprintf("%s:%d RUN downloads and executes code without verification", f.rel, lineNo),
					"Download to a file, verify checksum/signature, then install; curl|sh bakes whatever the network returned into your image.",
					srcSupplyChain)
			}
			if m := dockerAddURLRe.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "--checksum=") {
				s.addPath("PQH-IAC-009", iacTestdataSeverity(f.rel, finding.SeverityHigh),
					"Dockerfile ADDs a remote URL without a checksum", f.rel,
					fmt.Sprintf("%s:%d ADD fetches a remote file with no --checksum verification", f.rel, lineNo),
					"Add --checksum=sha256:<digest> (BuildKit) or download in RUN with checksum verification.",
					srcSupplyChain)
			}
			if m := dockerEnvRe.FindStringSubmatch(raw); m != nil {
				key, value := m[2], m[3]
				if secretLikeEnvKey(key) && !strings.Contains(value, "$") &&
					!dummyValue(value) && len(value) >= 6 &&
					!secLines[fmt.Sprintf("%s:%d", f.rel, lineNo)] {
					sev, suffix := iacSecretSeverity(f.rel, value)
					s.addPath("PQH-IAC-010", sev,
						"Secret baked into Docker image via "+m[1]+suffix, f.rel,
						fmt.Sprintf("%s:%d sets %s to a literal value (value redacted); it ships in the image layers/history", f.rel, lineNo, key),
						"Never put secrets in ENV/ARG. Inject at runtime from the orchestrator/secret manager, and rotate the exposed value.",
						srcCISDocker)
				}
			}
			if dockerCopyAllRe.MatchString(raw) && !hasDockerignore {
				s.addPath("PQH-IAC-011", iacTestdataSeverity(f.rel, finding.SeverityMedium),
					"Dockerfile copies whole context with no .dockerignore", f.rel,
					fmt.Sprintf("%s:%d COPY . copies the entire build context and no .dockerignore exists beside it or at the root; .env/.git can enter the image", f.rel, lineNo),
					"Add a .dockerignore covering .env*, .git, node_modules, and build output, or COPY only the paths the image needs.",
					srcCISDocker)
			}
			if !aptReported && strings.Contains(trimmed, "apt-get install") {
				rest := trimmed[strings.Index(trimmed, "apt-get install")+len("apt-get install"):]
				pkgs := []string{}
				for _, tok := range strings.Fields(rest) {
					if tok == "&&" || tok == ";" || tok == "\\" {
						break
					}
					if !strings.HasPrefix(tok, "-") {
						pkgs = append(pkgs, tok)
					}
				}
				unpinned := false
				for _, p := range pkgs {
					if !strings.Contains(p, "=") {
						unpinned = true
					}
				}
				if unpinned {
					aptReported = true
					s.addPath("PQH-IAC-012", iacTestdataSeverity(f.rel, finding.SeverityInfo),
						"apt-get install without version pins (info)", f.rel,
						fmt.Sprintf("%s:%d installs unpinned apt packages; image contents can drift between builds", f.rel, lineNo),
						"Pin package versions (pkg=version) where reproducibility matters. Info only — pinning every apt package is often impractical.",
						srcCISDocker)
				}
			}
		}
	}
}

// --- docker-compose ---

// isComposeFile: compose.yml/yaml, compose.<env>.yml/yaml
// (compose.prod.yaml, compose.override.yml), and the
// docker-compose equivalents. Unrelated names that merely contain
// "compose" (mycompose.yml, compose-app.yml) do not match.
func isComposeFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	if !strings.HasSuffix(base, ".yml") && !strings.HasSuffix(base, ".yaml") {
		return false
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(base, ".yml"), ".yaml")
	return stem == "compose" || strings.HasPrefix(stem, "compose.") ||
		stem == "docker-compose" || strings.HasPrefix(stem, "docker-compose.")
}

var (
	composeImageRe   = regexp.MustCompile(`^\s*image\s*:\s*["']?([^\s"']+)["']?\s*$`)
	composePortRe    = regexp.MustCompile(`^\s*-\s*["']?([0-9.]+:)?(\d{2,5}):(\d{2,5})`)
	composeEnvListRe = regexp.MustCompile(`^\s*-\s*([A-Z][A-Z0-9_]*)=(\S+)\s*$`)
	composeEnvMapRe  = regexp.MustCompile(`^\s+([A-Z][A-Z0-9_]*)\s*:\s*["']?([^"'\s#]+)["']?\s*$`)
	// privileged in any YAML boolean spelling, quoted or not, with
	// extra spaces, a trailing comment, or flow style {privileged: true}.
	// privileged: quoted key, !!bool tag, YAML anchor, flow-map
	// position (not last), any boolean spelling.
	composePrivilegedRe  = regexp.MustCompile(`(?i)(?:^|[\s{,])["']?privileged["']?\s*:\s*(?:(?:!!bool|&[A-Za-z0-9_-]+)\s+)*["']?(true|yes|on)["']?(?:[\s,}\]#]|$)`)
	composeNetworkHostRe = regexp.MustCompile(`(?i)(?:^|[\s{,])["']?network_mode["']?\s*:\s*(?:(?:!!str|&[A-Za-z0-9_-]+)\s+)*["']?host["']?(?:[\s,}\]#]|$)`)
	// Runtime socket mounts: docker/podman/containerd.sock anywhere.
	composeDockerSockRe = regexp.MustCompile(`(?:^|[\s"'/-])(docker|podman|containerd)\.sock(["'\s:]|$)`)
	composeCapRe        = regexp.MustCompile(`\b(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|ALL)\b`)
	composeRootMountRe  = regexp.MustCompile(`^\s*-\s*["']?/\s*:`)
	composePublishedRe  = regexp.MustCompile(`^\s*-?\s*published\s*:\s*["']?(\d{2,5})["']?\s*(#.*)?$`)
	composeHostIPRe     = regexp.MustCompile(`(?i)host_ip\s*:\s*["']?([0-9a-fA-F.:]+)["']?`)
)

var adminDBPorts = map[string]bool{
	"22": true, "5432": true, "3306": true, "6379": true, "27017": true,
	"9200": true, "2375": true, "1433": true, "11211": true, "3389": true,
}

func (s *scanner) checkCompose() {
	secLines := s.sec001Lines()
	for _, f := range s.iacFiles() {
		if !isComposeFile(f.rel) {
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			continue
		}
		lines := strings.Split(content, "\n")
		// Service tracking: two-space indent names under services:.
		inServices := false
		service := ""
		services := map[string]int{} // name -> line
		hasRestart := map[string]bool{}
		inCapAdd := false
		capAddIndent := -1
		inEnvironment := false
		for i, raw := range lines {
			lineNo := i + 1
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			indent := len(raw) - len(strings.TrimLeft(raw, " "))
			if indent == 0 {
				// One-line flow services ({app: {privileged: true}})
				// still get the per-line checks below.
				inServices = trimmed == "services:" || strings.HasPrefix(trimmed, "services:")
				service = ""
				if trimmed == "services:" {
					continue
				}
			}
			if inServices && indent == 2 && strings.HasSuffix(trimmed, ":") {
				service = strings.TrimSuffix(trimmed, ":")
				services[service] = lineNo
				inCapAdd, inEnvironment = false, false
				continue
			}
			// cap_add is indent-insensitive: any cap_add: key (block
			// or flow, any nesting) opens the list; a key at or
			// above its indent closes it.
			if strings.Contains(trimmed, "cap_add:") {
				inCapAdd, capAddIndent = true, indent
			} else if inCapAdd && indent <= capAddIndent && strings.Contains(trimmed, ":") &&
				!strings.HasPrefix(trimmed, "-") {
				inCapAdd = false
			}
			if indent <= 4 {
				inEnvironment = strings.HasPrefix(trimmed, "environment:")
			}
			if strings.HasPrefix(trimmed, "restart:") && service != "" {
				hasRestart[service] = true
			}
			switch {
			case composePrivilegedRe.MatchString(trimmed):
				s.addPath("PQH-IAC-013", iacSeverity(f.rel, finding.SeverityCritical),
					"Compose service runs privileged", f.rel,
					fmt.Sprintf("%s:%d service %s sets privileged; container isolation is effectively off", f.rel, lineNo, service),
					"Remove privileged mode and grant only the specific capabilities/devices the service needs.",
					srcCompose)
			case composeNetworkHostRe.MatchString(trimmed):
				s.addPath("PQH-IAC-014", iacSeverity(f.rel, finding.SeverityHigh),
					"Compose service uses host networking", f.rel,
					fmt.Sprintf("%s:%d service %s sets network_mode: host; it shares the host network namespace", f.rel, lineNo, service),
					"Use bridge networking with explicit published ports; host mode exposes every listening socket on the host.",
					srcCompose)
			case composeDockerSockRe.MatchString(raw):
				s.addPath("PQH-IAC-013", iacSeverity(f.rel, finding.SeverityCritical),
					"Compose service mounts a container runtime socket", f.rel,
					fmt.Sprintf("%s:%d service %s mounts a docker/podman/containerd socket; that is root-equivalent control of the host", f.rel, lineNo, service),
					"Remove the socket mount. If the service must control the runtime, use a scoped, authenticated proxy and treat it as host-admin.",
					srcCompose)
			case composeRootMountRe.MatchString(raw):
				s.addPath("PQH-IAC-013", iacSeverity(f.rel, finding.SeverityCritical),
					"Compose service mounts the host root filesystem", f.rel,
					fmt.Sprintf("%s:%d service %s mounts / from the host", f.rel, lineNo, service),
					"Mount only the specific directories the service needs, read-only where possible.",
					srcCompose)
			}
			if inCapAdd {
				// Block style (- SYS_ADMIN) and flow style
				// (cap_add: [SYS_ADMIN, NET_ADMIN]) alike.
				cap := ""
				if cm := composeCapRe.FindStringSubmatch(trimmed); cm != nil {
					cap = cm[1]
				}
				if cap != "" {
					s.addPath("PQH-IAC-014", iacSeverity(f.rel, finding.SeverityHigh),
						"Compose service adds dangerous capability "+cap, f.rel,
						fmt.Sprintf("%s:%d service %s adds cap %s", f.rel, lineNo, service, cap),
						"Drop ALL capabilities and add back only the narrow ones required; SYS_ADMIN is close to privileged.",
						srcCompose)
				}
			}
			if m := composeImageRe.FindStringSubmatch(raw); m != nil {
				img := m[1]
				if !strings.Contains(img, "@") && !strings.Contains(img, "${") {
					last := img[strings.LastIndex(img, "/")+1:]
					if strings.HasSuffix(img, ":latest") || !strings.Contains(last, ":") {
						s.addPath("PQH-IAC-015", iacTestdataSeverity(f.rel, finding.SeverityMedium),
							"Compose image floats on :latest", f.rel,
							fmt.Sprintf("%s:%d service %s uses image %s with no pinned tag/digest", f.rel, lineNo, service, img),
							"Pin the image by version tag (ideally digest) so deploys are reproducible and rollbacks are exact.",
							srcCISDocker)
					}
				}
			}
			if m := composePortRe.FindStringSubmatch(raw); m != nil {
				hostIP, hostPort := m[1], m[2]
				if adminDBPorts[hostPort] && hostIP != "127.0.0.1:" {
					s.addPath("PQH-IAC-014", iacSeverity(f.rel, finding.SeverityHigh),
						"Compose publishes admin/database port "+hostPort+" to all interfaces", f.rel,
						fmt.Sprintf("%s:%d service %s publishes host port %s without a loopback bind", f.rel, lineNo, service, hostPort),
						"Bind admin/database ports to 127.0.0.1 (\"127.0.0.1:"+hostPort+":...\") or remove the published port and use the internal network.",
						srcCompose)
				}
			}
			if m := composePublishedRe.FindStringSubmatch(raw); m != nil && adminDBPorts[m[1]] {
				// Long-syntax port: published: 5432 with no loopback
				// host_ip nearby (same port block, +-3 lines).
				loopback := false
				for j := i - 3; j <= i+3; j++ {
					if j < 0 || j >= len(lines) {
						continue
					}
					if hm := composeHostIPRe.FindStringSubmatch(lines[j]); hm != nil &&
						(hm[1] == "127.0.0.1" || hm[1] == "::1") {
						loopback = true
					}
				}
				if !loopback {
					s.addPath("PQH-IAC-014", iacSeverity(f.rel, finding.SeverityHigh),
						"Compose publishes admin/database port "+m[1]+" to all interfaces", f.rel,
						fmt.Sprintf("%s:%d service %s publishes host port %s (long syntax) without a loopback host_ip", f.rel, lineNo, service, m[1]),
						"Set host_ip: 127.0.0.1 on the published port, or remove the published port and use the internal network.",
						srcCompose)
				}
			}
			if inEnvironment {
				var key, value string
				if m := composeEnvListRe.FindStringSubmatch(raw); m != nil {
					key, value = m[1], m[2]
				} else if m := composeEnvMapRe.FindStringSubmatch(raw); m != nil {
					key, value = m[1], m[2]
				}
				if key != "" && secretLikeEnvKey(key) && !strings.Contains(value, "${") &&
					!dummyValue(value) && len(value) >= 6 &&
					!secLines[fmt.Sprintf("%s:%d", f.rel, lineNo)] {
					sev, suffix := iacSecretSeverity(f.rel, value)
					s.addPath("PQH-IAC-010", sev,
						"Plain-text secret in compose environment"+suffix, f.rel,
						fmt.Sprintf("%s:%d sets %s to a literal value (value redacted)", f.rel, lineNo, key),
						"Reference secrets from the environment or a secret manager (${VAR} / env_file outside version control) and rotate the exposed value.",
						srcCompose)
				}
			}
		}
		var noRestart []string
		for name := range services {
			if !hasRestart[name] {
				noRestart = append(noRestart, name)
			}
		}
		if len(noRestart) > 0 {
			s.addPath("PQH-IAC-016", iacTestdataSeverity(f.rel, finding.SeverityLow),
				"Compose services have no restart policy", f.rel,
				f.rel+" services without restart: "+strings.Join(noRestart, ", "),
				"Set restart: unless-stopped (or on-failure) so services recover from crashes and host reboots without a human.",
				srcCompose)
		}
	}
}
