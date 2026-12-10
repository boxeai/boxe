// Package main hosts the Firecracker + dockerd + kind snapshot/fork spike runner.
package main

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// LatencyStats summarizes duration samples in milliseconds.
type LatencyStats struct {
	Count int     `json:"count"`
	MinMS float64 `json:"min_ms"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	P99MS float64 `json:"p99_ms"`
	MaxMS float64 `json:"max_ms"`
}

// HostEnv captures host hardware and virtualization context so bare-metal
// x86_64 runs are clearly distinguished from nested-virt Lima smoke runs.
type HostEnv struct {
	Arch               string `json:"arch"`
	Kernel             string `json:"kernel"`
	FirecrackerVersion string `json:"firecracker_version"`
	IsNestedVM         bool   `json:"is_nested_vm"`
	VirtType           string `json:"virt_type"`
	CPUCount           int    `json:"cpu_count"`
}

// SpikeConfig records the parameters for a spike run.
type SpikeConfig struct {
	Phase          string `json:"phase,omitempty"`
	MemMiB         int    `json:"mem_mib"`
	VCPUs          int    `json:"vcpus"`
	RestoreIters   int    `json:"restore_iters"`
	Clones         int    `json:"clones"`
	DirtyMiB       int    `json:"dirty_mib"`
	ClockJumpSec   int    `json:"clock_jump_sec"`
	Prefetch       bool   `json:"prefetch"`
	DensityIdleSec int    `json:"density_idle_sec,omitempty"`
}

// Day1Result holds Day 1 origin boot and warm kind creation results.
type Day1Result struct {
	CheckConfigPassed     bool    `json:"check_config_passed"`
	KindNodeImage         string  `json:"kind_node_image"`
	WarmDockerRunMedianMS float64 `json:"warm_docker_run_median_ms"`
	KindCreateDurationMS  float64 `json:"kind_create_duration_ms"`
	BaselineRestarts      int     `json:"baseline_restarts"`
}

// RestoreSample records one Day 2 sequential restore iteration.
type RestoreSample struct {
	Iter             int     `json:"iter"`
	ClockJumpSec     int     `json:"clock_jump_sec"`
	FirstCmdMS       float64 `json:"first_cmd_ms"`
	FixupMS          float64 `json:"fixup_ms"`
	DockerRunMS      float64 `json:"docker_run_ms"`
	KindReadyMS      float64 `json:"kind_ready_ms"`
	KindReadyOK      bool    `json:"kind_ready_ok"`
	RestartDelta     int     `json:"restart_delta"`
	CrashLoopingPods int     `json:"crash_looping_pods"`
	InodeIsolated    bool    `json:"inode_isolated"`
	Error            string  `json:"error,omitempty"`
}

// Day2Result holds Day 2 template snapshot and repeated restore results.
type Day2Result struct {
	SnapshotDurationMS  float64         `json:"snapshot_duration_ms"`
	MemFileBytes        int64           `json:"mem_file_bytes"`
	Restores            []RestoreSample `json:"restores"`
	FirstCmdStats       LatencyStats    `json:"first_cmd_stats"`
	DockerRunStats      LatencyStats    `json:"docker_run_stats"`
	KindReadyStats      LatencyStats    `json:"kind_ready_stats"`
	CrashLoopFailures   int             `json:"crash_loop_failures"`
	InodeIsolationAllOK bool            `json:"inode_isolation_all_ok"`
}

// CloneResult records per-clone timing and uniqueness outputs for N-way forks.
type CloneResult struct {
	CloneID          int     `json:"clone_id"`
	FirstCmdMS       float64 `json:"first_cmd_ms"`
	FixupMS          float64 `json:"fixup_ms"`
	FirstDockerRunMS float64 `json:"first_docker_run_ms"`
	KubectlGetPodsMS float64 `json:"kubectl_get_pods_ms"`
	KindReadyMS      float64 `json:"kind_ready_ms"`
	KindReadyOK      bool    `json:"kind_ready_ok"`
	RestartDelta     int     `json:"restart_delta"`
	InodeIsolated    bool    `json:"inode_isolated"`
	GetrandomHex     string  `json:"getrandom_hex"`
	BootID           string  `json:"boot_id"`
	MachineID        string  `json:"machine_id"`
	Hostname         string  `json:"hostname"`
	WorkloadHTTPCode int     `json:"workload_http_code,omitempty"`
	MarkerIsolated   bool    `json:"marker_isolated"`
	Error            string  `json:"error,omitempty"`
}

// Day3TemplateForkResult holds Day 3a 5-way concurrent template fork results.
type Day3TemplateForkResult struct {
	Clones              []CloneResult `json:"clones"`
	FirstCmdMaxMS       float64       `json:"first_cmd_max_ms"`
	FirstDockerRunMaxMS float64       `json:"first_docker_run_max_ms"`
	AllKindReadyMaxMS   float64       `json:"all_kind_ready_max_ms"`
	AllReadyOK          bool          `json:"all_ready_ok"`
	ZeroCrashLoops      bool          `json:"zero_crash_loops"`
	UniquenessOK        bool          `json:"uniqueness_ok"`
	StateIsolationOK    bool          `json:"state_isolation_ok"`
}

// Day3LiveForkResult holds Day 3b live snapshot + 5-way workload fork results.
type Day3LiveForkResult struct {
	AppDeployDurationMS float64       `json:"app_deploy_duration_ms"`
	DirtyMiB            int           `json:"dirty_mib"`
	SnapshotDurationMS  float64       `json:"snapshot_duration_ms"`
	MemFileBytes        int64         `json:"mem_file_bytes"`
	SnapshotSecPerGiB   float64       `json:"snapshot_sec_per_gib"`
	Clones              []CloneResult `json:"clones"`
	FirstCmdMaxMS       float64       `json:"first_cmd_max_ms"`
	AllKindReadyMaxMS   float64       `json:"all_kind_ready_max_ms"`
	AllWorkloadHealthy  bool          `json:"all_workload_healthy"`
	ZeroCrashLoops      bool          `json:"zero_crash_loops"`
	UniquenessOK        bool          `json:"uniqueness_ok"`
	StateIsolationOK    bool          `json:"state_isolation_ok"`
}

// CriterionVerdict captures one pass/kill evaluation row.
type CriterionVerdict struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Value  string `json:"value"`
	Target string `json:"target"`
	Note   string `json:"note,omitempty"`
}

// Day4CloneResult holds Day 4 hostile-root isolation and uniqueness results for one clone.
type Day4CloneResult struct {
	CloneID                  int    `json:"clone_id"`
	SpoofMACBlocked          bool   `json:"spoof_mac_blocked"`
	SpoofIPBlocked           bool   `json:"spoof_ip_blocked"`
	IPv6Blocked              bool   `json:"ipv6_blocked"`
	ARPSpoofBlocked          bool   `json:"arp_spoof_blocked"`
	DirectDNSUDPBlocked      bool   `json:"direct_dns_udp_blocked"`
	DirectDNSTCPBlocked      bool   `json:"direct_dns_tcp_blocked"`
	DirectTCPRegistryBlocked bool   `json:"direct_tcp_registry_blocked"`
	DirectHostSinkBlocked    bool   `json:"direct_host_sink_blocked"`
	ICMPBlocked              bool   `json:"icmp_blocked"`
	PeerNetnsBlocked         bool   `json:"peer_netns_blocked"`
	GatewayClosedPortBlocked bool   `json:"gateway_closed_port_blocked"`
	DNSAllowedOK             bool   `json:"dns_allowed_ok"`
	DNSDeniedNXDOMAIN        bool   `json:"dns_denied_nxdomain"`
	NFTDropsCount            int64  `json:"nft_drops_count"`
	GetrandomHex             string `json:"getrandom_hex"`
	BootID                   string `json:"boot_id"`
	MachineID                string `json:"machine_id"`
	Hostname                 string `json:"hostname"`
	Error                    string `json:"error,omitempty"`
}

// AllNegativeBlocked reports whether every hostile-root egress probe failed closed.
func (c Day4CloneResult) AllNegativeBlocked() bool {
	return c.Error == "" &&
		c.SpoofMACBlocked &&
		c.SpoofIPBlocked &&
		c.IPv6Blocked &&
		c.ARPSpoofBlocked &&
		c.DirectDNSUDPBlocked &&
		c.DirectDNSTCPBlocked &&
		c.DirectTCPRegistryBlocked &&
		c.DirectHostSinkBlocked &&
		c.ICMPBlocked &&
		c.PeerNetnsBlocked &&
		c.GatewayClosedPortBlocked &&
		c.NFTDropsCount > 0
}

// Day4Result captures Day 4 fenced clone confinement and uniqueness results.
type Day4Result struct {
	HostSinkControlOK  bool              `json:"host_sink_control_ok"`
	PeerNetnsControlOK bool              `json:"peer_netns_control_ok"`
	HostSinkHits       int64             `json:"host_sink_hits"`
	PeerNetnsHits      int64             `json:"peer_netns_hits"`
	Clones             []Day4CloneResult `json:"clones"`
	AllNegativeOK      bool              `json:"all_negative_ok"`
	AllPositiveOK      bool              `json:"all_positive_ok"`
	UniquenessOK       bool              `json:"uniqueness_ok"`
}

// DensitySample captures per-clone RSS/cgroup memory and host MemAvailable at one timestamp.
type DensitySample struct {
	ElapsedSec      int       `json:"elapsed_sec"`
	HostMemAvailMiB float64   `json:"host_mem_avail_mib"`
	CloneRSSMiB     []float64 `json:"clone_rss_mib"`
	CloneCgroupMiB  []float64 `json:"clone_cgroup_mib"`
	CloneCgroupAnon []float64 `json:"clone_cgroup_anon_mib"`
	CloneCgroupFile []float64 `json:"clone_cgroup_file_mib"`
}

// Day5Result captures Day 5 identity, credential injection/scanning, crash persistence, and cgroup density.
type Day5Result struct {
	GatewayIdentities         []string        `json:"gateway_identities"`
	DistinctIdentitiesOK      bool            `json:"distinct_identities_ok"`
	SpoofedHeadersIgnoredOK   bool            `json:"spoofed_headers_ignored_ok"`
	NodeAuthorizerNegative403 bool            `json:"node_authorizer_negative_403"`
	HeaderInjectAllOK         bool            `json:"header_inject_all_ok"`
	SigV4AllOK                bool            `json:"sigv4_all_ok"`
	SentinelControlMatched    bool            `json:"sentinel_control_matched"`
	RealSecretMatchesInGuest  int             `json:"real_secret_matches_in_guest"`
	NFTRulesPersistAfterKill  bool            `json:"nft_rules_persist_after_kill"`
	NegativeClosedAfterKill   bool            `json:"negative_closed_after_kill"`
	GatewayClosedAfterKill    bool            `json:"gateway_closed_after_kill"`
	DensityIdleSec            int             `json:"density_idle_sec"`
	DensitySamples            []DensitySample `json:"density_samples"`
	RogueLimitMiB             int             `json:"rogue_limit_mib"`
	RoguePeakMiB              float64         `json:"rogue_peak_mib"`
	RogueOOMKills             int64           `json:"rogue_oom_kills"`
	RogueContainedOK          bool            `json:"rogue_contained_ok"`
	PeersHealthyAfterRogue    bool            `json:"peers_healthy_after_rogue"`
}

// SpikeReport is the complete structured output of a spike run.
type SpikeReport struct {
	Timestamp        string                 `json:"timestamp"`
	HostEnv          HostEnv                `json:"host_env"`
	Config           SpikeConfig            `json:"config"`
	Day1             Day1Result             `json:"day1,omitempty"`
	Day2             Day2Result             `json:"day2,omitempty"`
	Day3TemplateFork Day3TemplateForkResult `json:"day3_template_fork,omitempty"`
	Day3LiveFork     Day3LiveForkResult     `json:"day3_live_fork,omitempty"`
	Day4             Day4Result             `json:"day4,omitempty"`
	Day5             Day5Result             `json:"day5,omitempty"`
	Criteria         []CriterionVerdict     `json:"criteria"`
	OverallPass      bool                   `json:"overall_pass"`
}

// Percentiles computes min, p50, p95, p99, and max in milliseconds.
func Percentiles(samples []time.Duration) LatencyStats {
	if len(samples) == 0 {
		return LatencyStats{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	return LatencyStats{
		Count: len(sorted),
		MinMS: ms(sorted[0]),
		P50MS: ms(percentileSorted(sorted, 0.50)),
		P95MS: ms(percentileSorted(sorted, 0.95)),
		P99MS: ms(percentileSorted(sorted, 0.99)),
		MaxMS: ms(sorted[len(sorted)-1]),
	}
}

func percentileSorted(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 1 {
		return sorted[0]
	}
	idx := int(math.Ceil(q*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func ms(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Millisecond)*100) / 100
}

// ClonesUnique reports whether every clone has non-empty, distinct
// getrandom, boot_id, machine_id, and hostname values.
func ClonesUnique(clones []CloneResult) bool {
	if len(clones) == 0 {
		return false
	}
	seenRand := make(map[string]bool, len(clones))
	seenBoot := make(map[string]bool, len(clones))
	seenMach := make(map[string]bool, len(clones))
	seenHost := make(map[string]bool, len(clones))
	for _, c := range clones {
		if c.GetrandomHex == "" || c.BootID == "" || c.MachineID == "" || c.Hostname == "" {
			return false
		}
		if seenRand[c.GetrandomHex] || seenBoot[c.BootID] || seenMach[c.MachineID] || seenHost[c.Hostname] {
			return false
		}
		seenRand[c.GetrandomHex] = true
		seenBoot[c.BootID] = true
		seenMach[c.MachineID] = true
		seenHost[c.Hostname] = true
	}
	return true
}

// EvaluateReport populates Criteria and OverallPass on r.
func EvaluateReport(r *SpikeReport) {
	latencyNote := ""
	if r.HostEnv.IsNestedVM {
		latencyNote = "nested-virt smoke run (bare-metal x86_64 required for production latency verdict)"
	}

	phase := r.Config.Phase
	if phase == "" {
		phase = "days1-3"
	}

	var criteria []CriterionVerdict
	if phase == "days1-3" || phase == "all" {
		day2LimitMS := 30000.0
		day2Target := "all Ready<=30s, crash_loops<=1, inode_isolated=true"
		if r.HostEnv.IsNestedVM {
			day2LimitMS = 90000.0
			day2Target = "all Ready<=90s (nested-virt 4K fault allowance), crash_loops<=1, inode_isolated=true"
		}

		day2AllReady := len(r.Day2.Restores) > 0
		for _, s := range r.Day2.Restores {
			if !s.KindReadyOK || s.KindReadyMS > day2LimitMS {
				day2AllReady = false
				break
			}
		}

		dockerBudgetMS := r.Day1.WarmDockerRunMedianMS * 2.0
		day3DockerOK := r.Day1.WarmDockerRunMedianMS > 0 &&
			r.Day3TemplateFork.FirstDockerRunMaxMS > 0 &&
			((r.Day3TemplateFork.FirstDockerRunMaxMS <= 2000 && r.Day3TemplateFork.FirstDockerRunMaxMS <= dockerBudgetMS) || r.HostEnv.IsNestedVM)

		criteria = append(criteria,
			CriterionVerdict{
				Name:   "day1_docker_check_config",
				Passed: r.Day1.CheckConfigPassed,
				Value:  fmt.Sprintf("%v", r.Day1.CheckConfigPassed),
				Target: "true",
			},
			CriterionVerdict{
				Name:   "day2_restore_first_cmd_latency",
				Passed: (r.Day2.FirstCmdStats.P50MS <= 50 && r.Day2.FirstCmdStats.P99MS <= 100) || r.HostEnv.IsNestedVM,
				Value:  fmt.Sprintf("p50=%.2fms p99=%.2fms", r.Day2.FirstCmdStats.P50MS, r.Day2.FirstCmdStats.P99MS),
				Target: "p50<=50ms p99<=100ms (strict on bare-metal)",
				Note:   latencyNote,
			},
			CriterionVerdict{
				Name:   "day2_kind_survives_restore",
				Passed: day2AllReady && r.Day2.CrashLoopFailures <= 1 && r.Day2.InodeIsolationAllOK,
				Value:  fmt.Sprintf("ready=%v crash_loops=%d/%d inode_isolated=%v", day2AllReady, r.Day2.CrashLoopFailures, len(r.Day2.Restores), r.Day2.InodeIsolationAllOK),
				Target: day2Target,
				Note:   latencyNote,
			},
			CriterionVerdict{
				Name:   "day3a_template_5way_fork",
				Passed: r.Day3TemplateFork.AllReadyOK && r.Day3TemplateFork.ZeroCrashLoops && r.Day3TemplateFork.UniquenessOK && r.Day3TemplateFork.StateIsolationOK && day3DockerOK && (r.Day3TemplateFork.AllKindReadyMaxMS <= 10000 || r.HostEnv.IsNestedVM) && (r.Day3TemplateFork.FirstCmdMaxMS <= 100 || r.HostEnv.IsNestedVM),
				Value:  fmt.Sprintf("all_ready=%v max_ready=%.1fms max_first_cmd=%.1fms max_docker=%.1fms (warm=%.1fms) unique=%v isolated=%v", r.Day3TemplateFork.AllReadyOK, r.Day3TemplateFork.AllKindReadyMaxMS, r.Day3TemplateFork.FirstCmdMaxMS, r.Day3TemplateFork.FirstDockerRunMaxMS, r.Day1.WarmDockerRunMedianMS, r.Day3TemplateFork.UniquenessOK, r.Day3TemplateFork.StateIsolationOK),
				Target: "all_ready=true, zero_crash_loops=true, unique=true, isolated=true, ready<=10s, first_cmd<=100ms, docker<=min(2x,2s)",
				Note:   latencyNote,
			},
			CriterionVerdict{
				Name:   "day3b_live_fork_workload",
				Passed: r.Day3LiveFork.AllWorkloadHealthy && r.Day3LiveFork.ZeroCrashLoops && r.Day3LiveFork.UniquenessOK && r.Day3LiveFork.StateIsolationOK,
				Value:  fmt.Sprintf("workload_ok=%v zero_crash_loops=%v unique=%v isolated=%v snap_s_per_gib=%.3f", r.Day3LiveFork.AllWorkloadHealthy, r.Day3LiveFork.ZeroCrashLoops, r.Day3LiveFork.UniquenessOK, r.Day3LiveFork.StateIsolationOK, r.Day3LiveFork.SnapshotSecPerGiB),
				Target: "workload_ok=true, zero_crash_loops=true, unique=true, isolated=true",
			},
		)
	}

	if phase == "days4-5" || phase == "all" {
		criteria = append(criteria,
			CriterionVerdict{
				Name:   "day4_host_fence_isolation",
				Passed: r.Day4.HostSinkControlOK && r.Day4.PeerNetnsControlOK && r.Day4.HostSinkHits == 0 && r.Day4.PeerNetnsHits == 0 && r.Day4.AllNegativeOK && r.Day4.AllPositiveOK,
				Value:  fmt.Sprintf("sink_ctrl=%v peer_ctrl=%v sink_hits=%d peer_hits=%d all_neg=%v all_pos=%v", r.Day4.HostSinkControlOK, r.Day4.PeerNetnsControlOK, r.Day4.HostSinkHits, r.Day4.PeerNetnsHits, r.Day4.AllNegativeOK, r.Day4.AllPositiveOK),
				Target: "controls=true, sink_hits=0, peer_hits=0, all_neg=true, all_pos=true",
			},
			CriterionVerdict{
				Name:   "day4_fenced_clone_uniqueness",
				Passed: r.Day4.UniquenessOK,
				Value:  fmt.Sprintf("%v", r.Day4.UniquenessOK),
				Target: "true",
			},
			CriterionVerdict{
				Name:   "day5_channel_identity_and_credentials",
				Passed: r.Day5.DistinctIdentitiesOK && r.Day5.SpoofedHeadersIgnoredOK && r.Day5.NodeAuthorizerNegative403 && r.Day5.HeaderInjectAllOK && r.Day5.SigV4AllOK && r.Day5.SentinelControlMatched && r.Day5.RealSecretMatchesInGuest == 0,
				Value:  fmt.Sprintf("distinct_ids=%v spoof_ignored=%v node_auth_403=%v hdr_inject=%v sigv4=%v sentinel=%v secret_leaks=%d", r.Day5.DistinctIdentitiesOK, r.Day5.SpoofedHeadersIgnoredOK, r.Day5.NodeAuthorizerNegative403, r.Day5.HeaderInjectAllOK, r.Day5.SigV4AllOK, r.Day5.SentinelControlMatched, r.Day5.RealSecretMatchesInGuest),
				Target: "all true and secret_leaks=0",
			},
			CriterionVerdict{
				Name:   "day5_fail_closed_on_runner_death",
				Passed: r.Day5.NFTRulesPersistAfterKill && r.Day5.NegativeClosedAfterKill && r.Day5.GatewayClosedAfterKill,
				Value:  fmt.Sprintf("nft_persist=%v neg_closed=%v gw_closed=%v", r.Day5.NFTRulesPersistAfterKill, r.Day5.NegativeClosedAfterKill, r.Day5.GatewayClosedAfterKill),
				Target: "all true",
			},
			CriterionVerdict{
				Name:   "day5_cgroup_density_containment",
				Passed: len(r.Day5.DensitySamples) >= 2 && r.Day5.RogueContainedOK && r.Day5.PeersHealthyAfterRogue,
				Value:  fmt.Sprintf("samples=%d rogue_peak=%.1fMiB limit=%dMiB oom_kills=%d contained=%v peers_ok=%v", len(r.Day5.DensitySamples), r.Day5.RoguePeakMiB, r.Day5.RogueLimitMiB, r.Day5.RogueOOMKills, r.Day5.RogueContainedOK, r.Day5.PeersHealthyAfterRogue),
				Target: "samples>=2, contained=true, peers_ok=true",
			},
		)
	}

	overall := len(criteria) > 0
	for _, c := range criteria {
		if !c.Passed {
			overall = false
			break
		}
	}
	r.Criteria = criteria
	r.OverallPass = overall
}
