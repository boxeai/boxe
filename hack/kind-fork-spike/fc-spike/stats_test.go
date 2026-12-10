package main

import (
	"testing"
	"time"
)

func TestPercentiles(t *testing.T) {
	samples := make([]time.Duration, 100)
	for i := range samples {
		samples[i] = time.Duration(i+1) * time.Millisecond
	}
	got := Percentiles(samples)
	if got.Count != 100 {
		t.Fatalf("Count = %d, want 100", got.Count)
	}
	if got.MinMS != 1 || got.P50MS != 50 || got.P95MS != 95 || got.P99MS != 99 || got.MaxMS != 100 {
		t.Fatalf("unexpected percentiles: %+v", got)
	}
}

func TestClonesUnique(t *testing.T) {
	okClones := []CloneResult{
		{CloneID: 1, GetrandomHex: "aa", BootID: "b1", MachineID: "m1", Hostname: "h1"},
		{CloneID: 2, GetrandomHex: "bb", BootID: "b2", MachineID: "m2", Hostname: "h2"},
	}
	if !ClonesUnique(okClones) {
		t.Fatal("expected distinct clones to pass")
	}

	dupBoot := []CloneResult{
		{CloneID: 1, GetrandomHex: "aa", BootID: "same", MachineID: "m1", Hostname: "h1"},
		{CloneID: 2, GetrandomHex: "bb", BootID: "same", MachineID: "m2", Hostname: "h2"},
	}
	if ClonesUnique(dupBoot) {
		t.Fatal("expected duplicate boot_id to fail")
	}

	emptyField := []CloneResult{
		{CloneID: 1, GetrandomHex: "aa", BootID: "", MachineID: "m1", Hostname: "h1"},
	}
	if ClonesUnique(emptyField) {
		t.Fatal("expected empty boot_id to fail")
	}
}

func TestEvaluateReport(t *testing.T) {
	r := SpikeReport{
		HostEnv: HostEnv{IsNestedVM: false},
		Day1: Day1Result{
			CheckConfigPassed:     true,
			WarmDockerRunMedianMS: 300,
		},
		Day2: Day2Result{
			FirstCmdStats:       LatencyStats{P50MS: 20, P99MS: 60},
			Restores:            []RestoreSample{{Iter: 1, KindReadyOK: true, KindReadyMS: 1200}},
			CrashLoopFailures:   0,
			InodeIsolationAllOK: true,
		},
		Day3TemplateFork: Day3TemplateForkResult{
			FirstCmdMaxMS:       55,
			FirstDockerRunMaxMS: 500,
			AllKindReadyMaxMS:   2500,
			AllReadyOK:          true,
			ZeroCrashLoops:      true,
			UniquenessOK:        true,
			StateIsolationOK:    true,
		},
		Day3LiveFork: Day3LiveForkResult{
			AllWorkloadHealthy: true,
			ZeroCrashLoops:     true,
			UniquenessOK:       true,
			StateIsolationOK:   true,
			SnapshotSecPerGiB:  0.85,
		},
	}
	EvaluateReport(&r)
	if !r.OverallPass {
		t.Fatalf("expected bare-metal report to pass: %+v", r.Criteria)
	}

	r.Day2.FirstCmdStats.P99MS = 140
	EvaluateReport(&r)
	if r.OverallPass {
		t.Fatal("expected bare-metal p99 > 100ms to fail")
	}

	r.HostEnv.IsNestedVM = true
	r.Day2.Restores[0].KindReadyMS = 45000
	r.Day3TemplateFork.FirstDockerRunMaxMS = 5000
	EvaluateReport(&r)
	if !r.OverallPass {
		t.Fatalf("expected nested-virt smoke run to pass functional criteria despite latency: %+v", r.Criteria)
	}

	d45 := SpikeReport{
		Config: SpikeConfig{Phase: "days4-5"},
		Day4: Day4Result{
			HostSinkControlOK:  true,
			PeerNetnsControlOK: true,
			AllNegativeOK:      true,
			AllPositiveOK:      true,
			UniquenessOK:       true,
		},
		Day5: Day5Result{
			DistinctIdentitiesOK:      true,
			SpoofedHeadersIgnoredOK:   true,
			NodeAuthorizerNegative403: true,
			HeaderInjectAllOK:         true,
			SigV4AllOK:                true,
			SentinelControlMatched:    true,
			RealSecretMatchesInGuest:  0,
			NFTRulesPersistAfterKill:  true,
			NegativeClosedAfterKill:   true,
			GatewayClosedAfterKill:    true,
			DensitySamples:            []DensitySample{{ElapsedSec: 0}, {ElapsedSec: 600}},
			RogueContainedOK:          true,
			PeersHealthyAfterRogue:    true,
		},
	}
	EvaluateReport(&d45)
	if !d45.OverallPass {
		t.Fatalf("expected valid Days 4-5 report to pass: %+v", d45.Criteria)
	}
	d45.Day5.RealSecretMatchesInGuest = 1
	EvaluateReport(&d45)
	if d45.OverallPass {
		t.Fatal("expected secret leak in Guest to fail Days 4-5 report")
	}
}
