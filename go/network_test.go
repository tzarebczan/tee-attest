package teeattest

// Real Intel DCAP and NVIDIA JWKS, off by default: TEE_ATTEST_NETWORK=1 go test -run Network ./...

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
)

func sorted(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }

func needNetwork(t *testing.T) {
	if os.Getenv("TEE_ATTEST_NETWORK") != "1" {
		t.Skip("set TEE_ATTEST_NETWORK=1 to reach Intel PCS and NVIDIA")
	}
}

func TestNetworkDCAPOnRecordedQuotes(t *testing.T) {
	needNetwork(t)
	v := NewDCAPVerifier(DCAPOptions{})
	for _, file := range []string{"live-near.json", "live-venice.json"} {
		var vec liveVector
		loadVector(t, file, &vec)
		for _, c := range vec.Cases {
			var r RawReport
			_ = json.Unmarshal(c.Report, &r)
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			facts, err := v.TDXQuote(ctx, r.IntelQuote)
			cancel()
			if err != nil {
				t.Fatalf("%s %s: %v", file, c.Role, err)
			}
			q := c.QuoteFacts
			if facts.TCBStatus != q.TCBStatus || !slices.Equal(sorted(facts.AdvisoryIDs), sorted(q.AdvisoryIDs)) || facts.DebugEnabled != q.DebugEnabled || toHex(facts.ReportData) != q.ReportData ||
				toHex(facts.MrTD) != q.MrTD || toHex(facts.MrConfigID) != q.MrConfigID || toHex(facts.RtMr3) != q.RtMr3 {
				t.Errorf("%s %s: facts differ: %+v", file, c.Role, facts)
			}
			t.Logf("%s %s: tcb %s advisories %v", file, c.Role, facts.TCBStatus, facts.AdvisoryIDs)
		}
	}
	// A quote with one byte of its body changed fails Intel's checks (a failed check, not unavailable).
	var vec liveVector
	loadVector(t, "live-near.json", &vec)
	var r RawReport
	_ = json.Unmarshal(vec.Cases[0].Report, &r)
	raw := must(fromHex(r.IntelQuote))
	raw[48+200] ^= 1
	_, err := v.TDXQuote(context.Background(), toHex(raw))
	if err == nil || CodeOf(err) == CodeVerifierUnavailable {
		t.Fatalf("tampered quote: %v", err)
	}
	// Unreachable collateral is verifier_unavailable.
	down := NewDCAPVerifier(DCAPOptions{PCSURL: "http://127.0.0.1:1", CollateralTTL: -1})
	_, err = down.TDXQuote(context.Background(), r.IntelQuote)
	if CodeOf(err) != CodeVerifierUnavailable {
		t.Fatalf("unreachable PCS: %v", err)
	}
}

func TestNetworkDCAPConcurrentColdMisses(t *testing.T) {
	needNetwork(t)
	var vec liveVector
	loadVector(t, "live-near.json", &vec)
	var r RawReport
	_ = json.Unmarshal(vec.Cases[0].Report, &r)
	v := NewDCAPVerifier(DCAPOptions{})
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Go(func() {
			_, err := v.TDXQuote(context.Background(), r.IntelQuote)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestNetworkNVIDIAJWKS(t *testing.T) {
	needNetwork(t)
	v := NewNRASVerifier(NRASOptions{})
	keys, err := v.fetchJWKS(context.Background())
	if err != nil || len(keys.byKid) == 0 {
		t.Fatalf("%v", err)
	}
}
