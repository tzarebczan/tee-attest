package teeattest

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type liveVector struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Nonce    string `json:"nonce"`
	Cases    []struct {
		Role       Role            `json:"role"`
		Report     json.RawMessage `json:"report"`
		QuoteFacts struct {
			TCBStatus    string   `json:"tcb_status"`
			AdvisoryIDs  []string `json:"advisory_ids"`
			DebugEnabled bool     `json:"debug_enabled"`
			ReportData   string   `json:"report_data"`
			MrTD         string   `json:"mr_td"`
			MrConfigID   string   `json:"mr_config_id"`
			RtMr3        string   `json:"rt_mr3"`
		} `json:"quote_facts"`
		Expected struct {
			RTMR3       string `json:"rtmr3"`
			ComposeHash string `json:"compose_hash"`
		} `json:"expected"`
	} `json:"cases"`
}

// factsVerifiers stubs the quote verifier with recorded facts and the GPU verifier with a nonce comparison.
type factsVerifiers struct{ facts QuoteFacts }

func (f factsVerifiers) TDXQuote(context.Context, string) (QuoteFacts, error) { return f.facts, nil }
func (f factsVerifiers) GPUEvidence(_ context.Context, payload, nonce string) (GPUVerdict, error) {
	var e struct{ Nonce string }
	_ = json.Unmarshal([]byte(payload), &e)
	return GPUVerdict{e.Nonce == nonce, "stub"}, nil
}

func TestLiveVectors(t *testing.T) {
	for _, file := range []string{"live-venice.json", "live-near.json"} {
		var v liveVector
		loadVector(t, file, &v)
		if len(v.Cases) == 0 {
			t.Fatalf("%s: no cases", file)
		}
		for _, c := range v.Cases {
			q := c.QuoteFacts
			ver := factsVerifiers{QuoteFacts{TCBStatus: q.TCBStatus, AdvisoryIDs: q.AdvisoryIDs, DebugEnabled: q.DebugEnabled,
				ReportData: must(fromHex(q.ReportData)), MrTD: must(fromHex(q.MrTD)), MrConfigID: must(fromHex(q.MrConfigID)), RtMr3: must(fromHex(q.RtMr3))}}
			decode := func() *RawReport {
				var r RawReport
				if err := json.Unmarshal(c.Report, &r); err != nil {
					t.Fatal(err)
				}
				return &r
			}
			name := file + "/" + string(c.Role)
			t.Run(name+"/passes every check", func(t *testing.T) {
				e, err := VerifyEnclave(context.Background(), decode(), EnclaveContext{Role: c.Role, Nonce: v.Nonce}, ver, DefaultPolicy())
				if err != nil {
					t.Fatal(err)
				}
				for _, ch := range e.Checks {
					if !ch.OK {
						t.Errorf("check %s failed: %s", ch.Name, ch.Detail)
					}
				}
				if !e.OK || e.Measurements.ComposeHash != c.Expected.ComposeHash {
					t.Errorf("ok=%v compose=%s want %s", e.OK, e.Measurements.ComposeHash, c.Expected.ComposeHash)
				}
				wantChecks := []string{"quote", "tcb", "no-debug", "nonce", "signer-binding"}
				if c.Role == RoleModel {
					wantChecks = append(wantChecks, "key-binding", "rtmr3", "compose", "gpu")
				} else {
					wantChecks = append(wantChecks, "rtmr3", "compose")
				}
				var got []string
				for _, ch := range e.Checks {
					got = append(got, ch.Name)
				}
				if strings.Join(got, ",") != strings.Join(wantChecks, ",") {
					t.Errorf("checks %v, want %v", got, wantChecks)
				}
			})
			t.Run(name+"/fails nonce under another nonce", func(t *testing.T) {
				e, err := VerifyEnclave(context.Background(), decode(), EnclaveContext{Role: c.Role, Nonce: strings.Repeat("00", 32)}, ver, DefaultPolicy())
				if err != nil {
					t.Fatal(err)
				}
				if ch, _ := e.Check(CheckNonce); e.OK || ch.OK {
					t.Error("nonce check passed under another nonce")
				}
			})
			t.Run(name+"/fails rtmr3 when the log is edited", func(t *testing.T) {
				r := decode()
				var tcb map[string]json.RawMessage
				inTCB := isNullRaw(r.EventLog)
				logRaw := r.EventLog
				if inTCB {
					_ = json.Unmarshal(r.Info.TCBInfo, &tcb)
					logRaw = tcb["event_log"]
				}
				events, err := DecodeEventLog(logRaw)
				if err != nil {
					t.Fatal(err)
				}
				edited := false
				for i := range events {
					if events[i].IMR == 3 && events[i].Event == "compose-hash" {
						events[i].EventPayload = strings.Repeat("00", 32)
						events[i].Digest = ""
						edited = true
						break
					}
				}
				if !edited {
					t.Fatal("no compose-hash event")
				}
				if inTCB {
					tcb["event_log"] = must(json.Marshal(events))
					r.Info.TCBInfo = must(json.Marshal(tcb))
				} else {
					r.EventLog = must(json.Marshal(events))
				}
				e, err := VerifyEnclave(context.Background(), r, EnclaveContext{Role: c.Role, Nonce: v.Nonce}, ver, DefaultPolicy())
				if err != nil {
					t.Fatal(err)
				}
				if ch, _ := e.Check(CheckRTMR3); ch.OK {
					t.Error("rtmr3 passed with an edited log")
				}
			})
		}
	}
}

func TestFakeEnclaveChecks(t *testing.T) {
	ctx := context.Background()
	nonce := strings.Repeat("ab", 32)
	model := EnclaveContext{Role: RoleModel, Nonce: nonce}
	t.Run("passes", func(t *testing.T) {
		f := newFakeEnclave(t, "")
		e := must(VerifyEnclave(ctx, f.report(nonce, tweak{}), model, stubVerifiers{}, DefaultPolicy()))
		if !e.OK || e.SigningPublicKey != f.publicKey {
			t.Fatalf("%+v", e.Checks)
		}
	})
	t.Run("refuses a swapped encryption key", func(t *testing.T) {
		r := newFakeEnclave(t, "").report(nonce, tweak{})
		r.SigningPublicKey = newFakeEnclave(t, "").publicKey
		e := must(VerifyEnclave(ctx, r, model, stubVerifiers{}, DefaultPolicy()))
		if ch, _ := e.Check(CheckKeyBinding); ch.OK || e.OK {
			t.Fatal("swapped key accepted")
		}
	})
	t.Run("refuses debug enclaves and stale TCB unless allowed", func(t *testing.T) {
		f := newFakeEnclave(t, "")
		debug := must(VerifyEnclave(ctx, f.report(nonce, tweak{debug: true}), model, stubVerifiers{}, DefaultPolicy()))
		if ch, _ := debug.Check(CheckNoDebug); ch.OK {
			t.Fatal("debug accepted")
		}
		old := must(VerifyEnclave(ctx, f.report(nonce, tweak{tcbStatus: "OutOfDate"}), model, stubVerifiers{}, DefaultPolicy()))
		if old.OK {
			t.Fatal("OutOfDate accepted")
		}
		p := DefaultPolicy()
		p.AllowedTCBStatuses = []string{"UpToDate", "OutOfDate"}
		if !must(VerifyEnclave(ctx, f.report(nonce, tweak{tcbStatus: "OutOfDate"}), model, stubVerifiers{}, p)).OK {
			t.Fatal("allowed status rejected")
		}
	})
	t.Run("requires GPU evidence unless the policy says otherwise; optional checks", func(t *testing.T) {
		r := newFakeEnclave(t, "").report(nonce, tweak{})
		r.NvidiaPayload = json.RawMessage("null")
		if must(VerifyEnclave(ctx, r, model, stubVerifiers{}, DefaultPolicy())).OK {
			t.Fatal("no GPU evidence accepted")
		}
		p := DefaultPolicy()
		p.RequireGPU = false
		if !must(VerifyEnclave(ctx, r, model, stubVerifiers{}, p)).OK {
			t.Fatal("requireGpu=false rejected")
		}
		p = DefaultPolicy()
		p.OptionalChecks = []string{CheckGPU}
		e := must(VerifyEnclave(ctx, r, model, stubVerifiers{}, p))
		ch, _ := e.Check(CheckGPU)
		if !e.OK || ch.OK || !ch.Optional {
			t.Fatalf("optional gpu: %+v", ch)
		}
	})
	t.Run("a bad quote is a failed check, unreachable collateral an error", func(t *testing.T) {
		r := newFakeEnclave(t, "").report(nonce, tweak{})
		e := must(VerifyEnclave(ctx, r, model, stubVerifiers{quoteErr: errors.New("bad signature")}, DefaultPolicy()))
		if len(e.Checks) != 1 || e.Checks[0].Name != CheckQuote || e.Checks[0].OK {
			t.Fatalf("%+v", e.Checks)
		}
		_, err := VerifyEnclave(ctx, r, model, stubVerifiers{quoteErr: &Error{Code: CodeVerifierUnavailable, Message: "down", Retryable: true}}, DefaultPolicy())
		var te *Error
		if !errors.As(err, &te) || te.Code != CodeVerifierUnavailable || !te.Retryable {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a malformed event log fails rtmr3 and compose", func(t *testing.T) {
		r := newFakeEnclave(t, "").report(nonce, tweak{})
		r.EventLog = json.RawMessage(`"not json"`)
		e := must(VerifyEnclave(ctx, r, model, stubVerifiers{}, DefaultPolicy()))
		a, _ := e.Check(CheckRTMR3)
		b, _ := e.Check(CheckCompose)
		if a.OK || b.OK {
			t.Fatal("malformed log passed")
		}
	})
}

type tlsStub struct {
	stubVerifiers
	spki string
}

func (s tlsStub) TLSSPKI(context.Context, string) (string, error) { return s.spki, nil }

func TestGatewayTLSBinding(t *testing.T) {
	ctx := context.Background()
	nonce := strings.Repeat("cd", 32)
	f := newFakeEnclave(t, "")
	spki := strings.Repeat("ee", 32)
	r := f.report(nonce, tweak{})
	// Rebind report data to sha256(address ‖ spki), as a TLS-bound gateway does.
	var facts fakeFacts
	_ = json.Unmarshal(must(fromHex(r.IntelQuote)), &facts)
	facts.ReportData = SHA256Hex(append(must(fromHex(strip0x(f.address))), must(fromHex(spki))...)) + nonce
	r.IntelQuote = toHex(must(json.Marshal(facts)))
	r.TLSCertFingerprint = spki
	gw := EnclaveContext{Role: RoleGateway, Nonce: nonce, TLSHost: "gw.example"}
	e := must(VerifyEnclave(ctx, r, gw, tlsStub{spki: spki}, DefaultPolicy()))
	if !e.OK || e.TLSSPKISHA256 != spki {
		t.Fatalf("%+v", e.Checks)
	}
	if _, ok := e.Check(CheckKeyBinding); ok {
		t.Fatal("gateway has a key-binding check")
	}
	other := must(VerifyEnclave(ctx, r, gw, tlsStub{spki: strings.Repeat("ff", 32)}, DefaultPolicy()))
	if ch, _ := other.Check(CheckSignerBinding); ch.OK {
		t.Fatal("a different observed key passed")
	}
	// Without an observer, tls-observed fails but the claimed fingerprint binds.
	none := must(VerifyEnclave(ctx, r, gw, stubVerifiers{}, DefaultPolicy()))
	sb, _ := none.Check(CheckSignerBinding)
	to, _ := none.Check(CheckTLSObserved)
	if !sb.OK || to.OK {
		t.Fatalf("signer %v observed %v", sb, to)
	}
}
