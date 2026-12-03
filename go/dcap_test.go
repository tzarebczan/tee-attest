package teeattest

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-tdx-guest/pcs"
)

// Deterministic TCB appraisal: Intel QVL's convergence of the platform, TDX module and QE
// levels, from hand-built collateral (no network).

func comps(svns ...byte) []pcs.TcbComponent {
	out := make([]pcs.TcbComponent, len(svns))
	for i, s := range svns {
		out[i] = pcs.TcbComponent{Svn: s}
	}
	return out
}

func repeat(b byte, n int) []byte { return []byte(strings.Repeat(string([]byte{b}), n)) }

// platformLevel requires SGX components all >= sgx, PCE SVN >= 10 and TDX components all >= tdx.
func platformLevel(sgx, tdx byte, status string, advisories ...string) pcs.TcbLevel {
	return pcs.TcbLevel{
		Tcb:         pcs.Tcb{SgxTcbcomponents: comps(repeat(sgx, 16)...), Pcesvn: 10, TdxTcbcomponents: comps(repeat(tdx, 16)...)},
		TcbStatus:   pcs.TcbComponentStatus(status),
		AdvisoryIDs: advisories,
	}
}

func moduleLevel(isvsvn uint32, status string, advisories ...string) pcs.TcbLevel {
	return pcs.TcbLevel{Tcb: pcs.Tcb{Isvsvn: isvsvn}, TcbStatus: pcs.TcbComponentStatus(status), AdvisoryIDs: advisories}
}

func qeLevel(isvsvn uint32, status string, advisories ...string) pcs.TcbLevel {
	return moduleLevel(isvsvn, status, advisories...)
}

// teeSvn is a TEE_TCB_SVN: module ISVSVN, module version, then the rest at rest.
func teeSvn(moduleIsvSvn, moduleVersion, rest byte) []byte {
	s := repeat(rest, 16)
	s[0], s[1] = moduleIsvSvn, moduleVersion
	return s
}

// baseInput: a platform at SVN 5 everywhere, module TDX_03 at ISVSVN 5, QE at ISVSVN 8.
func baseInput() tcbInput {
	return tcbInput{
		TCBInfo: pcs.TcbInfo{
			ID: "TDX", Version: 3,
			TcbLevels: []pcs.TcbLevel{
				platformLevel(5, 5, tcbUpToDate),
				platformLevel(3, 3, tcbOutOfDate, "INTEL-SA-PLATFORM"),
			},
			TdxModuleIdentities: []pcs.TdxModuleIdentity{{ID: "TDX_03", TcbLevels: []pcs.TcbLevel{
				moduleLevel(5, tcbUpToDate),
				moduleLevel(2, tcbOutOfDate, "INTEL-SA-MODULE"),
			}}},
		},
		QELevels:  []pcs.TcbLevel{qeLevel(8, tcbUpToDate), qeLevel(4, tcbOutOfDate, "INTEL-SA-QE")},
		CPUSvn:    repeat(5, 16),
		PCESvn:    10,
		TeeTCBSvn: teeSvn(5, 3, 5),
		QEIsvSvn:  8,
	}
}

func TestAppraiseTCBPlatformModuleQE(t *testing.T) {
	cases := []struct {
		name       string
		edit       func(*tcbInput)
		status     string
		advisories []string
		fails      string
	}{
		{name: "all current", edit: func(*tcbInput) {}, status: tcbUpToDate},
		{
			// The pinned go-tdx-guest replaces the platform level with the module level when
			// TEE_TCB_SVN[1] > 0; this platform is out of date while module and QE are current.
			name:       "out-of-date platform under a current module stays out of date",
			edit:       func(in *tcbInput) { in.CPUSvn = repeat(4, 16) },
			status:     tcbOutOfDate,
			advisories: []string{"INTEL-SA-PLATFORM"},
		},
		{
			name:       "out-of-date module",
			edit:       func(in *tcbInput) { in.TeeTCBSvn = teeSvn(3, 3, 5) },
			status:     tcbOutOfDate,
			advisories: []string{"INTEL-SA-MODULE"},
		},
		{
			name:       "out-of-date QE",
			edit:       func(in *tcbInput) { in.QEIsvSvn = 5 },
			status:     tcbOutOfDate,
			advisories: []string{"INTEL-SA-QE"},
		},
		{
			name: "advisories of every level are kept, in order",
			edit: func(in *tcbInput) {
				in.CPUSvn, in.TeeTCBSvn, in.QEIsvSvn = repeat(4, 16), teeSvn(3, 3, 5), 5
			},
			status:     tcbOutOfDate,
			advisories: []string{"INTEL-SA-PLATFORM", "INTEL-SA-MODULE", "INTEL-SA-QE"},
		},
		{
			name: "configuration needed platform with an out-of-date QE",
			edit: func(in *tcbInput) {
				in.TCBInfo.TcbLevels[0].TcbStatus = tcbConfigurationNeeded
				in.QEIsvSvn = 5
			},
			status:     tcbOutOfDateConfigurationNeeded,
			advisories: []string{"INTEL-SA-QE"},
		},
		{
			name: "module version 0 leaves components 0 and 1 to the platform level",
			edit: func(in *tcbInput) {
				in.TeeTCBSvn = teeSvn(5, 0, 5)
				in.TCBInfo.TdxModuleIdentities = nil
				in.TCBInfo.TcbLevels[0].Tcb.TdxTcbcomponents[1].Svn = 0
			},
			status: tcbUpToDate,
		},
		{
			name: "module version 0: component 0 is judged by the platform level",
			edit: func(in *tcbInput) {
				in.TeeTCBSvn = teeSvn(4, 0, 5)
				in.TCBInfo.TcbLevels[0].Tcb.TdxTcbcomponents[1].Svn = 0
				in.TCBInfo.TcbLevels[1].Tcb.TdxTcbcomponents[1].Svn = 0
			},
			status:     tcbOutOfDate,
			advisories: []string{"INTEL-SA-PLATFORM"},
		},
		{
			name: "levels are matched highest first whatever the JSON order",
			edit: func(in *tcbInput) {
				l := in.TCBInfo.TcbLevels
				in.TCBInfo.TcbLevels = []pcs.TcbLevel{l[1], l[0]}
			},
			status: tcbUpToDate,
		},
		{name: "revoked platform", edit: func(in *tcbInput) { in.TCBInfo.TcbLevels[0].TcbStatus = tcbRevoked }, fails: "Revoked"},
		{name: "revoked module", edit: func(in *tcbInput) { in.TCBInfo.TdxModuleIdentities[0].TcbLevels[0].TcbStatus = tcbRevoked }, fails: "Revoked"},
		{name: "revoked QE", edit: func(in *tcbInput) { in.QELevels[0].TcbStatus = tcbRevoked }, fails: "Revoked"},
		{name: "QE lookup fails (below every QE level)", edit: func(in *tcbInput) { in.QEIsvSvn = 1 }, fails: "no matching QE TCB level"},
		{name: "no QE levels at all", edit: func(in *tcbInput) { in.QELevels = nil }, fails: "no matching QE TCB level"},
		{name: "platform below every level", edit: func(in *tcbInput) { in.CPUSvn = repeat(1, 16) }, fails: "no matching TCB level"},
		{name: "no module identity for the version", edit: func(in *tcbInput) { in.TeeTCBSvn = teeSvn(5, 4, 5) }, fails: "TDX_04"},
		{name: "module below every module level", edit: func(in *tcbInput) { in.TeeTCBSvn = teeSvn(1, 3, 5) }, fails: "below every"},
		{
			name:  "a status the module identity may not carry",
			edit:  func(in *tcbInput) { in.TCBInfo.TdxModuleIdentities[0].TcbLevels[0].TcbStatus = tcbSWHardeningNeeded },
			fails: "unrecognized",
		},
		{
			name:  "a component count mismatch",
			edit:  func(in *tcbInput) { in.CPUSvn = repeat(5, 15) },
			fails: "count mismatch",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := baseInput()
			c.edit(&in)
			got, err := appraiseTCB(in)
			if c.fails != "" {
				if err == nil || !strings.Contains(err.Error(), c.fails) {
					t.Fatalf("want an error with %q, got %+v %v", c.fails, got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := c.advisories
			if want == nil {
				want = []string{}
			}
			if got.Status != c.status || !slices.Equal(got.AdvisoryIDs, want) {
				t.Fatalf("got %s %v, want %s %v", got.Status, got.AdvisoryIDs, c.status, want)
			}
		})
	}
}

func TestAppraiseTCBRelaunch(t *testing.T) {
	// A TD 1.5 launched on an out-of-date module whose current module is up to date.
	in := baseInput()
	in.TeeTCBSvn = teeSvn(3, 3, 5)
	in.TeeTCBSvn2 = teeSvn(5, 3, 5)
	got, err := appraiseTCB(in)
	if err != nil || got.Status != tcbTDRelaunchAdvised || !slices.Equal(got.AdvisoryIDs, []string{"INTEL-SA-MODULE"}) {
		t.Fatalf("%+v %v", got, err)
	}
	// Both out of date: no relaunch advice.
	in.TeeTCBSvn2 = teeSvn(3, 3, 5)
	if got, err := appraiseTCB(in); err != nil || got.Status != tcbOutOfDate {
		t.Fatalf("%+v %v", got, err)
	}
	// A current TCB that cannot be appraised fails closed.
	in.TeeTCBSvn2 = teeSvn(1, 3, 5)
	if _, err := appraiseTCB(in); err == nil {
		t.Fatal("unappraisable current TCB accepted")
	}
	// A revoked current TCB fails even when the launch TCB is fine.
	in = baseInput()
	in.TeeTCBSvn2 = teeSvn(5, 3, 5)
	in.TCBInfo.TdxModuleIdentities[0].TcbLevels[0].TcbStatus = tcbRevoked
	in.TeeTCBSvn = teeSvn(5, 3, 5)
	if _, err := appraiseTCB(in); err == nil {
		t.Fatal("revoked current TCB accepted")
	}
}

func TestConvergeAndRelaunchMatchIntel(t *testing.T) {
	for _, c := range [][3]string{
		{tcbUpToDate, tcbUpToDate, tcbUpToDate},
		{tcbUpToDate, tcbOutOfDate, tcbOutOfDate},
		{tcbSWHardeningNeeded, tcbOutOfDate, tcbOutOfDate},
		{tcbConfigurationNeeded, tcbOutOfDate, tcbOutOfDateConfigurationNeeded},
		{tcbConfigurationAndSWHardeningNeeded, tcbOutOfDate, tcbOutOfDateConfigurationNeeded},
		{tcbOutOfDateConfigurationNeeded, tcbOutOfDate, tcbOutOfDateConfigurationNeeded},
		{tcbSWHardeningNeeded, tcbUpToDate, tcbSWHardeningNeeded},
		{tcbUpToDate, tcbConfigurationNeeded, tcbUpToDate},
		{tcbUpToDate, tcbRevoked, tcbRevoked},
		{tcbOutOfDate, tcbUpToDate, tcbOutOfDate},
	} {
		if got := convergeTCBStatus(c[0], c[1]); got != c[2] {
			t.Errorf("converge(%s, %s) = %s, want %s", c[0], c[1], got, c[2])
		}
	}
	for _, c := range [][3]string{
		{tcbOutOfDate, tcbUpToDate, tcbTDRelaunchAdvised},
		{tcbOutOfDate, tcbSWHardeningNeeded, tcbTDRelaunchAdvised},
		{tcbOutOfDate, tcbConfigurationNeeded, tcbTDRelaunchAdvisedConfigurationNeeded},
		{tcbOutOfDateConfigurationNeeded, tcbUpToDate, tcbTDRelaunchAdvisedConfigurationNeeded},
		{tcbOutOfDate, tcbOutOfDate, tcbOutOfDate},
		{tcbOutOfDate, tcbRevoked, tcbOutOfDate},
		{tcbUpToDate, tcbUpToDate, tcbUpToDate},
		{tcbConfigurationNeeded, tcbUpToDate, tcbConfigurationNeeded},
	} {
		if got := checkForRelaunch(c[0], c[1]); got != c[2] {
			t.Errorf("relaunch(%s, %s) = %s, want %s", c[0], c[1], got, c[2])
		}
	}
}
