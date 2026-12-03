package teeattest

// Intel DCAP quote verification with github.com/google/go-tdx-guest: the PCK chain to
// Intel's root, the QE report and quote signatures, collateral (TCB info, QE identity,
// CRLs) fetched from Intel's PCS and verified against Intel's signing chain. The TCB
// status is then appraised from that same authenticated collateral the way Intel's QVL
// does (platform, TDX module and QE levels converged; relaunch for TD 1.5), and the policy
// decides whether it is acceptable (the `tcb` check).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/verify"
	"golang.org/x/sync/singleflight"
)

// DCAPOptions configures the DCAP verifier.
type DCAPOptions struct {
	// PCSURL is the PCS/PCCS base. Default Intel's (IntelPCSURL); never a provider's.
	PCSURL string
	// CollateralTTL: fetched collateral is reused this long per URL. Default 1h; negative disables.
	CollateralTTL time.Duration
	// HTTPClient used for collateral. Default: a client with a 30s timeout.
	HTTPClient *http.Client
	// Now overrides the verification time (tests).
	Now func() time.Time
}

// DCAPVerifier verifies TDX quotes.
type DCAPVerifier struct {
	opts    DCAPOptions
	mu      sync.Mutex
	cache   map[string]cachedGet
	flights singleflight.Group
	client  *http.Client
}

type cachedGet struct {
	at     time.Time
	header map[string][]string
	body   []byte
}

// NewDCAPVerifier makes a verifier with collateral from Intel's PCS by default.
func NewDCAPVerifier(opts DCAPOptions) *DCAPVerifier {
	if opts.PCSURL == "" {
		opts.PCSURL = IntelPCSURL
	}
	opts.PCSURL = strings.TrimRight(opts.PCSURL, "/")
	if opts.CollateralTTL == 0 {
		opts.CollateralTTL = time.Hour
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &DCAPVerifier{opts: opts, cache: map[string]cachedGet{}, client: client}
}

// collateralGetter fetches collateral for one verification, rewriting Intel's PCS base to the
// configured one. It remembers whether any failure was the network's (not a verdict on the
// quote), and keeps the TCB info and QE identity bodies it handed out: those are the bodies
// the verifier authenticated, and the TCB levels are read from them afterwards.
type collateralGetter struct {
	v           *DCAPVerifier
	mu          sync.Mutex
	unavailable error
	tcbInfo     []byte
	qeIdentity  []byte
}

func (g *collateralGetter) Get(url string) (map[string][]string, []byte, error) {
	return g.GetContext(context.Background(), url)
}

func (g *collateralGetter) fail(err error) error {
	g.mu.Lock()
	if g.unavailable == nil {
		g.unavailable = err
	}
	g.mu.Unlock()
	return err
}

func (g *collateralGetter) GetContext(ctx context.Context, url string) (map[string][]string, []byte, error) {
	original := url
	if strings.HasPrefix(url, IntelPCSURL) {
		url = g.v.opts.PCSURL + strings.TrimPrefix(url, IntelPCSURL)
	}
	hit, err := g.v.get(ctx, url)
	if err != nil {
		var u unavailableErr
		if errors.As(err, &u) {
			return nil, nil, g.fail(u.error)
		}
		return nil, nil, err
	}
	g.mu.Lock()
	switch {
	case strings.HasPrefix(original, pcs.TdxBaseURL+"/tcb?"):
		g.tcbInfo = hit.body
	case original == pcs.QeIdentityURL():
		g.qeIdentity = hit.body
	}
	g.mu.Unlock()
	return hit.header, hit.body, nil
}

// unavailableErr marks a collateral failure that is the network's, not Intel's verdict.
type unavailableErr struct{ error }

// get fetches one collateral URL, reusing a fresh cached copy. Concurrent misses for one URL
// share one request.
func (v *DCAPVerifier) get(ctx context.Context, url string) (cachedGet, error) {
	if v.opts.CollateralTTL > 0 {
		v.mu.Lock()
		hit, ok := v.cache[url]
		v.mu.Unlock()
		if ok && time.Since(hit.at) < v.opts.CollateralTTL {
			return hit, nil
		}
	}
	ch := v.flights.DoChan(url, func() (any, error) {
		// The shared fetch is not bound to the first caller's context.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(fctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := v.client.Do(req)
		if err != nil {
			return nil, unavailableErr{fmt.Errorf("GET %s: %w", url, err)}
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if err != nil {
			return nil, unavailableErr{fmt.Errorf("GET %s: %w", url, err)}
		}
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			return nil, unavailableErr{fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)}
		}
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
		}
		hit := cachedGet{at: time.Now(), header: resp.Header, body: body}
		if v.opts.CollateralTTL > 0 {
			v.mu.Lock()
			v.cache[url] = hit
			v.mu.Unlock()
		}
		return hit, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return cachedGet{}, r.Err
		}
		return r.Val.(cachedGet), nil
	case <-ctx.Done():
		return cachedGet{}, unavailableErr{ctx.Err()}
	}
}

func isNetworkError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF)
}

// TDXQuote implements Verifiers.
func (v *DCAPVerifier) TDXQuote(ctx context.Context, quoteHex string) (QuoteFacts, error) {
	raw, err := fromHex(quoteHex)
	if err != nil {
		return QuoteFacts{}, errors.New("the quote is not hex")
	}
	quote, err := abi.QuoteToProto(raw)
	if err != nil {
		return QuoteFacts{}, fmt.Errorf("the quote does not parse: %w", err)
	}
	getter := &collateralGetter{v: v}
	opts := verify.DefaultOptions()
	opts.Getter = getter
	opts.GetCollateral = true
	opts.CheckRevocations = true
	// The library's own status check stops at the first non-UpToDate component and never says
	// which status it found; the status is appraised below from the same authenticated
	// collateral, and the policy decides (the tcb check).
	opts.DisableTcbStatusCheck = true
	if v.opts.Now != nil {
		t := v.opts.Now()
		opts.Now = &verify.TimeSet{PckCertChain: t, TcbInfo: t, QeIdentity: t, PckCrl: t, RootCaCrl: t}
	}
	unavailable := func(err error) error {
		return wrapError(CodeVerifierUnavailable, true, err, "Intel collateral unavailable: %v", err)
	}
	if err := verify.TdxQuoteContext(ctx, quote, opts); err != nil {
		if getter.unavailable != nil {
			return QuoteFacts{}, unavailable(getter.unavailable)
		}
		var crl verify.CRLUnavailableErr
		if errors.As(err, &crl) || isNetworkError(err) || ctx.Err() != nil {
			return QuoteFacts{}, unavailable(err)
		}
		return QuoteFacts{}, err
	}
	facts, err := tdFacts(quote)
	if err != nil {
		return QuoteFacts{}, err
	}
	in, err := tcbInputs(quote, getter)
	if err != nil {
		return QuoteFacts{}, fmt.Errorf("the TCB status could not be appraised: %w", err)
	}
	verdict, err := appraiseTCB(in)
	if err != nil {
		// Fail closed: a level that cannot be matched, an unknown status, or Revoked is a
		// failed quote, never a status the policy might accept.
		return QuoteFacts{}, fmt.Errorf("TCB appraisal failed: %w", err)
	}
	facts.TCBStatus = verdict.Status
	facts.AdvisoryIDs = verdict.AdvisoryIDs
	return facts, nil
}

// tcbInput is what TCB appraisal reads: Intel's authenticated TCB info and QE identity, and
// the platform's SVNs from the PCK certificate, the TD report and the QE report.
type tcbInput struct {
	TCBInfo    pcs.TcbInfo
	QELevels   []pcs.TcbLevel
	CPUSvn     []byte // PCK certificate SGX TCB components
	PCESvn     uint16
	TeeTCBSvn  []byte // the TD's launch TCB
	TeeTCBSvn2 []byte // TD 1.5: its current TCB; nil otherwise
	QEIsvSvn   uint32
}

func tcbInputs(quote any, g *collateralGetter) (tcbInput, error) {
	g.mu.Lock()
	tcbBody, qeBody := g.tcbInfo, g.qeIdentity
	g.mu.Unlock()
	if tcbBody == nil || qeBody == nil {
		return tcbInput{}, errors.New("the verified collateral was not seen")
	}
	var tcbInfo pcs.TdxTcbInfo
	if err := json.Unmarshal(tcbBody, &tcbInfo); err != nil {
		return tcbInput{}, fmt.Errorf("TCB info: %w", err)
	}
	var qe pcs.QeIdentity
	if err := json.Unmarshal(qeBody, &qe); err != nil {
		return tcbInput{}, fmt.Errorf("QE identity: %w", err)
	}
	chain, err := verify.ExtractChainFromQuote(quote)
	if err != nil {
		return tcbInput{}, err
	}
	exts, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		return tcbInput{}, err
	}
	in := tcbInput{TCBInfo: tcbInfo.TcbInfo, QELevels: qe.EnclaveIdentity.TcbLevels, CPUSvn: exts.TCB.CPUSvnComponents, PCESvn: exts.TCB.PCESvn}
	var signed interface {
		GetCertificationData() *pb.CertificationData
	}
	switch q := quote.(type) {
	case *pb.QuoteV4:
		in.TeeTCBSvn = q.GetTdQuoteBody().GetTeeTcbSvn()
		signed = q.GetSignedData()
	case *pb.QuoteV5:
		body := q.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5()
		in.TeeTCBSvn = body.GetTeeTcbSvn()
		in.TeeTCBSvn2 = body.GetTeeTcbSvn2()
		signed = q.GetSignedData()
	default:
		return tcbInput{}, fmt.Errorf("unsupported quote type %T", quote)
	}
	qeReport := signed.GetCertificationData().GetQeReportCertificationData().GetQeReport()
	if qeReport == nil {
		return tcbInput{}, errors.New("the quote carries no QE report")
	}
	in.QEIsvSvn = qeReport.GetIsvSvn()
	return in, nil
}

// TCBVerdict is the platform's converged TCB status.
type TCBVerdict struct {
	Status      string
	AdvisoryIDs []string
}

// TCB statuses as Intel QVL names them, including the two only a TD 1.5 can get.
const (
	tcbUpToDate                             = "UpToDate"
	tcbSWHardeningNeeded                    = "SWHardeningNeeded"
	tcbConfigurationNeeded                  = "ConfigurationNeeded"
	tcbConfigurationAndSWHardeningNeeded    = "ConfigurationAndSWHardeningNeeded"
	tcbOutOfDate                            = "OutOfDate"
	tcbOutOfDateConfigurationNeeded         = "OutOfDateConfigurationNeeded"
	tcbRevoked                              = "Revoked"
	tcbTDRelaunchAdvised                    = "TDRelaunchAdvised"
	tcbTDRelaunchAdvisedConfigurationNeeded = "TDRelaunchAdvisedConfigurationNeeded"
)

// The statuses Intel QVL accepts in each collateral structure; anything else fails closed.
var (
	tcbInfoStatuses    = []string{tcbUpToDate, tcbOutOfDate, tcbConfigurationNeeded, tcbRevoked, tcbOutOfDateConfigurationNeeded, tcbSWHardeningNeeded, tcbConfigurationAndSWHardeningNeeded}
	tdxModuleStatuses  = []string{tcbUpToDate, tcbOutOfDate, tcbRevoked}
	qeIdentityStatuses = []string{tcbUpToDate, tcbOutOfDate, tcbConfigurationNeeded, tcbRevoked, tcbOutOfDateConfigurationNeeded}
)

// convergeTCBStatus folds a component's status (the TDX module's or the QE's) into the
// platform's, like Intel QVL's convergeTcbStatuses: only OutOfDate or Revoked affects it.
func convergeTCBStatus(platform, component string) string {
	switch {
	case component == tcbRevoked:
		return tcbRevoked
	case component == tcbOutOfDate && (platform == tcbUpToDate || platform == tcbSWHardeningNeeded):
		return tcbOutOfDate
	case component == tcbOutOfDate && (platform == tcbConfigurationNeeded || platform == tcbConfigurationAndSWHardeningNeeded):
		return tcbOutOfDateConfigurationNeeded
	}
	return platform
}

// checkForRelaunch combines a TD 1.5's launch and current statuses like Intel QVL's
// checkForRelaunch: a TD launched out of date on a platform that is now current is told to relaunch.
func checkForRelaunch(launch, current string) string {
	configurationNeeded := func(s string) bool {
		return s == tcbConfigurationNeeded || s == tcbOutOfDateConfigurationNeeded || s == tcbConfigurationAndSWHardeningNeeded || s == tcbTDRelaunchAdvisedConfigurationNeeded
	}
	if (launch == tcbOutOfDate || launch == tcbOutOfDateConfigurationNeeded) &&
		(current == tcbUpToDate || current == tcbSWHardeningNeeded || current == tcbConfigurationNeeded || current == tcbConfigurationAndSWHardeningNeeded) {
		if configurationNeeded(launch) || configurationNeeded(current) {
			return tcbTDRelaunchAdvisedConfigurationNeeded
		}
		return tcbTDRelaunchAdvised
	}
	return launch
}

func addAdvisories(into []string, ids []string) []string {
	for _, id := range ids {
		if !slices.Contains(into, id) {
			into = append(into, id)
		}
	}
	return into
}

func requireStatus(status pcs.TcbComponentStatus, valid []string, structure string) error {
	if !slices.Contains(valid, string(status)) {
		return fmt.Errorf("unrecognized TCB status %q in %s", status, structure)
	}
	return nil
}

// canonicalTCBLevels orders TCB levels as Intel QVL does (SGX components, then PCE SVN, then
// TDX components; highest first), not as the JSON happens to list them.
func canonicalTCBLevels(levels []pcs.TcbLevel) []pcs.TcbLevel {
	out := slices.Clone(levels)
	svns := func(c []pcs.TcbComponent) []byte {
		b := make([]byte, len(c))
		for i, x := range c {
			b[i] = x.Svn
		}
		return b
	}
	slices.SortStableFunc(out, func(a, b pcs.TcbLevel) int {
		if c := bytes.Compare(svns(b.Tcb.SgxTcbcomponents), svns(a.Tcb.SgxTcbcomponents)); c != 0 {
			return c
		}
		if a.Tcb.Pcesvn != b.Tcb.Pcesvn {
			if b.Tcb.Pcesvn > a.Tcb.Pcesvn {
				return 1
			}
			return -1
		}
		return bytes.Compare(svns(b.Tcb.TdxTcbcomponents), svns(a.Tcb.TdxTcbcomponents))
	})
	return out
}

// tdxLevel matches the platform TCB level for one TEE_TCB_SVN and converges it with the TDX
// module level the same SVNs select (a non-zero module version leaves components 0 and 1 to
// the module identity).
func tdxLevel(in tcbInput, levels []pcs.TcbLevel, teeTCBSvn []byte) (string, []string, error) {
	if len(teeTCBSvn) != 16 {
		return "", nil, fmt.Errorf("TEE_TCB_SVN is %d bytes", len(teeTCBSvn))
	}
	var level *pcs.TcbLevel
	for i := range levels {
		l := &levels[i]
		if len(l.Tcb.SgxTcbcomponents) != len(in.CPUSvn) || len(l.Tcb.TdxTcbcomponents) != len(teeTCBSvn) {
			return "", nil, errors.New("TCB component count mismatch")
		}
		meets := in.PCESvn >= l.Tcb.Pcesvn
		for j, c := range l.Tcb.SgxTcbcomponents {
			meets = meets && in.CPUSvn[j] >= c.Svn
		}
		start := 0
		if teeTCBSvn[1] > 0 {
			start = 2
		}
		for j := start; j < len(teeTCBSvn); j++ {
			meets = meets && teeTCBSvn[j] >= l.Tcb.TdxTcbcomponents[j].Svn
		}
		if meets {
			level = l
			break
		}
	}
	if level == nil {
		return "", nil, errors.New("no matching TCB level")
	}
	if err := requireStatus(level.TcbStatus, tcbInfoStatuses, "TCB info"); err != nil {
		return "", nil, err
	}
	status := string(level.TcbStatus)
	advisories := addAdvisories(nil, level.AdvisoryIDs)
	if teeTCBSvn[1] == 0 {
		return status, advisories, nil
	}
	wanted := fmt.Sprintf("TDX_%02X", teeTCBSvn[1])
	var identity *pcs.TdxModuleIdentity
	for i := range in.TCBInfo.TdxModuleIdentities {
		if strings.EqualFold(in.TCBInfo.TdxModuleIdentities[i].ID, wanted) {
			identity = &in.TCBInfo.TdxModuleIdentities[i]
			break
		}
	}
	if identity == nil {
		return "", nil, fmt.Errorf("no TDX module identity %s", wanted)
	}
	var module *pcs.TcbLevel
	for i := range identity.TcbLevels {
		if uint32(teeTCBSvn[0]) >= identity.TcbLevels[i].Tcb.Isvsvn {
			module = &identity.TcbLevels[i]
			break
		}
	}
	if module == nil {
		return "", nil, fmt.Errorf("TDX module ISVSVN %d is below every TDX module TCB level", teeTCBSvn[0])
	}
	if err := requireStatus(module.TcbStatus, tdxModuleStatuses, "TDX module identity"); err != nil {
		return "", nil, err
	}
	return convergeTCBStatus(status, string(module.TcbStatus)), addAdvisories(advisories, module.AdvisoryIDs), nil
}

// appraiseTCB is Intel QVL's TCB appraisal (as dcap-qvl implements it): the platform level and
// the TDX module level converge, then the QE identity's level, and a TD 1.5's current TCB
// decides whether a relaunch is advised. Advisories of every matched level are kept. A level
// that cannot be matched, an unknown status, and Revoked are errors (fail closed).
func appraiseTCB(in tcbInput) (TCBVerdict, error) {
	levels := canonicalTCBLevels(in.TCBInfo.TcbLevels)
	launch, advisories, err := tdxLevel(in, levels, in.TeeTCBSvn)
	if err != nil {
		return TCBVerdict{}, err
	}
	current := ""
	if in.TeeTCBSvn2 != nil {
		if current, _, err = tdxLevel(in, levels, in.TeeTCBSvn2); err != nil {
			return TCBVerdict{}, fmt.Errorf("current TCB (TEE_TCB_SVN2): %w", err)
		}
	}
	var qe *pcs.TcbLevel
	for i := range in.QELevels {
		if in.QELevels[i].Tcb.Isvsvn <= in.QEIsvSvn {
			qe = &in.QELevels[i]
			break
		}
	}
	if qe == nil {
		return TCBVerdict{}, errors.New("no matching QE TCB level")
	}
	if err := requireStatus(qe.TcbStatus, qeIdentityStatuses, "QE identity"); err != nil {
		return TCBVerdict{}, err
	}
	status := convergeTCBStatus(launch, string(qe.TcbStatus))
	advisories = addAdvisories(advisories, qe.AdvisoryIDs)
	if current != "" {
		current = convergeTCBStatus(current, string(qe.TcbStatus))
	}
	if status == tcbRevoked || current == tcbRevoked {
		return TCBVerdict{}, errors.New("the TCB is Revoked")
	}
	if current != "" {
		status = checkForRelaunch(status, current)
	}
	if advisories == nil {
		advisories = []string{}
	}
	return TCBVerdict{Status: status, AdvisoryIDs: advisories}, nil
}

type tdBody interface {
	GetTdAttributes() []byte
	GetReportData() []byte
	GetMrTd() []byte
	GetMrConfigId() []byte
	GetRtmrs() [][]byte
}

func tdFacts(quote any) (QuoteFacts, error) {
	var body tdBody
	switch q := quote.(type) {
	case *pb.QuoteV4:
		body = q.GetTdQuoteBody()
	case *pb.QuoteV5:
		body = q.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5()
	}
	if body == nil || len(body.GetTdAttributes()) == 0 || len(body.GetRtmrs()) < 4 {
		return QuoteFacts{}, errors.New("not a TDX TD report")
	}
	return QuoteFacts{
		// TDATTRIBUTES bit 0 is TUD.DEBUG.
		DebugEnabled: body.GetTdAttributes()[0]&1 == 1,
		ReportData:   body.GetReportData(),
		MrTD:         body.GetMrTd(),
		MrConfigID:   body.GetMrConfigId(),
		RtMr3:        body.GetRtmrs()[3],
	}, nil
}
