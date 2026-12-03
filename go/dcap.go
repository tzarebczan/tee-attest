package teeattest

// Intel DCAP quote verification with github.com/google/go-tdx-guest: the PCK chain to
// Intel's root, the QE report and quote signatures, collateral (TCB info, QE identity,
// CRLs) fetched from Intel's PCS and verified against Intel's signing chain. The TCB
// status is read from the matched TCB levels rather than enforced here, so the policy
// decides (the `tcb` check).

import (
	"context"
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
	opts   DCAPOptions
	mu     sync.Mutex
	cache  map[string]cachedGet
	client *http.Client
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

// collateralGetter fetches collateral, rewriting Intel's PCS base to the configured one,
// and remembers whether any failure was the network's (not a verdict on the quote).
type collateralGetter struct {
	v           *DCAPVerifier
	mu          sync.Mutex
	unavailable error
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
	if strings.HasPrefix(url, IntelPCSURL) {
		url = g.v.opts.PCSURL + strings.TrimPrefix(url, IntelPCSURL)
	}
	if g.v.opts.CollateralTTL > 0 {
		g.v.mu.Lock()
		hit, ok := g.v.cache[url]
		g.v.mu.Unlock()
		if ok && time.Since(hit.at) < g.v.opts.CollateralTTL {
			return hit.header, hit.body, nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := g.v.client.Do(req)
	if err != nil {
		return nil, nil, g.fail(fmt.Errorf("GET %s: %w", url, err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, nil, g.fail(fmt.Errorf("GET %s: %w", url, err))
	}
	if resp.StatusCode >= 500 || resp.StatusCode == 429 {
		return nil, nil, g.fail(fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode))
	}
	if resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	if g.v.opts.CollateralTTL > 0 {
		g.v.mu.Lock()
		g.v.cache[url] = cachedGet{at: time.Now(), header: resp.Header, body: body}
		g.v.mu.Unlock()
	}
	return resp.Header, body, nil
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
	tdxLevel, qeLevel, levelErr := verify.SupportedTcbLevelsFromCollateral(quote, opts)
	status := "Unrecognized"
	var advisories []string
	if levelErr == nil || tdxLevel.TcbStatus != "" {
		status = convergeTCBStatus(string(tdxLevel.TcbStatus), string(qeLevel.TcbStatus))
		for _, id := range append(append([]string{}, tdxLevel.AdvisoryIDs...), qeLevel.AdvisoryIDs...) {
			if !slices.Contains(advisories, id) {
				advisories = append(advisories, id)
			}
		}
	}
	if advisories == nil {
		advisories = []string{}
	}
	facts, err := tdFacts(quote)
	if err != nil {
		return QuoteFacts{}, err
	}
	facts.TCBStatus = status
	facts.AdvisoryIDs = advisories
	return facts, nil
}

// convergeTCBStatus folds the QE identity's status into the platform's, as Intel's QVL does.
func convergeTCBStatus(platform, qe string) string {
	if platform == "" {
		return "Unrecognized"
	}
	switch pcs.TcbComponentStatus(qe) {
	case pcs.TcbComponentStatusRevoked:
		return string(pcs.TcbComponentStatusRevoked)
	case pcs.TcbComponentStatusOutOfDate:
		switch pcs.TcbComponentStatus(platform) {
		case pcs.TcbComponentStatusUpToDate, pcs.TcbComponentStatusSwHardeningNeeded:
			return string(pcs.TcbComponentStatusOutOfDate)
		case pcs.TcbComponentStatusConfigurationNeeded, pcs.TcbComponentStatusConfigurationAndSWHardeningNeeded:
			return string(pcs.TcbComponentStatusOutOfDateConfigurationNeeded)
		}
	case "", pcs.TcbComponentStatusUpToDate:
	default:
		if pcs.TcbComponentStatus(platform) == pcs.TcbComponentStatusUpToDate {
			return qe
		}
	}
	return platform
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
