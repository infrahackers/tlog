package patterns

import "time"

// limits are the thresholds as values, so that tlog patterns --measure can find with others than the constants:
// what a rule would find one step lower or higher. Find always uses defaults, which are the constants.
type limits struct {
	scanAttacks, scanPaths int
	scanShare              float64
	scanErrors             int
	refusedRequests        int
	refusedShare           float64
	loginPosts             int
	loginShare             float64
	together               int
	togetherAttacks        int
	agentCount             int
	agentRequests          float64
	longRequests           int
	addressHostMin         int
	smallScan, smallScans  int
	smallBot               int

	scrapePages                   int
	scrapeAssets, scrapeReferrers float64
	scrapeTime                    time.Duration
	scrapeSpread                  float64
	burstRequests                 int
	burstFactor, burstOthers      float64
	burstGap                      time.Duration
	burstAddresses                int
	burstDayGap                   time.Duration
	overRequests                  int
	overFactor                    float64
	overBad                       int
	overShare                     float64
	quietUsual                    int
	quietShare                    float64
	providerTogether              int
	providerWindow                time.Duration
	providerFactor                float64
}

// defaults are the thresholds that Find uses: the constants.
var defaults = limits{
	scanAttacks: ScanAttacks, scanPaths: ScanPaths, scanShare: ScanShare, scanErrors: ScanErrors,
	refusedRequests: RefusedRequests, refusedShare: RefusedShare,
	loginPosts: LoginPosts, loginShare: LoginShare,
	together: Together, togetherAttacks: TogetherAttacks, agentCount: AgentCount, agentRequests: AgentRequests,
	longRequests: LongRequests, addressHostMin: AddressHostMin, smallScan: SmallScan, smallScans: SmallScans, smallBot: SmallBot,

	scrapePages: ScrapePages, scrapeAssets: ScrapeAssets, scrapeReferrers: ScrapeReferrers, scrapeTime: ScrapeTime,
	scrapeSpread: ScrapeSpread, burstRequests: BurstRequests, burstFactor: BurstFactor, burstOthers: BurstOthers,
	burstGap: BurstGap, burstAddresses: BurstAddresses, burstDayGap: BurstDayGap,
	overRequests: OverRequests, overFactor: OverFactor, overBad: OverBad, overShare: OverShare,
	quietUsual: QuietUsual, quietShare: QuietShare,
	providerTogether: ProviderTogether, providerWindow: ProviderWindow, providerFactor: ProviderFactor,
}

// wideTogether is WideTogether for these limits: one more than a /24 takes.
func (l *limits) wideTogether() int { return l.together + 1 }

// secondKey is what the second round and the suspects depend on: with the same, its counts can be used again.
type secondKey struct {
	together, togetherAttacks, scanErrors int
	scanShare, refusedShare               float64
}

func (l *limits) secondKey() secondKey {
	return secondKey{together: l.together, togetherAttacks: l.togetherAttacks, scanErrors: l.scanErrors,
		scanShare: l.scanShare, refusedShare: l.refusedShare}
}

// scrapeKey is what the different pages of scrapers depend on: who reads steadily, and how they're grouped.
type scrapeKey struct {
	together, togetherAttacks                   int
	scrapeAssets, scrapeReferrers, scrapeSpread float64
}

func (l *limits) scrapeKey() scrapeKey {
	return scrapeKey{together: l.together, togetherAttacks: l.togetherAttacks, scrapeAssets: l.scrapeAssets, scrapeReferrers: l.scrapeReferrers,
		scrapeSpread: l.scrapeSpread}
}
