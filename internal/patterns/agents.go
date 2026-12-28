package patterns

import (
	"regexp"
	"slices"
	"strings"
)

// This file is the list of user agents that are recognised: one line each, easy to add to. An agent is looked at
// once for each different agent of a log, in this order, and the first that fits is what it is:
//
//  1. no agent at all
//  2. a tool that's made to scan (Tools)
//  3. a crawler that names itself (Crawlers): its token is in the agent, ignoring case
//  4. a library that scripts use (Scripts)
//  5. anything else that calls itself a bot, a crawler or a spider, or has a URL in its agent (an "other bot",
//     under the name it gives itself)
//  6. a browser from long ago (OldBrowser)
//
// An agent is what a client says it is. A request with a crawler's name in it can come from anyone: telling a real
// crawler from one that only uses the name takes its network or a DNS lookup, which tlog doesn't do. So a finding
// says "names itself", never that it is or isn't that crawler.
//
// The tokens are those that the crawlers' own documentation gives for the User-Agent header. Names that are only
// for robots.txt and never sent as an agent (such as the ones with which a site opts out of AI training at two of
// the large search engines) aren't here: no request has them.

// Agent is a user agent that's recognised by a token in it.
type Agent struct {
	Token string // in the User-Agent header, matched ignoring case; also the name that's shown
	Kind  Kind
}

// Crawlers are the crawlers and fetchers that name themselves.
var Crawlers = []Agent{
	// AI: crawlers that collect text to train models on, and fetchers that get a page when a user of an assistant
	// asks for it or searches with it.
	{"GPTBot", AICrawler},
	{"ChatGPT-User", AICrawler},
	{"OAI-SearchBot", AICrawler},
	{"ClaudeBot", AICrawler},
	{"Claude-User", AICrawler},
	{"Claude-SearchBot", AICrawler},
	{"Claude-Web", AICrawler},
	{"anthropic-ai", AICrawler},
	{"CCBot", AICrawler},
	{"PerplexityBot", AICrawler},
	{"Perplexity-User", AICrawler},
	{"Bytespider", AICrawler},
	{"Amazonbot", AICrawler},
	{"meta-externalagent", AICrawler},
	{"meta-externalfetcher", AICrawler},
	{"FacebookBot", AICrawler},
	{"cohere-ai", AICrawler},
	{"cohere-training-data-crawler", AICrawler},
	{"Diffbot", AICrawler},
	{"YouBot", AICrawler},
	{"Timpibot", AICrawler},
	{"ImagesiftBot", AICrawler},
	{"omgili", AICrawler}, // omgili and omgilibot
	{"AI2Bot", AICrawler},
	{"PanguBot", AICrawler},
	{"DuckAssistBot", AICrawler},
	{"MistralAI-User", AICrawler},
	{"Google-CloudVertexBot", AICrawler},
	{"TikTokSpider", AICrawler},
	{"PetalBot", AICrawler},
	{"iaskspider", AICrawler},
	{"Kangaroo Bot", AICrawler},
	{"ExaSearchBot", AICrawler}, // and ExaSearchBot-Images: Exa's search for AI
	{"exauser.crawler", AICrawler},

	// Search engines.
	{"Googlebot", SearchCrawler},
	{"Google-InspectionTool", SearchCrawler},
	{"GoogleOther", SearchCrawler},
	{"Storebot-Google", SearchCrawler},
	{"AdsBot-Google", SearchCrawler},
	{"Mediapartners-Google", SearchCrawler},
	{"bingbot", SearchCrawler},
	{"BingPreview", SearchCrawler},
	{"adidxbot", SearchCrawler},
	{"msnbot", SearchCrawler},
	{"Slurp", SearchCrawler},
	{"DuckDuckBot", SearchCrawler},
	{"Baiduspider", SearchCrawler},
	{"YandexBot", SearchCrawler},
	{"YandexImages", SearchCrawler},
	{"Sogou", SearchCrawler},
	{"Applebot", SearchCrawler},
	{"SeznamBot", SearchCrawler},
	{"Qwantbot", SearchCrawler},
	{"MojeekBot", SearchCrawler},
	{"Yeti/", SearchCrawler},
	{"coccocbot", SearchCrawler},
	{"Kagibot", SearchCrawler},
	{"Bravebot", SearchCrawler},
	{"YisouSpider", SearchCrawler},

	// SEO: crawlers of services that map links and rank sites.
	{"AhrefsBot", SEOCrawler},
	{"AhrefsSiteAudit", SEOCrawler},
	{"SemrushBot", SEOCrawler},
	{"SiteAuditBot", SEOCrawler},
	{"MJ12bot", SEOCrawler},
	{"DotBot", SEOCrawler},
	{"rogerbot", SEOCrawler},
	{"BLEXBot", SEOCrawler},
	{"DataForSeoBot", SEOCrawler},
	{"serpstatbot", SEOCrawler},
	{"SEOkicks", SEOCrawler},
	{"Screaming Frog SEO Spider", SEOCrawler},
	{"barkrowler", SEOCrawler},
	{"SeekportBot", SEOCrawler},
	{"SeobilityBot", SEOCrawler},
	{"linkdexbot", SEOCrawler},
	{"MegaIndex", SEOCrawler},
	{"SISTRIX", SEOCrawler},
	{"ZoominfoBot", SEOCrawler},

	// Link previews: what a chat app or a social network fetches to show a preview of a link that was shared.
	{"facebookexternalhit", LinkPreview},
	{"TelegramBot", LinkPreview}, // before Twitterbot: it sends "TelegramBot (like TwitterBot)"
	{"Twitterbot", LinkPreview},
	{"LinkedInBot", LinkPreview},
	{"Slackbot", LinkPreview}, // Slackbot-LinkExpanding and the others
	{"Discordbot", LinkPreview},
	{"WhatsApp", LinkPreview},
	{"SkypeUriPreview", LinkPreview},
	{"redditbot", LinkPreview},

	// Monitors: services that check that a site answers, mostly for its owner.
	{"UptimeRobot", Monitor},
	{"Pingdom", Monitor},
	{"StatusCake", Monitor},
	{"Site24x7", Monitor},
	{"GoogleStackdriverMonitoring-UptimeChecks", Monitor},
	{"NewRelicPinger", Monitor},
	{"Uptime-Kuma", Monitor},
	{"HetrixTools", Monitor},
	{"Freshping", Monitor},

	// Others that name themselves: archives, feed readers.
	{"Pinterestbot", OtherBot},
	{"ia_archiver", OtherBot},
	{"archive.org_bot", OtherBot},
	{"Feedly", OtherBot},
}

// Tools are programs that are made to look for weak spots, by the name they send unless they're told to hide it.
var Tools = []Agent{
	{"zgrab", ScanTool},
	{"masscan", ScanTool},
	{"Nmap Scripting Engine", ScanTool},
	{"Nuclei", ScanTool},
	{"sqlmap", ScanTool},
	{"Nikto", ScanTool},
	{"WPScan", ScanTool},
	{"DirBuster", ScanTool},
	{"gobuster", ScanTool},
	{"feroxbuster", ScanTool},
	{"Fuzz Faster U Fool", ScanTool},
	{"wfuzz", ScanTool},
	{"Hydra", ScanTool},
	{"ZmEu", ScanTool},
	{"l9explore", ScanTool},
	{"CensysInspect", ScanTool},
	{"Expanse", ScanTool},
	{"InternetMeasurement", ScanTool},
}

// Scripts are the libraries and command-line tools that a script fetches with. Plenty of honest use has them (a
// health check, an API client, a feed reader), and so do most scrapers and scanners that don't bother to hide.
var Scripts = []Agent{
	{"python-requests", Script},
	{"python-urllib", Script},
	{"python-httpx", Script},
	{"aiohttp", Script},
	{"Scrapy", Script},
	{"PycURL", Script},
	{"Go-http-client", Script},
	{"curl/", Script},
	{"Wget/", Script},
	{"libwww-perl", Script},
	{"okhttp", Script},
	{"Apache-HttpClient", Script},
	{"Java/", Script},
	{"node-fetch", Script},
	{"axios/", Script},
	{"undici", Script},
	{"got (", Script},
	{"GuzzleHttp", Script},
	{"Faraday", Script},
	{"HTTPie", Script},
	{"PostmanRuntime", Script},
	{"libcurl", Script},
	{"Ruby", Script},
	{"PHP/", Script},
	{"HeadlessChrome", Script},
	{"PhantomJS", Script},
}

// OldBrowser fits the agent of a browser or a system that's been out of use for years: Internet Explorer up to 10,
// Windows before Vista, Chrome before 80 (2020), Firefox before 60 (2018) and Opera before 15 (2013). No person
// browses with those any more; scripts with an agent that was copied long ago do. It's a regex, ignoring case, so
// that the filter (ua:~…) finds exactly the same requests.
const OldBrowser = `MSIE ([1-9]|10)\.|Windows NT [1-5]\.|Windows 9[58]|Chrome/[1-7]?[0-9]\.|Firefox/[1-5]?[0-9]\.|Opera/[1-9]\.`

// NoAgent fits a request without an agent, which a browser never sends; nginx logs it as "-".
const NoAgent = `^-?$`

var (
	// selfNamed finds the name of something that calls itself a bot, a crawler or a spider.
	selfNamed  = regexp.MustCompile(`(?i)[a-z0-9_.-]*(bot|crawl|spider|scrape)[a-z0-9_-]*`)
	selfNaming = []string{"bot", "crawl", "spider", "scrape"}
	// product is the first name in an agent: the part before a slash or a space.
	product    = regexp.MustCompile(`^[A-Za-z0-9_.-]+`)
	compatible = regexp.MustCompile(`\(compatible; ([A-Za-z0-9_.-]+)`)
	lists      = func() (all []Agent) {
		for _, list := range [][]Agent{Tools, Crawlers, Scripts} {
			for _, a := range list {
				all = append(all, Agent{strings.ToLower(a.Token), a.Kind})
			}
		}
		return all
	}()
	names = append(append(append([]Agent{}, Tools...), Crawlers...), Scripts...)
)

// maxName is the longest name of an "other bot" that's kept.
const maxName = 40

// Recognise tells what an agent is: its kind, the name to show, and the filter word's value (for ua:) that finds
// it. ok is false for an agent that's nothing in particular: a browser, as far as can be told.
func Recognise(agent string) (kind Kind, name, word string, ok bool) {
	if agent == "" || agent == "-" {
		return NoAgentKind, "no agent", "~" + NoAgent, true
	}
	lower := strings.ToLower(agent)
	for i, a := range lists {
		if strings.Contains(lower, a.Token) {
			return a.Kind, strings.TrimRight(names[i].Token, "/ ("), names[i].Token, true
		}
	}
	if slices.ContainsFunc(selfNaming, func(word string) bool { return strings.Contains(lower, word) }) {
		name := strings.Trim(selfNamed.FindString(agent), ".-_")
		if len(name) >= 3 && len(name) <= maxName {
			return OtherBot, name, name, true
		}
	}
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
		// It points at a page about itself, as bots do: its name is what it starts with, or what it says it's
		// compatible with.
		name := product.FindString(agent)
		if m := compatible.FindStringSubmatch(agent); strings.EqualFold(name, "Mozilla") && m != nil {
			name = m[1]
		}
		if !strings.EqualFold(name, "Mozilla") && len(name) >= 3 && len(name) <= maxName {
			return OtherBot, name, name, true
		}
	}
	if oldBrowser(lower) {
		return OldBrowserKind, "old browsers", "~" + OldBrowser, true
	}
	return 0, "", "", false
}

// oldBrowser is OldBrowser for an agent in lower case, by hand: a regular expression over every different agent of
// a log took a tenth of the time of Patterns. A test holds it to the regular expression.
func oldBrowser(lower string) bool {
	return after(lower, "msie ", func(s string) bool { return digitDot(s, '1', '9') || strings.HasPrefix(s, "10.") }) ||
		after(lower, "windows nt ", func(s string) bool { return digitDot(s, '1', '5') }) ||
		after(lower, "windows 9", func(s string) bool { return s != "" && (s[0] == '5' || s[0] == '8') }) ||
		after(lower, "chrome/", func(s string) bool { return upTo(s, '7') }) ||
		after(lower, "firefox/", func(s string) bool { return upTo(s, '5') }) ||
		after(lower, "opera/", func(s string) bool { return digitDot(s, '1', '9') })
}

// after reports whether what follows word, at one of the places it's in, fits.
func after(s, word string, fits func(rest string) bool) bool {
	for {
		i := strings.Index(s, word)
		if i < 0 {
			return false
		}
		s = s[i+len(word):]
		if fits(s) {
			return true
		}
	}
}

// digitDot reports whether s starts with a digit from low to high and a dot.
func digitDot(s string, low, high byte) bool {
	return len(s) >= 2 && s[0] >= low && s[0] <= high && s[1] == '.'
}

// upTo reports whether s starts with a number below (tens+1)*10, and a dot: [1-tens]?[0-9]\.
func upTo(s string, tens byte) bool {
	return digitDot(s, '0', '9') || len(s) >= 3 && s[0] >= '1' && s[0] <= tens && s[1] >= '0' && s[1] <= '9' && s[2] == '.'
}
