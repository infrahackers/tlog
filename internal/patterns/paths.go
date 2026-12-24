package patterns

import (
	"slices"
	"strings"
)

// This file is the list of paths that tell something about a request. A path is looked at once for each different
// path of a log, in lower case, with its query.

// AttackPaths are parts of a URL that nobody asks for by accident, on any site: files that should never be served,
// and tricks to read or run what isn't the site's to give. One of them in a path makes the request a probe,
// whatever the answer was.
var AttackPaths = []string{
	// Files with secrets, and what version control and editors leave behind.
	"/.env", "/.git/", "/.svn/", "/.hg/", "/.aws/", "/.ssh/", "/.kube/", "/.docker/", "/.npmrc", "/.htpasswd",
	"/.htaccess", "/.ds_store", "/.vscode/", "/.idea/", "/wp-config.php", "/id_rsa", "/etc/passwd", "/etc/shadow",
	"/proc/self/", "/backup.sql", "/dump.sql", "/database.sql", "/config.json.bak", "/web.config",
	// Out of the folder, and bytes that cut a file name short. "../" and "..\\" only count as a whole segment: see
	// traversal.
	"../", "..\\", "..%2f", "..%5c", "%2e%2e", "%252e", "%00",
	// Code and queries in the URL.
	"${jndi:", "%24%7bjndi", "union select", "union+select", "union%20select", "information_schema", "<script",
	"%3cscript", "/bin/sh", "/bin/bash", "cmd.exe", "eval-stdin.php", "php://", "allow_url_include",
	// Doors that were left open in well-known software, and shells that were put there by others.
	"/vendor/phpunit", "/_ignition/", "/boaform/", "/hnap1", "/cgi-bin/luci", "/shell.php", "/wso.php", "/c99.php",
	"/alfa.php", "/alfacgiapi", "/wp-content/uploads/shell", "/.well-known/pki-validation/xmrlpc.php",
}

// ProbePaths are parts of a URL that belong to software a site may or may not run: its login, its admin pages,
// its status pages. On a site that has it they're ordinary (a WordPress site gets real requests for
// wp-login.php), so one of these only makes a request a probe when the site answered that it isn't there or isn't
// allowed: a 4xx (not one of those that say nothing about the path, see missing), or no route. And not on a host
// that answered paths of the same software with a 2xx: that host has it, and a 404 there is a page or a plugin
// that's gone, not a probe. Mail clients ask for /autodiscover/autodiscover.xml all day, so that one is no probe.
var ProbePaths = []string{
	"/wp-login.php", "/wp-admin", "/xmlrpc.php", "/wp-includes/", "/wp-content/plugins/", "/wlwmanifest.xml",
	"/phpmyadmin", "/pma/", "/myadmin", "/adminer", "/phpinfo", "/info.php", "/administrator/", "/cgi-bin/",
	"/server-status", "/server-info", "/actuator/", "/manager/html", "/solr/", "/jenkins/", "/telescope/",
	"/owa/", "/ecp/", "/autodiscover/", "/remote/login", "/console/", "/debug/", "/config.php", "/setup.php",
	"/install.php", "/api/v1/pods", "/v2/_catalog",
}

// Software is the probe paths that belong to one program, where that's more than one path: a host that answered
// one of them has the program, and the others aren't probes there either. Every other probe path is a program of
// its own.
var Software = [][]string{
	{"/wp-login.php", "/wp-admin", "/xmlrpc.php", "/wp-includes/", "/wp-content/plugins/", "/wlwmanifest.xml"},
	{"/phpmyadmin", "/pma/", "/myadmin"},
	{"/phpinfo", "/info.php"},
	{"/server-status", "/server-info"},
	{"/owa/", "/ecp/", "/autodiscover/"},
}

// mailDiscovery is the probe path that mail clients ask for, on any host whose name they're set up with.
const mailDiscovery = "/autodiscover/autodiscover.xml"

// softwareBits has the bit of the program of each probe path.
var softwareBits = func() map[string]uint32 {
	bits := map[string]uint32{}
	next := uint32(1)
	for _, program := range Software {
		for _, path := range program {
			bits[path] = next
		}
		next <<= 1
	}
	for _, path := range ProbePaths {
		if bits[path] == 0 {
			bits[path] = next
			next <<= 1
		}
	}
	return bits
}()

// software gives the programs that a path's probe paths belong to, as bits: see Software.
func software(path string) (programs uint32) {
	bare, _, _ := strings.Cut(strings.ToLower(path), "?")
	for _, probe := range ProbePaths {
		if strings.Contains(bare, probe) {
			programs |= softwareBits[probe]
		}
	}
	return programs
}

// LoginPaths are where people log in: a path (without its query) that is one of these or ends with it. A POST to
// one of them is a login attempt.
var LoginPaths = []string{
	"/wp-login.php", "/xmlrpc.php", "/login", "/login.php", "/signin", "/sign-in", "/sign_in", "/user/login",
	"/users/login", "/users/sign_in", "/account/login", "/accounts/login", "/admin", "/admin/login",
	"/administrator/index.php", "/auth/login", "/api/login", "/api/auth", "/api/auth/login", "/api/token",
	"/oauth/token", "/session", "/sessions", "/j_security_check",
}

// LongPath is how many characters a URL has to be longer than to be very long. tlog keeps 2,048 of them.
const LongPath = 1024

// What a path is, as bits.
const (
	pathKnown  uint8 = 1 << iota // it was looked at
	pathAttack                   // one of AttackPaths is in it
	pathProbe                    // one of ProbePaths is in it
	pathLogin                    // it's one of LoginPaths
	pathLong
	pathAsset // what a page loads: a style sheet, a script, a picture, a font
	pathData  // what a program asks for: an API, a feed
)

// A page is what a person reads: any path that isn't an asset and isn't data. What a path is, is told from its
// extension and from its shape; the path's query isn't looked at.

// AssetExtensions are the extensions of what a page loads by itself. A browser that shows a page asks for these
// too; something that only wants the text doesn't.
var AssetExtensions = []string{
	".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".bmp",
	".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".ogg", ".wav", ".webmanifest",
}

// AssetFolders are the folders that sites keep those in, at the start of the path or further on.
var AssetFolders = []string{
	"/static/", "/assets/", "/_next/", "/_nuxt/", "/dist/", "/build/", "/fonts/", "/images/", "/img/", "/css/",
	"/js/", "/media/", "/wp-content/themes/", "/wp-includes/",
}

// DataExtensions, DataFolders and DataNames are what programs ask for: APIs, feeds and health checks. A client
// that only asks for these is an API client, not a reader, and a site that only has these has no pages to scrape.
//
// A folder is in the path anywhere, slashes and all. A name is a whole segment of the path, anywhere in it, with
// or without an extension: /feed, /blog/feed/, /feed.php and /graphql/v1 are data, while /feedback,
// /healthy-recipes, /pinguin and /metrics-dashboard are pages.
var (
	DataExtensions = []string{".json", ".xml", ".rss", ".atom", ".txt", ".csv", ".ics"}
	DataFolders    = []string{"/api/", "/rest/", "/rpc/", "/wp-json/", "/v1/", "/v2/", "/v3/", "/.well-known/"}
	DataNames      = []string{"graphql", "feed", "feeds", "health", "healthz", "healthcheck", "health-check", "metrics",
		"ping"}
)

// shape tells whether a path (in lower case, without its query) is an asset or data.
func shape(bare string) uint8 {
	name := bare[strings.LastIndexByte(bare, '/')+1:]
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		extension := name[dot:]
		if slices.Contains(AssetExtensions, extension) {
			return pathAsset
		}
		if slices.Contains(DataExtensions, extension) {
			return pathData
		}
	}
	for _, folder := range DataFolders {
		if strings.Contains(bare, folder) {
			return pathData
		}
	}
	if dataName(bare) {
		return pathData
	}
	for _, folder := range AssetFolders {
		if strings.Contains(bare, folder) {
			return pathAsset
		}
	}
	return 0
}

// dataName reports whether a segment of a path is one of DataNames, as a whole: up to the end of the segment, or
// to a dot (an extension).
func dataName(bare string) bool {
	for rest := bare; rest != ""; {
		segment := rest
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			segment, rest = rest[:i], rest[i+1:]
		} else {
			rest = ""
		}
		if dot := strings.IndexByte(segment, '.'); dot >= 0 {
			segment = segment[:dot]
		}
		if segment != "" && slices.Contains(DataNames, segment) {
			return true
		}
	}
	return false
}

// Asset reports whether a path is something a page loads; Data, whether it's what a program asks for.
func Asset(path string) bool { return classify(path)&pathAsset != 0 }
func Data(path string) bool  { return classify(path)&pathData != 0 }

// parts has the attack and probe paths by the character they start with, so that a path is gone through once:
// at each of its characters only the few parts that start with it are tried.
var parts = func() (by [256][]part) {
	for _, list := range []struct {
		parts []string
		class uint8
	}{{AttackPaths, pathAttack}, {ProbePaths, pathProbe}} {
		for _, text := range list.parts {
			if text != "../" && text != "..\\" {
				by[text[0]] = append(by[text[0]], part{text, list.class})
			}
		}
	}
	return by
}()

type part struct {
	text  string
	class uint8
}

// traversal reports whether a path (in lower case) goes out of its folder: it has .. as a whole segment or value.
// Before it is the start, a slash, a backslash, = or a separator of the query, and after it a slash, a backslash,
// a separator of the query, or the end. A shop that cuts a long product name short, as in /Some-Name-20..,
// /Model-01.93-../ or /Model-T15.../, has .. in a segment of its own: that's no way out.
func traversal(lower string) bool {
	for at := 0; ; {
		i := strings.Index(lower[at:], "..")
		if i < 0 {
			return false
		}
		i += at
		before := i == 0 || strings.IndexByte("/\\=?&", lower[i-1]) >= 0
		after := i+2 == len(lower) || strings.IndexByte("/\\?&", lower[i+2]) >= 0
		if before && after {
			return true
		}
		at = i + 1
	}
}

// classify tells what a path is.
func classify(path string) uint8 {
	class := pathKnown
	if len(path) > LongPath {
		class |= pathLong
	}
	lower := strings.ToLower(path)
	bare, _, _ := strings.Cut(lower, "?")
	if traversal(lower) {
		class |= pathAttack
	}
	for i := 0; i+1 < len(lower) && class&pathAttack == 0; i++ {
		next := lower[i+1] // every part has three characters or more: the second one first, which is quicker
		for _, p := range parts[lower[i]] {
			// A probe path is one in the path itself, not in its query.
			if p.text[1] == next && strings.HasPrefix(lower[i:], p.text) && (p.class == pathAttack || i+len(p.text) <= len(bare)) {
				class |= p.class
			}
		}
	}
	if class&pathAttack != 0 || strings.HasSuffix(bare, mailDiscovery) {
		class &^= pathProbe
	}
	class |= shape(bare)
	bare = strings.TrimRight(bare, "/")
	for _, login := range LoginPaths {
		if strings.HasSuffix(bare, login) {
			class |= pathLogin
			break
		}
	}
	return class
}

// Attack reports whether a path is one that nobody asks for by accident.
func Attack(path string) bool { return classify(path)&pathAttack != 0 }

// Probe reports whether a path belongs to software that a site may not run.
func Probe(path string) bool { return classify(path)&pathProbe != 0 }

// Login reports whether a path is where people log in.
func Login(path string) bool { return classify(path)&pathLogin != 0 }
