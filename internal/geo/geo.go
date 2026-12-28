// Package geo tells the country of an address, from a database in MMDB format such as DB-IP's free "IP to
// Country Lite" (https://db-ip.com, CC BY 4.0). tlog only reads the file; getting it there is up to its user.
package geo

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/infrahackers/tlog/internal/mmdb"
)

// DefaultPath is where the database is looked for when none is given.
var DefaultPath = "/var/lib/tlog/country.mmdb"

const (
	// Old is the age from which a database is said to be old: DB-IP's has a new one each month.
	Old = 60 * 24 * time.Hour
	// None is the filter's and the lists' word for an address without a country.
	None = "none"
)

// Countries is a country database.
type Countries struct {
	Path string
	db   *mmdb.DB

	mu     sync.Mutex
	places map[int]string // the country of a record, by its place in the database
	names  map[string]string
}

// Open reads a country database.
func Open(path string) (*Countries, error) {
	db, err := mmdb.Open(path)
	if err != nil {
		return nil, err
	}
	return &Countries{Path: path, db: db, places: map[int]string{}, names: map[string]string{}}, nil
}

// Find opens the database to use: the one that's named (by --geoip or TLOG_GEOIP), or else the one at DefaultPath
// when there's one. Without either it gives nil, and tlog works without countries. A named one that can't be read
// is an error; the default one that can't is only told about, in note.
func Find(named string) (countries *Countries, note string, err error) {
	if named != "" {
		countries, err = Open(named)
		if err != nil {
			return nil, "", fmt.Errorf("the country database: %w", err)
		}
		return countries, old(countries.db, "country", time.Now()), nil
	}
	if _, err := os.Lstat(DefaultPath); err != nil {
		return nil, "", nil
	}
	countries, err = Open(DefaultPath)
	if err != nil {
		return nil, fmt.Sprintf("no countries: %v", err), nil
	}
	return countries, old(countries.db, "country", time.Now()), nil
}

// old says that a database is old, when it is: what is the country or the ASN database.
func old(db *mmdb.DB, what string, now time.Time) string {
	if db.Built.IsZero() || now.Sub(db.Built) < Old {
		return ""
	}
	return fmt.Sprintf("the %s database is %d days old (of %s): addresses may have moved since", what,
		int(now.Sub(db.Built).Hours()/24), db.Built.Format("2006-01-02"))
}

// Code tells whether a text is a country's code as the database has them: two capital letters.
func Code(code string) bool {
	return len(code) == 2 && 'A' <= code[0] && code[0] <= 'Z' && 'A' <= code[1] && code[1] <= 'Z'
}

// Of is the code of the country of a client, such as NL; "" when it's not an address, or one without a country:
// a private one, or one the database doesn't know.
func (c *Countries) Of(client string) string {
	address, err := netip.ParseAddr(client)
	if err != nil {
		return ""
	}
	place, ok := c.db.Find(address)
	if !ok {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	code, known := c.places[place]
	if !known {
		record, _ := c.db.Record(place)
		fields, _ := record.(map[string]any)
		country, _ := fields["country"].(map[string]any)
		code, _ = country["iso_code"].(string)
		if !Code(code) {
			code = ""
		}
		if names, _ := country["names"].(map[string]any); code != "" {
			if name, _ := names["en"].(string); name != "" && len(name) <= 100 {
				c.names[code] = name
			}
		}
		c.places[place] = code
	}
	return code
}

// Name is the English name of a country that Of gave, when the database has it.
func (c *Countries) Name(code string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.names[code]
}

// Credit is whose data the countries are, to show wherever they're shown. DB-IP asks for these words; another
// database is named as it names itself.
func (c *Countries) Credit() string { return credit(c.db, c.Path, "countries") }

// DBIP is the credit that DB-IP asks for.
const DBIP = "IP Geolocation by DB-IP"

// credit is whose data a database's are, which are what.
func credit(db *mmdb.DB, path, what string) string {
	if strings.HasPrefix(strings.ToUpper(db.Type), "DBIP") {
		return DBIP
	}
	name := db.Description["en"]
	if name == "" {
		name = db.Type
	}
	if name == "" {
		return what + " from " + path
	}
	if len(name) > 60 {
		name = name[:60]
	}
	return what + ": " + strings.ToValidUTF8(name, "?")
}

// Credits is the credit of the databases that are there, each once: both of DB-IP's need it said once. Either may
// be nil.
func Credits(countries *Countries, providers *Providers) string {
	var credits []string
	if countries != nil {
		credits = append(credits, countries.Credit())
	}
	if providers != nil {
		if c := providers.Credit(); len(credits) == 0 || c != credits[0] {
			credits = append(credits, c)
		}
	}
	return strings.Join(credits, " · ")
}
