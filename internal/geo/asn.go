package geo

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infrahackers/tlog/internal/mmdb"
)

// ASNPath is where the ASN database is looked for when none is given.
var ASNPath = "/var/lib/tlog/asn.mmdb"

// Providers is an ASN database, such as DB-IP's free "IP to ASN Lite" (CC BY 4.0): the network an address is in,
// and who runs it, by its autonomous system.
type Providers struct {
	Path string
	db   *mmdb.DB

	mu     sync.Mutex
	places map[int]string // the provider of a record, by its place in the database
}

// OpenASN reads an ASN database.
func OpenASN(path string) (*Providers, error) {
	db, err := mmdb.Open(path)
	if err != nil {
		return nil, err
	}
	return &Providers{Path: path, db: db, places: map[int]string{}}, nil
}

// FindASN opens the ASN database to use, as Find does the country database: the one that's named (by --asn or
// TLOG_ASN), or else the one at ASNPath when there's one; nil without either.
func FindASN(named string) (providers *Providers, note string, err error) {
	if named != "" {
		providers, err = OpenASN(named)
		if err != nil {
			return nil, "", fmt.Errorf("the ASN database: %w", err)
		}
		return providers, old(providers.db, "ASN", time.Now()), nil
	}
	if _, err := os.Lstat(ASNPath); err != nil {
		return nil, "", nil
	}
	providers, err = OpenASN(ASNPath)
	if err != nil {
		return nil, fmt.Sprintf("no providers: %v", err), nil
	}
	return providers, old(providers.db, "ASN", time.Now()), nil
}

// MaxOrganisation is the longest name of an organisation that's kept: a real one is far shorter.
const MaxOrganisation = 100

// Of is the provider of a client: its autonomous system's number and the name of the organisation that runs it,
// as "AS64496 Example Networks", or "AS64496" without a name; "" when it's not an address, or one the database
// doesn't know.
func (p *Providers) Of(client string) string {
	address, err := netip.ParseAddr(client)
	if err != nil {
		return ""
	}
	place, ok := p.db.Find(address)
	if !ok {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	provider, known := p.places[place]
	if !known {
		record, _ := p.db.Record(place)
		fields, _ := record.(map[string]any)
		number, _ := fields["autonomous_system_number"].(uint64)
		name, _ := fields["autonomous_system_organization"].(string)
		provider = Provider(number, name)
		p.places[place] = provider
	}
	return provider
}

// Provider writes a provider as Of gives it: "" for a number that can't be one.
func Provider(number uint64, organisation string) string {
	if number == 0 || number > 1<<32-1 {
		return ""
	}
	text := "AS" + strconv.FormatUint(number, 10)
	// One line of text that can be shown: no control characters, and not too long.
	organisation = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(organisation, "?"), func(r rune) bool {
		return r < ' ' || r == 0x7f || r == ' '
	}), " ")
	if len(organisation) > MaxOrganisation {
		organisation = strings.ToValidUTF8(organisation[:MaxOrganisation], "")
	}
	if organisation != "" {
		text += " " + organisation
	}
	return text
}

// ProviderNumber is the number of a provider that Of gave, such as 64496 of "AS64496 Example Networks"; 0 for none.
func ProviderNumber(provider string) uint64 {
	as, _, _ := strings.Cut(provider, " ")
	n, err := strconv.ParseUint(strings.TrimPrefix(as, "AS"), 10, 32)
	if err != nil || !strings.HasPrefix(as, "AS") {
		return 0
	}
	return n
}

// ProviderName is the organisation of a provider that Of gave: "Example Networks" of "AS64496 Example Networks".
func ProviderName(provider string) string {
	_, name, _ := strings.Cut(provider, " ")
	return name
}

// Credit is whose data the providers are, as Countries.Credit.
func (p *Providers) Credit() string { return credit(p.db, p.Path, "providers") }
