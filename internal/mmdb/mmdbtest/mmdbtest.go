// Package mmdbtest writes small MMDB files, for the tests: nothing here is used by tlog itself.
package mmdbtest

import (
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"time"
)

// Pointer is a value that's written as a pointer to where it was written before.
type Pointer struct{ Value any }

// Raw is bytes that are written as they are, for values the writer doesn't know.
type Raw []byte

// Encode writes a value: a map[string]any, []any, string, uint16, uint32, uint64, int (as a uint32), int32, bool,
// float64, []byte, Raw, or a Pointer to a string that was written before in seen.
func Encode(out []byte, value any, seen map[string]int) []byte {
	control := func(kind, size int) {
		first := kind << 5
		if kind > 7 {
			first = 0
		}
		switch {
		case size < 29:
			out = append(out, byte(first|size))
		case size < 285:
			out = append(out, byte(first|29))
		case size < 65821:
			out = append(out, byte(first|30))
		default:
			out = append(out, byte(first|31))
		}
		if kind > 7 {
			out = append(out, byte(kind-7))
		}
		switch {
		case size < 29:
		case size < 285:
			out = append(out, byte(size-29))
		case size < 65821:
			out = binary.BigEndian.AppendUint16(out, uint16(size-285))
		default:
			out = append(out, byte((size-65821)>>16), byte((size-65821)>>8), byte(size-65821))
		}
	}
	number := func(kind int, n uint64, most int) {
		b := binary.BigEndian.AppendUint64(nil, n)
		for len(b) > 0 && b[0] == 0 {
			b = b[1:]
		}
		if len(b) > most {
			panic(fmt.Sprint(n, " doesn't fit"))
		}
		control(kind, len(b))
		out = append(out, b...)
	}
	switch v := value.(type) {
	case Raw:
		out = append(out, v...)
	case Pointer:
		at, ok := seen[v.Value.(string)]
		if !ok {
			panic("a pointer to what wasn't written")
		}
		switch {
		case at < 2048:
			out = append(out, byte(1<<5|at>>8), byte(at))
		case at < 526336:
			at -= 2048
			out = append(out, byte(1<<5|1<<3|at>>16), byte(at>>8), byte(at))
		default:
			out = append(out, byte(1<<5|3<<3))
			out = binary.BigEndian.AppendUint32(out, uint32(at))
		}
	case string:
		if seen != nil {
			if _, ok := seen[v]; !ok {
				seen[v] = len(out)
			}
		}
		control(2, len(v))
		out = append(out, v...)
	case []byte:
		control(4, len(v))
		out = append(out, v...)
	case uint16:
		number(5, uint64(v), 2)
	case int:
		number(6, uint64(v), 4)
	case uint32:
		number(6, uint64(v), 4)
	case uint64:
		number(9, v, 8)
	case int32:
		control(8, 4)
		out = binary.BigEndian.AppendUint32(out, uint32(v))
	case bool:
		size := 0
		if v {
			size = 1
		}
		control(14, size)
	case float64:
		control(3, 8)
		out = binary.BigEndian.AppendUint64(out, math.Float64bits(v))
	case []any:
		control(11, len(v))
		for _, item := range v {
			out = Encode(out, item, seen)
		}
	case map[string]any:
		control(7, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			out = Encode(out, key, seen)
			out = Encode(out, v[key], seen)
		}
	default:
		panic(fmt.Sprintf("can't write a %T", value))
	}
	return out
}

type node struct {
	children [2]*node
	record   int // for a leaf: where its value is in the data, or -1 for none
	number   int
}

// File describes a database to write.
type File struct {
	RecordSize int            // 24, 28 or 32; 0 for 24
	IPVersion  int            // 4 or 6; 0 for 6
	Metadata   map[string]any // added to, and put in place of, what's written by itself
	Records    map[string]any // by network, such as "192.0.2.0/24" or "2001:db8::/32"; IPv4 ones go under ::/96
}

// Bytes writes the database.
func (f File) Bytes() []byte {
	recordSize, version := f.RecordSize, f.IPVersion
	if recordSize == 0 {
		recordSize = 24
	}
	if version == 0 {
		version = 6
	}
	var data []byte
	seen := map[string]int{}
	root := &node{record: -1}
	for _, network := range slices.Sorted(maps.Keys(f.Records)) {
		prefix := netip.MustParsePrefix(network)
		bits, address := prefix.Bits(), prefix.Addr().AsSlice()
		if prefix.Addr().Is4() && version == 6 {
			bits, address = bits+96, append(make([]byte, 12), address...)
		}
		at := root
		for i := range bits {
			bit := address[i/8] >> (7 - i%8) & 1
			if at.children[bit] == nil {
				at.children[bit] = &node{record: -1}
			}
			at = at.children[bit]
		}
		at.record = len(data)
		data = Encode(data, f.Records[network], seen)
	}
	// Number the nodes that have children; the others are records.
	var nodes []*node
	for queue := []*node{root}; len(queue) > 0; queue = queue[1:] {
		n := queue[0]
		if n.children[0] == nil && n.children[1] == nil && n != root {
			continue
		}
		n.number = len(nodes)
		nodes = append(nodes, n)
		for _, child := range n.children {
			if child != nil {
				queue = append(queue, child)
			}
		}
	}
	var out []byte
	for _, n := range nodes {
		var records [2]uint32
		for i, child := range n.children {
			switch {
			case child == nil:
				records[i] = uint32(len(nodes))
			case child.children[0] != nil || child.children[1] != nil:
				records[i] = uint32(child.number)
			case child.record < 0:
				records[i] = uint32(len(nodes))
			default:
				records[i] = uint32(len(nodes) + 16 + child.record)
			}
		}
		switch recordSize {
		case 24:
			out = append(out, byte(records[0]>>16), byte(records[0]>>8), byte(records[0]), byte(records[1]>>16),
				byte(records[1]>>8), byte(records[1]))
		case 28:
			out = append(out, byte(records[0]>>16), byte(records[0]>>8), byte(records[0]),
				byte(records[0]>>24&0x0f)<<4|byte(records[1]>>24&0x0f), byte(records[1]>>16), byte(records[1]>>8), byte(records[1]))
		default:
			out = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(out, records[0]), records[1])
		}
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...) // the format's mark of where the metadata starts
	meta := map[string]any{
		"binary_format_major_version": uint16(2), "binary_format_minor_version": uint16(0),
		"build_epoch": uint64(time.Now().Unix()), "database_type": "Test-Country",
		"description": map[string]any{"en": "A database for the tests"}, "ip_version": uint16(version),
		"languages": []any{"en"}, "node_count": uint32(len(nodes)), "record_size": uint16(recordSize),
	}
	maps.Copy(meta, f.Metadata)
	return Encode(out, meta, nil)
}

// Country is a record as a country database has it.
func Country(code, name string) map[string]any {
	country := map[string]any{"iso_code": code}
	if name != "" {
		country["names"] = map[string]any{"en": name, "fr": name + " (fr)"}
	}
	return map[string]any{"country": country, "continent": map[string]any{"code": "XX"}}
}

// ASN is a record as an ASN database has it: the number of the autonomous system, and its organisation when name
// isn't "". DB-IP's and others' have the number as a uint32.
func ASN(number uint32, name string) map[string]any {
	record := map[string]any{"autonomous_system_number": number}
	if name != "" {
		record["autonomous_system_organization"] = name
	}
	return record
}
