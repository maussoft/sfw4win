package rule

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// NormPorts checks a list of ports and writes it as Windows does: ports
// and ranges with a dash, separated by commas. A range can be typed with a
// colon, as in ufw. "any" and "*" give the empty string.
func NormPorts(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" || strings.EqualFold(s, "any") {
		return "", nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(strings.ReplaceAll(part, ":", "-"), "-")
		a, err := port(lo)
		if err != nil {
			return "", fmt.Errorf("bad port %q", part)
		}
		if !isRange {
			out = append(out, strconv.Itoa(a))
			continue
		}
		b, err := port(hi)
		if err != nil || b < a {
			return "", fmt.Errorf("bad port range %q", part)
		}
		out = append(out, strconv.Itoa(a)+"-"+strconv.Itoa(b))
	}
	return strings.Join(out, ","), nil
}

func port(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return n, nil
}

// keywords are the names that Windows takes for an address.
var keywords = []string{"LocalSubnet", "DNS", "DHCP", "WINS", "DefaultGateway", "Internet", "Intranet",
	"IntranetRemoteAccess", "PlayToDevice"}

// NormAddr checks a list of addresses and writes it in one way: an
// address, a network as address/bits, a range or a keyword of Windows,
// separated by commas. It also reads what Windows gives back, where a
// network has a mask ("192.168.1.0/255.255.255.0"). "any" and "*" give
// the empty string.
func NormAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" || strings.EqualFold(s, "any") || strings.EqualFold(s, "anywhere") {
		return "", nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		a, err := normOneAddr(strings.TrimSpace(part))
		if err != nil {
			return "", err
		}
		if a == "" { // any, in a list: the list is any
			return "", nil
		}
		out = append(out, a)
	}
	return strings.Join(out, ","), nil
}

func normOneAddr(s string) (string, error) {
	if s == "*" {
		return "", nil
	}
	for _, k := range keywords {
		if strings.EqualFold(s, k) {
			return k, nil
		}
	}
	bad := fmt.Errorf("bad address %q", s)
	if lo, hi, ok := strings.Cut(s, "-"); ok { // a range
		a, err1 := netip.ParseAddr(lo)
		b, err2 := netip.ParseAddr(hi)
		if err1 != nil || err2 != nil || a.Is4() != b.Is4() || b.Less(a) {
			return "", bad
		}
		if a == b {
			return a.String(), nil
		}
		return a.String() + "-" + b.String(), nil
	}
	addr, mask, hasMask := strings.Cut(s, "/")
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "", bad
	}
	if !hasMask {
		return a.String(), nil
	}
	bits, err := strconv.Atoi(mask)
	if err != nil { // a mask, as Windows writes it for IPv4
		m, merr := netip.ParseAddr(mask)
		if merr != nil || !m.Is4() || !a.Is4() {
			return "", bad
		}
		if bits, err = maskBits(m.As4()); err != nil {
			return "", bad
		}
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "", bad
	}
	if bits == a.BitLen() {
		return a.String(), nil
	}
	return p.String(), nil
}

// maskBits counts the ones of a network mask, which must come first.
func maskBits(m [4]byte) (int, error) {
	v := uint32(m[0])<<24 | uint32(m[1])<<16 | uint32(m[2])<<8 | uint32(m[3])
	bits := 0
	for v&0x80000000 != 0 {
		bits++
		v <<= 1
	}
	if v != 0 {
		return 0, fmt.Errorf("bad mask")
	}
	return bits, nil
}

// NormIface checks the name of a network interface, as Windows shows it
// in its settings: "Ethernet", "Wi-Fi" or "vEthernet (WSL)". "any" and
// "*" give the empty string.
func NormIface(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" || strings.EqualFold(s, "any") {
		return "", nil
	}
	if len(s) > 256 || strings.ContainsAny(s, "\"\t\r\n,") {
		return "", fmt.Errorf("bad interface %q", s)
	}
	return s, nil
}
