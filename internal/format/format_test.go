package format

import "testing"

func TestComma(t *testing.T) {
	for n, want := range map[int]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 123456: "123,456",
		1234567: "1,234,567", -123: "-123", -1234: "-1,234"} {
		if got := Comma(n); got != want {
			t.Errorf("%d: %q, not %q", n, got, want)
		}
	}
}

func TestPlural(t *testing.T) {
	for _, c := range []struct {
		n          int
		word, want string
	}{{0, "value", "0 values"}, {1, "value", "1 value"}, {2, "address", "2 addresses"}, {1, "address", "1 address"},
		{1500, "request", "1,500 requests"}} {
		if got := Plural(c.n, c.word); got != c.want {
			t.Errorf("%d %s: %q, not %q", c.n, c.word, got, c.want)
		}
	}
}

func TestOrDash(t *testing.T) {
	if OrDash("") != "-" || OrDash("x") != "x" {
		t.Error(OrDash(""), OrDash("x"))
	}
}
