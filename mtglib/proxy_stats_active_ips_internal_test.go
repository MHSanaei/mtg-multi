package mtglib

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readStats returns the raw /stats response.
func readStats(t *testing.T, stats *ProxyStats) []byte {
	t.Helper()

	rec := httptest.NewRecorder()
	stats.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	return rec.Body.Bytes()
}

func readActiveIPs(t *testing.T, stats *ProxyStats, name string) []string {
	t.Helper()

	var resp StatsResponse
	require.NoError(t, json.Unmarshal(readStats(t, stats), &resp))

	user, ok := resp.Users[name]
	require.True(t, ok, "user %q is missing in /stats", name)

	return user.ActiveIPs
}

func TestClientAddr(t *testing.T) {
	t.Parallel()

	testData := map[string]struct {
		ip   net.IP
		want netip.Addr
	}{
		"nil":                {ip: nil},
		"unspecified v4":     {ip: net.IPv4zero},
		"unspecified v6":     {ip: net.IPv6unspecified},
		"garbage":            {ip: net.IP{1, 2, 3}},
		"v4 in 16 bytes":     {ip: net.ParseIP("203.0.113.7"), want: netip.MustParseAddr("203.0.113.7")},
		"v4 in 4 bytes":      {ip: net.IPv4(203, 0, 113, 7).To4(), want: netip.MustParseAddr("203.0.113.7")},
		"v4-mapped v6":       {ip: net.ParseIP("::ffff:203.0.113.7"), want: netip.MustParseAddr("203.0.113.7")},
		"v6":                 {ip: net.ParseIP("2001:db8::1"), want: netip.MustParseAddr("2001:db8::1")},
		"v6 loopback (kept)": {ip: net.IPv6loopback, want: netip.MustParseAddr("::1")},
	}

	for name, tc := range testData {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, clientAddr(tc.ip))
		})
	}
}

// Sessions are counted per address: an address stays while it has at least
// one live session and goes away with the last one.
func TestActiveIPsCountSessionsPerAddress(t *testing.T) {
	t.Parallel()

	stats := NewProxyStats()
	stats.PreRegister("alice")
	st := stats.getOrCreate("alice")

	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("198.51.100.2")

	st.startSession(a)
	st.startSession(a)
	st.startSession(b)
	assert.Equal(t, []string{"192.0.2.1", "198.51.100.2"}, readActiveIPs(t, stats, "alice"))

	st.endSession(a)
	assert.Equal(t, []string{"192.0.2.1", "198.51.100.2"}, readActiveIPs(t, stats, "alice"),
		"192.0.2.1 still has a live session")

	st.endSession(b)
	assert.Equal(t, []string{"192.0.2.1"}, readActiveIPs(t, stats, "alice"))

	st.endSession(a)
	assert.Empty(t, readActiveIPs(t, stats, "alice"))
	assert.Zero(t, st.connections.Load())
	assert.Nil(t, st.ips, "an empty map is dropped so it does not keep its memory")

	// An extra end (cannot happen in ServeConn) does not go negative or
	// resurrect the address.
	st.removeIP(a)
	assert.Nil(t, st.ips)
}

// A session with an unknown address is counted in connections but not listed.
func TestActiveIPsSkipUnknownAddress(t *testing.T) {
	t.Parallel()

	stats := NewProxyStats()
	stats.PreRegister("alice")
	st := stats.getOrCreate("alice")

	st.startSession(clientAddr(net.IPv4zero))
	assert.EqualValues(t, 1, st.connections.Load())
	assert.Empty(t, readActiveIPs(t, stats, "alice"))
	assert.Nil(t, st.ips)

	st.endSession(clientAddr(net.IPv4zero))
	assert.Zero(t, st.connections.Load())
}

// The exact wire format: a JSON array of plain address strings under
// users.<name>.active_ips, [] (not null) when there are none, IPv4 before
// IPv6, numeric order, IPv4-mapped addresses as plain IPv4.
func TestActiveIPsJSONShape(t *testing.T) {
	t.Parallel()

	stats := NewProxyStats()
	stats.PreRegister("alice")
	stats.PreRegister("idle")
	st := stats.getOrCreate("alice")

	for _, ip := range []string{"2001:db8::1", "10.0.0.10", "::ffff:10.0.0.2", "10.0.0.2"} {
		st.startSession(clientAddr(net.ParseIP(ip)))
	}

	var raw struct {
		Users map[string]map[string]json.RawMessage `json:"users"`
	}
	require.NoError(t, json.Unmarshal(readStats(t, stats), &raw))

	assert.JSONEq(t, `["10.0.0.2","10.0.0.10","2001:db8::1"]`, string(raw.Users["alice"]["active_ips"]))
	assert.JSONEq(t, `[]`, string(raw.Users["idle"]["active_ips"]))

	// The other per-user fields are still there.
	for _, field := range []string{"connections", "bytes_in", "bytes_out", "last_seen"} {
		assert.Contains(t, raw.Users["alice"], field)
	}

	assert.JSONEq(t, `4`, string(raw.Users["alice"]["connections"]))
}

// Sessions start and end from many goroutines while /stats is read; run with
// -race. At the end nothing is left.
func TestActiveIPsConcurrent(t *testing.T) {
	t.Parallel()

	stats := NewProxyStats()
	stats.PreRegister("alice")
	st := stats.getOrCreate("alice")

	addrs := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.2"),
		netip.MustParseAddr("2001:db8::1"),
	}

	stop := make(chan struct{})
	readerDone := make(chan struct{})

	go func() {
		defer close(readerDone)

		for {
			select {
			case <-stop:
				return
			default:
				rec := httptest.NewRecorder()
				stats.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
			}
		}
	}()

	var wg sync.WaitGroup

	for i := range 16 {
		wg.Go(func() {
			addr := addrs[i%len(addrs)]

			for range 500 {
				st.startSession(addr)
				st.endSession(addr)
			}
		})
	}

	// A long-lived session from one address must survive all the churn.
	keep := netip.MustParseAddr("203.0.113.9")
	st.startSession(keep)

	wg.Wait()
	close(stop)
	<-readerDone

	assert.Equal(t, []string{"203.0.113.9"}, readActiveIPs(t, stats, "alice"))
	assert.EqualValues(t, 1, st.connections.Load())

	st.endSession(keep)
	assert.Empty(t, readActiveIPs(t, stats, "alice"))
	assert.Nil(t, st.ips)
}
