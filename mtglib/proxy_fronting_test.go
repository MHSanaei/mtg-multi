package mtglib_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/mtg-multi/antireplay"
	"github.com/mhsanaei/mtg-multi/events"
	"github.com/mhsanaei/mtg-multi/ipblocklist"
	"github.com/mhsanaei/mtg-multi/ipblocklist/files"
	"github.com/mhsanaei/mtg-multi/logger"
	"github.com/mhsanaei/mtg-multi/mtglib"
	"github.com/mhsanaei/mtg-multi/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/yl2chen/cidranger"
)

const (
	frontingSecretHost = "front.example"
	frontingReply      = "front-reply"
)

// recordingFront is a local stand-in for the fronting target: it keeps what
// every relayed connection sent and answers each one with frontingReply.
type recordingFront struct {
	listener net.Listener
	readSize int

	mu       sync.Mutex
	received [][]byte
}

func startRecordingFront(t *testing.T, sizes ...int) *recordingFront {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	front := &recordingFront{listener: listener}
	if len(sizes) > 0 {
		front.readSize = sizes[0]
	}

	t.Cleanup(func() { listener.Close() }) //nolint: errcheck

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go front.serve(conn)
		}
	}()

	return front
}

func (f *recordingFront) serve(conn net.Conn) {
	defer conn.Close() //nolint: errcheck

	conn.SetReadDeadline(time.Now().Add(5 * time.Second)) //nolint: errcheck

	var buf []byte
	var n int
	if f.readSize > 0 {
		buf = make([]byte, f.readSize)
		n, _ = io.ReadFull(conn, buf)
	} else {
		buf = make([]byte, 4096)
		n, _ = conn.Read(buf)
	}

	f.mu.Lock()
	f.received = append(f.received, buf[:n])
	f.mu.Unlock()

	conn.Write([]byte(frontingReply)) //nolint: errcheck
}

func (f *recordingFront) Received() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([][]byte(nil), f.received...)
}

func (f *recordingFront) Port() uint {
	return uint(f.listener.Addr().(*net.TCPAddr).Port) //nolint: forcetypeassert, gosec
}

// startFrontingProxy starts a proxy with one secret for frontingSecretHost that
// fronts to front, and returns the proxy address and its /stats URL.
func startFrontingProxy(t *testing.T, front *recordingFront, requireSNIMatch bool) (string, string) {
	t.Helper()

	return startProxyForSecret(t, mtglib.GenerateSecret(frontingSecretHost), front, requireSNIMatch)
}

// startProxyForSecret is startFrontingProxy for a secret the test knows, so it
// can act as the user "alice".
func startProxyForSecret(
	t *testing.T,
	secret mtglib.Secret,
	front *recordingFront,
	requireSNIMatch bool,
) (string, string) {
	t.Helper()

	dialer, err := network.NewDefaultDialer(0, 0)
	require.NoError(t, err)

	ntw, err := network.NewNetwork(dialer, "mtgtest", "1.1.1.1", 0)
	require.NoError(t, err)

	allowlist, _ := ipblocklist.NewFireholFromFiles(
		logger.NewNoopLogger(),
		1,
		[]files.File{files.NewMem([]*net.IPNet{cidranger.AllIPv4, cidranger.AllIPv6})},
		nil,
	)

	go allowlist.Run(time.Second)

	require.Eventually(t, func() bool {
		return allowlist.Contains(net.ParseIP("127.0.0.1"))
	}, 5*time.Second, 10*time.Millisecond, "the allowlist was not loaded in time")

	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	apiAddr := apiListener.Addr().String()

	require.NoError(t, apiListener.Close())

	proxy, err := mtglib.NewProxy(mtglib.ProxyOpts{
		Secrets:                       map[string]mtglib.Secret{"alice": secret},
		Network:                       ntw,
		AntiReplayCache:               antireplay.NewNoop(),
		IPBlocklist:                   ipblocklist.NewNoop(),
		IPAllowlist:                   allowlist,
		EventStream:                   events.NewNoopStream(),
		Logger:                        logger.NewNoopLogger(),
		UseTestDCs:                    true,
		DomainFrontingHost:            "127.0.0.1",
		DomainFrontingPort:            front.Port(),
		DomainFrontingRequireSNIMatch: requireSNIMatch,
		APIBindTo:                     apiAddr,
	})
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go proxy.Serve(listener) //nolint: errcheck

	t.Cleanup(func() {
		listener.Close() //nolint: errcheck
		proxy.Shutdown()
	})

	return listener.Addr().String(), "http://" + apiAddr + "/stats"
}

// clientHello builds a TLS ClientHello record whose SNI extension lists names
// back to back; no names yields a ClientHello without any extension.
func clientHello(names ...string) []byte {
	body := &bytes.Buffer{}
	body.Write([]byte{3, 3})
	body.Write(bytes.Repeat([]byte{0x42}, 32))
	body.WriteByte(0)
	body.Write([]byte{0, 2, 0x13, 0x01})
	body.Write([]byte{1, 0})

	extensions := &bytes.Buffer{}

	if len(names) > 0 {
		list := &bytes.Buffer{}
		list.WriteByte(0)

		for _, name := range names {
			binary.Write(list, binary.BigEndian, uint16(len(name))) //nolint: errcheck, gosec
			list.WriteString(name)
		}

		extensions.Write([]byte{0, 0})
		binary.Write(extensions, binary.BigEndian, uint16(list.Len()+2)) //nolint: errcheck, gosec
		binary.Write(extensions, binary.BigEndian, uint16(list.Len()))   //nolint: errcheck, gosec
		extensions.Write(list.Bytes())
	}

	binary.Write(body, binary.BigEndian, uint16(extensions.Len())) //nolint: errcheck, gosec
	body.Write(extensions.Bytes())

	record := &bytes.Buffer{}
	record.Write([]byte{0x16, 3, 1})
	binary.Write(record, binary.BigEndian, uint16(body.Len()+4)) //nolint: errcheck, gosec
	record.Write([]byte{1, 0})
	binary.Write(record, binary.BigEndian, uint16(body.Len())) //nolint: errcheck, gosec
	record.Write(body.Bytes())

	return record.Bytes()
}

// sendToProxy writes payload to the proxy and returns everything it answers
// until the proxy closes the connection.
func sendToProxy(t *testing.T, addr string, payload []byte) []byte {
	t.Helper()

	conn := dialProxy(t, addr)
	defer conn.Close() //nolint: errcheck

	_, err := conn.Write(payload)
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))

	// A connection closed with unread input ends in a reset, not in EOF.
	answer, err := io.ReadAll(conn)

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("the proxy kept the connection open")
	}

	return answer
}

func frontingStats(t *testing.T, statsURL string) mtglib.StatsResponse {
	t.Helper()

	resp, err := http.Get(statsURL) //nolint: noctx
	require.NoError(t, err)

	defer resp.Body.Close() //nolint: errcheck

	var stats mtglib.StatsResponse

	require.NoError(t, json.NewDecoder(resp.Body).Decode(&stats))

	return stats
}

// With require-sni-match, a connection that does not name exactly the secret's
// hostname must be closed without ever reaching the fronting target: otherwise
// the proxy relays any site its fronting CDN hosts to whoever asks for it.
func TestFrontingRequireSNIMatch(t *testing.T) {
	t.Parallel()

	rejected := map[string][]byte{
		"a foreign hostname":                        clientHello("other-tenant.example"),
		"no SNI at all":                             clientHello(),
		"not a TLS handshake":                       []byte("GET / HTTP/1.1\r\nHost: other-tenant.example\r\n\r\n"),
		"a foreign hostname next to the secret one": clientHello("other-tenant.example", frontingSecretHost),
	}

	for name, payload := range rejected {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			front := startRecordingFront(t, len(payload))
			proxyAddr, statsURL := startFrontingProxy(t, front, true)

			assert.Empty(t, sendToProxy(t, proxyAddr, payload))
			assert.Empty(t, front.Received())

			assert.Equal(t, mtglib.FrontingStatsJSON{Rejected: 1}, frontingStats(t, statsURL).Fronting)
		})
	}

	t.Run("the secret hostname is still fronted", func(t *testing.T) {
		t.Parallel()

		hello := clientHello(frontingSecretHost)
		front := startRecordingFront(t, len(hello))
		proxyAddr, statsURL := startFrontingProxy(t, front, true)

		assert.Equal(t, frontingReply, string(sendToProxy(t, proxyAddr, hello)))
		assert.Equal(t, [][]byte{hello}, front.Received())
		assert.Zero(t, frontingStats(t, statsURL).Fronting.Rejected)
	})

	t.Run("0x0303 records keep strict SNI and original framing", func(t *testing.T) {
		t.Parallel()

		hello := clientHello(frontingSecretHost)
		// Split inside the handshake header to exercise the original wire framing.
		const split = 3
		body := hello[5:]
		first := []byte{0x16, 3, 3, 0, split}
		fragmented := append(first, body[:split]...)
		fragmented = append(fragmented, 0x16, 3, 3)
		fragmented = binary.BigEndian.AppendUint16(fragmented, uint16(len(body)-split)) //nolint: gosec
		fragmented = append(fragmented, body[split:]...)

		front := startRecordingFront(t, len(fragmented))
		proxyAddr, statsURL := startFrontingProxy(t, front, true)
		require.Equal(t, frontingReply, string(sendToProxy(t, proxyAddr, fragmented)))
		require.Equal(t, [][]byte{fragmented}, front.Received())

		rejected := [][]byte{
			clientHello("other-tenant.example"),
			clientHello(),
			clientHello("other-tenant.example", frontingSecretHost),
			clientHello(frontingSecretHost),
		}
		for i, payload := range rejected {
			payload[2] = 3
			if i == len(rejected)-1 {
				payload[2] = 4
			}
			require.Empty(t, sendToProxy(t, proxyAddr, payload))
		}
		require.Equal(t, [][]byte{fragmented}, front.Received())
		require.EqualValues(t, len(rejected), frontingStats(t, statsURL).Fronting.Rejected)
	})
}

// Fronted traffic carries no secret, so it never showed up in /stats: a proxy
// relaying gigabytes to its fronting domain reported zero bytes.
func TestFrontingTrafficIsCounted(t *testing.T) {
	t.Parallel()

	hello := clientHello("other-tenant.example")
	front := startRecordingFront(t, len(hello))
	proxyAddr, statsURL := startFrontingProxy(t, front, false)

	require.Equal(t, frontingReply, string(sendToProxy(t, proxyAddr, hello)))
	require.Equal(t, [][]byte{hello}, front.Received())

	want := mtglib.FrontingStatsJSON{
		BytesIn:  int64(len(hello)),
		BytesOut: int64(len(frontingReply)),
	}

	require.Eventually(t, func() bool {
		return frontingStats(t, statsURL).Fronting == want
	}, 5*time.Second, 10*time.Millisecond, "fronting stats never reached %+v", want)

	alice := frontingStats(t, statsURL).Users["alice"]

	assert.Zero(t, alice.BytesIn)
	assert.Zero(t, alice.BytesOut)
}
