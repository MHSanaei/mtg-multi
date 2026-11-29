package mtglib_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/mhsanaei/mtg-multi/mtglib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signClientHello turns hello into the ClientHello of a real FakeTLS client:
// its random becomes the HMAC of the record with a zero random, keyed by the
// secret, with the timestamp mixed into the last 4 bytes.
func signClientHello(hello, key []byte, at time.Time) []byte {
	const (
		randomOffset = 11
		randomLen    = 32
	)

	signed := append([]byte(nil), hello...)
	clear(signed[randomOffset : randomOffset+randomLen])

	mac := hmac.New(sha256.New, key)
	mac.Write(signed)
	random := mac.Sum(nil)

	var timestamp [4]byte

	binary.LittleEndian.PutUint32(timestamp[:], uint32(at.Unix())) //nolint: gosec

	for i := range timestamp {
		random[randomLen-len(timestamp)+i] ^= timestamp[i]
	}

	copy(signed[randomOffset:], random)

	return signed
}

// A client that passes the FakeTLS handshake is listed under its user with the
// address of the accepted connection, and goes away when it disconnects.
func TestActiveIPsThroughServeConn(t *testing.T) {
	t.Parallel()

	secret := mtglib.GenerateSecret(frontingSecretHost)
	proxyAddr, statsURL := startProxyForSecret(t, secret, startRecordingFront(t), false)

	alice := func() mtglib.UserStatsJSON {
		return frontingStats(t, statsURL).Users["alice"]
	}

	require.Equal(t, []string{}, alice().ActiveIPs)

	client := dialProxy(t, proxyAddr)
	defer client.Close() //nolint: errcheck

	_, err := client.Write(signClientHello(clientHello(frontingSecretHost), secret.Key[:], time.Now()))
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return alice().Connections == 1
	}, 5*time.Second, 10*time.Millisecond, "the handshake was not accepted")
	assert.Equal(t, []string{"127.0.0.1"}, alice().ActiveIPs)

	require.NoError(t, client.Close())

	require.Eventually(t, func() bool {
		user := alice()

		return user.Connections == 0 && len(user.ActiveIPs) == 0
	}, 5*time.Second, 10*time.Millisecond, "the session is still listed after the client went away")
}
