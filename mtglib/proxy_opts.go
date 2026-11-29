package mtglib

import (
	"net"
	"time"
)

// SecretConfig is the full set of runtime-swappable secret state produced by a
// SecretsReloader: the named secrets plus the optional advertising tags. It is
// what POST /reload re-reads from the config file and what the management API
// mutators build before an atomic swap.
type SecretConfig struct {
	// Secrets is the name->secret map. It must be non-empty and every secret
	// must be valid.
	Secrets map[string]Secret

	// SecretAdTags carries optional per-secret advertising tag overrides keyed
	// by secret name. A name absent here falls back to GlobalAdTag.
	SecretAdTags map[string][AdTagLength]byte

	// GlobalAdTag is the advertising tag applied to any secret without an
	// override. nil means no advertising (the direct-DC path).
	GlobalAdTag *[AdTagLength]byte

	// Limits carries optional per-secret governance limits (data quota, expiry,
	// disabled flag) keyed by secret name. A name absent here has no limits. It
	// is swapped in atomically together with the secrets, so a reload or API
	// mutation can change limits without a restart.
	Limits map[string]SecretLimits
}

// ProxyOpts is a structure with settings to mtg proxy.
//
// This is not required per se, but this is to shorten function signature and
// give an ability to conveniently provide default values.
type ProxyOpts struct {
	// Secret defines a secret which should be used by a proxy.
	//
	// Deprecated: Use Secrets instead for multi-secret support.
	// Kept for backward compatibility.
	Secret Secret

	// Secrets defines a map of named secrets which should be used by a proxy.
	// If set, Secret is ignored. During FakeTLS handshake, each secret is
	// tried until one validates.
	Secrets map[string]Secret

	// Network defines a network instance which should be used for all network
	// communications made by proxies.
	//
	// This is a mandatory setting.
	Network Network

	// AntiReplayCache defines an instance of antireplay cache.
	//
	// This is a mandatory setting.
	AntiReplayCache AntiReplayCache

	// IPBlocklist defines an instance of IP blocklist.
	//
	// This is a mandatory setting.
	IPBlocklist IPBlocklist

	// IPAllowlist defines a whitelist of IPs to allow to use proxy.
	//
	// This is an optional setting, ignored by default (no restrictions).
	IPAllowlist IPBlocklist

	// EventStream defines an instance of event stream.
	//
	// This ia a mandatory setting.
	EventStream EventStream

	// Logger defines an instance of the logger.
	//
	// This is a mandatory setting.
	Logger Logger

	// BufferSize is a size of the copy buffer in bytes.
	//
	// Please remember that we multiply this number in 2, because when we relay
	// between proxies, we have to create 2 intermediate buffers: to and from.
	//
	// This is an optional setting.
	//
	// Deprecated: this setting is no longer makes any effect.
	BufferSize uint

	// Concurrency is a size of the worker pool for connection management.
	//
	// If we have more connections than this number, they are going to be
	// rejected.
	//
	// This is an optional setting.
	Concurrency uint

	// IdleTimeout is a timeout for relay when we have to break a stream.
	//
	// This is a timeout for any activity. So, if we have any message which will
	// pass to either direction, a timer is reset. If we have no any reads or
	// writes for this timeout, a connection will be aborted.
	//
	// This is an optional setting.
	IdleTimeout time.Duration

	// HandshakeTimeout is a timeout during which all handshake ceremonies must
	// be completed, otherwise this process will be aborted
	//
	// This is an optional setting.
	HandshakeTimeout time.Duration

	// TolerateTimeSkewness is a time boundary that defines a time range where
	// faketls timestamp is acceptable.
	//
	// This means that if if you got a timestamp X, now is Y, then if |X-Y| <
	// TolerateTimeSkewness, then you accept a packet.
	//
	// This is an optional setting.
	TolerateTimeSkewness time.Duration

	// PreferIP defines an IP connectivity preference. Valid values are:
	// 'prefer-ipv4', 'prefer-ipv6', 'only-ipv4', 'only-ipv6'.
	//
	// This is an optional setting.
	PreferIP string

	// AutoUpdate defines if it is required to auto update proxy list from
	// Telegram instead of relying on a hardcoded list.
	//
	// This is an optional setting.
	AutoUpdate bool

	// DomainFrontingPort is a port we use to connect to a fronting domain.
	//
	// This is required because secret does not specify a port. It specifies a
	// hostname only.
	//
	// This is an optional setting.
	DomainFrontingPort uint

	// DomainFrontingHost is the address to use when connecting to the
	// fronting domain instead of resolving the hostname from the secret via
	// DNS. It can be a literal IP or a hostname; hostnames are resolved at
	// dial time via the native dialer (which honours dual-stack and Happy
	// Eyeballs).
	//
	// This is useful when DNS resolution of the secret's hostname is blocked
	// or loops back to this server. The hostname from the secret is still
	// used for SNI in the TLS handshake.
	//
	// This is an optional setting.
	DomainFrontingHost string

	// DomainFrontingIP previously held the dial target for the fronting
	// domain. The setting is no longer honoured: setting it logs a warning
	// at proxy startup and the value is dropped.
	//
	// Deprecated: use DomainFrontingHost. Setting this field has no effect.
	DomainFrontingIP string

	// DomainFrontingProxyProtocol is used if communication between upstream
	// endpoint and mtg supports proxy protocol. This is useful in case
	// if mtg is also placed behind load balancer, and this will make
	// fronting webserver to know about real IP addresses
	//
	// This is an optional setting.
	DomainFrontingProxyProtocol bool

	// DomainFrontingRequireSNIMatch makes the proxy relay a connection to the
	// fronting target only when its ClientHello names a hostname of one of
	// the secrets and nothing else. Every other connection that is not a
	// valid proxy client is closed instead.
	//
	// Without it the proxy relays whatever it cannot serve. If the fronting
	// hostname lives on a CDN or any other shared host, that makes the proxy
	// an open relay to every site hosted there: the target picks the site by
	// the SNI the stranger sent.
	//
	// This is an optional setting.
	DomainFrontingRequireSNIMatch bool

	// AllowFallbackOnUnknownDC defines how proxy behaves if unknown DC was
	// requested. If this setting is set to false, then such connection will be
	// rejected. Otherwise, proxy will chose any DC.
	//
	// Telegram is designed in a way that any DC can serve any request, the
	// problem is a latency.
	//
	// This is an optional setting.
	AllowFallbackOnUnknownDC bool

	// UseTestDCs defines if we have to connect to production or to staging DCs of
	// Telegram.
	//
	// This is required if you use mtglib as an integration library for your
	// Telegram-related projects.
	//
	// This is an optional setting.
	//
	// OBSOLETE and DEPRECATED. Ignored.
	UseTestDCs bool

	// DCOverrides defines a set of IP addresses that should be used
	// with a higher priority to those that are calculated somehow by mtg.
	//
	// OBSOLETE and DEPRECATED. Ignored.
	DCOverrides map[int][]string

	// DoppelGangerURLs is a list of URLs that should be crawled by
	// mtg to calculate parameters for statistical distribution of a
	// traffic for fronting domains. If nothing is given, then predefined
	// statistics is going to be used.
	DoppelGangerURLs []string

	// DoppelGangerPerRaid defines how many time each URL from
	// DoppelGangerURLs list should be crawled per raid. We recommend to
	// have this number ~10.
	DoppelGangerPerRaid uint

	// DoppelGangerEach defines a time period between each raid. We recommend
	// to use hours here.
	DoppelGangerEach time.Duration

	// DoppelGangerDRS defines if TLS Dynamic Record Sizing is active.
	DoppelGangerDRS bool

	// APIBindTo is the address to bind the stats HTTP API server to.
	// If empty, the stats API server is not started.
	//
	// This is an optional setting.
	APIBindTo string

	// ThrottleMaxConnections is the total connection limit. When total
	// connections exceed this value, per-user caps are computed using
	// a fair-share algorithm and new connections from over-cap users
	// are rejected. 0 disables throttling.
	//
	// This is an optional setting.
	ThrottleMaxConnections uint

	// ThrottleCheckInterval is how often the throttle recomputes per-user
	// caps. Defaults to 5 seconds.
	//
	// This is an optional setting.
	ThrottleCheckInterval time.Duration

	// SecretsReloader re-reads the desired secret configuration from its source
	// (for the CLI, the config file passed to `mtg run`). When set, a POST to
	// /reload on the stats API triggers Proxy.ReloadSecrets, which calls this
	// and swaps the secret set (and advertising tags) in without a restart.
	// When nil, /reload reports the capability is unavailable and the proxy
	// behaves exactly as before.
	//
	// This is an optional setting.
	SecretsReloader func() (SecretConfig, error)

	// GlobalAdTag is the advertising tag (ad_tag from @MTProxybot) applied to
	// every secret without a per-secret override. When set, matching clients
	// are routed through Telegram middle proxies so a sponsored channel is
	// shown. nil disables advertising globally.
	//
	// This is an optional setting.
	GlobalAdTag *[AdTagLength]byte

	// SecretAdTags carries per-secret advertising tag overrides keyed by secret
	// name. A secret listed here uses its own tag instead of GlobalAdTag.
	//
	// This is an optional setting.
	SecretAdTags map[string][AdTagLength]byte

	// SecretLimits carries per-secret governance limits (data quota, expiry,
	// disabled flag) keyed by secret name. A secret absent here is unlimited,
	// never expires and is enabled.
	//
	// This is an optional setting.
	SecretLimits map[string]SecretLimits

	// UsageStateFile is the path of a JSON file where per-secret quota usage is
	// persisted so it survives restarts. When empty, quota accounting is
	// in-memory only and resets when the process restarts.
	//
	// This is an optional setting.
	UsageStateFile string

	// EmitTraffic controls whether per-read/write EventTraffic events are
	// produced for relayed connections. These events are consumed only by the
	// statsd/prometheus observers, so leave it false when no metrics sink is
	// configured: doing so skips a heap allocation (plus time.Now, a streamID
	// hash and a channel send) on every relay read and write. The CLI sets it
	// automatically when statsd or prometheus is enabled.
	//
	// This is an optional setting.
	EmitTraffic bool

	// PublicIPv4 and PublicIPv6 advertise this proxy's externally reachable
	// addresses. They are used as the proxy's own address in the middle-proxy
	// RPC handshake and RPC_PROXY_REQ; required to be correct behind NAT.
	//
	// These are optional settings.
	PublicIPv4 net.IP
	PublicIPv6 net.IP

	// AdvertisedPort is the port reported as the proxy's own port in
	// RPC_PROXY_REQ. Usually the first bind port.
	//
	// This is an optional setting.
	AdvertisedPort int

	// APIToken, when non-empty, requires every management-API request to carry
	// an "Authorization: Bearer <token>" header. Empty keeps the API
	// unauthenticated (relying on the localhost-bind convention).
	//
	// This is an optional setting.
	APIToken string

	// PendingHandshakesPerIP limits concurrent unauthenticated handshakes from
	// one client IP. A slot is released as soon as the secret is verified or
	// the connection goes to the fronting domain, so authenticated sessions are
	// never counted. Excess connections are closed. 0 disables the limit.
	//
	// It stops silent and slow connections only: a connection that sends
	// garbage goes to the fronting domain at once, releases its slot and
	// holds a worker under IdleTimeout. Addresses are counted one by one, IPv6
	// per /128, so a client with a /64 is effectively not limited. Clients
	// behind a shared address (CGNAT) share the limit, so one of them can
	// block the others for up to the handshake timeout; measure with
	// PendingHandshakesDryRun first.
	//
	// This is an optional setting.
	PendingHandshakesPerIP uint

	// PendingHandshakesDryRun observes PendingHandshakesPerIP without
	// enforcing it: excess connections are admitted and only reported.
	//
	// This is an optional setting.
	PendingHandshakesDryRun bool
}

func (p ProxyOpts) valid() error {
	switch {
	case p.Network == nil:
		return ErrNetworkIsNotDefined
	case p.AntiReplayCache == nil:
		return ErrAntiReplayCacheIsNotDefined
	case p.IPBlocklist == nil:
		return ErrIPBlocklistIsNotDefined
	case p.IPAllowlist == nil:
		return ErrIPAllowlistIsNotDefined
	case p.EventStream == nil:
		return ErrEventStreamIsNotDefined
	case p.Logger == nil:
		return ErrLoggerIsNotDefined
	}

	secrets := p.getSecrets()
	if len(secrets) == 0 {
		return ErrSecretInvalid
	}

	for _, s := range secrets {
		if !s.Valid() {
			return ErrSecretInvalid
		}
	}

	return nil
}

// getSecrets returns the effective secrets map. If Secrets is populated, it is
// returned directly. Otherwise the single Secret is wrapped in a map.
func (p ProxyOpts) getSecrets() map[string]Secret {
	if len(p.Secrets) > 0 {
		return p.Secrets
	}

	if p.Secret.Valid() {
		return map[string]Secret{"default": p.Secret}
	}

	return nil
}

func (p ProxyOpts) getConcurrency() int {
	if p.Concurrency == 0 {
		return DefaultConcurrency
	}

	return int(p.Concurrency)
}

func (p ProxyOpts) getDomainFrontingPort() int {
	if p.DomainFrontingPort == 0 {
		return DefaultDomainFrontingPort
	}

	return int(p.DomainFrontingPort)
}

func (p ProxyOpts) getTolerateTimeSkewness() time.Duration {
	if p.TolerateTimeSkewness == 0 {
		return DefaultTolerateTimeSkewness
	}

	return p.TolerateTimeSkewness
}

func (p ProxyOpts) getPreferIP() string {
	if p.PreferIP == "" {
		return DefaultPreferIP
	}

	return p.PreferIP
}

func (p ProxyOpts) getHandshakeTimeout() time.Duration {
	if p.HandshakeTimeout == 0 {
		return DefaultHandshakeTimeout
	}

	return p.HandshakeTimeout
}

func (p ProxyOpts) getIdleTimeout() time.Duration {
	if p.IdleTimeout == 0 {
		return DefaultIdleTimeout
	}

	return p.IdleTimeout
}

func (p ProxyOpts) getThrottleCheckInterval() time.Duration {
	if p.ThrottleCheckInterval == 0 {
		return 5 * time.Second //nolint: mnd
	}

	return p.ThrottleCheckInterval
}

func (p ProxyOpts) getLogger(name string) Logger {
	return p.Logger.Named(name)
}
