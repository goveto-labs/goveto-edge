package agentlog

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2"
	caddylogging "github.com/caddyserver/caddy/v2/modules/logging"
	"go.uber.org/zap/buffer"
	"go.uber.org/zap/zapcore"
)

// AccessEncoder is a purpose-built JSON encoder for Goveto access logs.
// It applies the privacy floor while fields are still structured.
type AccessEncoder struct {
	zapcore.Encoder `json:"-"`
	caddylogging.LogEncoderConfig
	RedactedHeaders []string `json:"redacted_headers,omitempty"`
}

var (
	benchmarkAccessLogsEnabled atomic.Bool
	emptyBufferPool            = buffer.NewPool()
	redactedArrayMarshaler     = zapcore.ArrayMarshalerFunc(func(array zapcore.ArrayEncoder) error {
		array.AppendString("[REDACTED]")
		return nil
	})
	privacyEncoderPool = sync.Pool{
		New: func() any { return new(privacyObjectEncoder) },
	}
	privacyMarshalerPool = sync.Pool{
		New: func() any { return new(privacyObjectMarshaler) },
	}
)

func init() {
	benchmarkAccessLogsEnabled.Store(true)
	caddy.RegisterModule(AccessEncoder{})
}

// SetBenchmarkAccessLogsEnabled is used only by the private benchmark listener.
func SetBenchmarkAccessLogsEnabled(enabled bool) {
	benchmarkAccessLogsEnabled.Store(enabled)
}

func (AccessEncoder) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.logging.encoders.goveto_access", New: func() caddy.Module { return new(AccessEncoder) }}
}

func (encoder *AccessEncoder) Provision(caddy.Context) error {
	headers := make(map[string]struct{}, len(encoder.RedactedHeaders)*2)
	for _, header := range encoder.RedactedHeaders {
		trimmed := strings.TrimSpace(header)
		if trimmed == "" {
			continue
		}
		canonical := http.CanonicalHeaderKey(trimmed)
		headers[canonical] = struct{}{}
		lower := strings.ToLower(trimmed)
		headers[lower] = struct{}{}
	}
	encoder.Encoder = accessPrivacyEncoder{
		Encoder:         zapcore.NewJSONEncoder(encoder.ZapcoreEncoderConfig()),
		redactedHeaders: headers,
	}
	return nil
}

type accessPrivacyEncoder struct {
	zapcore.Encoder
	context         accessContext
	redactedHeaders map[string]struct{}
}

type accessContext uint8

const (
	accessContextRoot accessContext = iota
	accessContextRequest
	accessContextRequestHeaders
	accessContextResponseHeaders
	accessContextOther
)

func nextAccessContext(current accessContext, key string) (accessContext, bool) {
	switch current {
	case accessContextRoot:
		if key == "request" {
			return accessContextRequest, true
		}
		if key == "resp_headers" {
			return accessContextResponseHeaders, true
		}
	case accessContextRequest:
		if key == "headers" {
			return accessContextRequestHeaders, true
		}
	}
	return accessContextOther, false
}

func (encoder accessPrivacyEncoder) AddObject(key string, marshaler zapcore.ObjectMarshaler) error {
	nextCtx, needsWrap := nextAccessContext(encoder.context, key)
	if !needsWrap {
		return encoder.Encoder.AddObject(key, marshaler)
	}
	wrapper := privacyMarshalerPool.Get().(*privacyObjectMarshaler)
	wrapper.context = nextCtx
	wrapper.redactedHeaders = encoder.redactedHeaders
	wrapper.marshaler = marshaler
	err := encoder.Encoder.AddObject(key, wrapper)
	wrapper.marshaler = nil
	wrapper.redactedHeaders = nil
	privacyMarshalerPool.Put(wrapper)
	return err
}

func (encoder accessPrivacyEncoder) AddString(key, value string) {
	if encoder.context == accessContextRequest {
		switch key {
		case "uri":
			value, _, _ = strings.Cut(value, "?")
		case "client_ip", "remote_ip":
			value = maskIP(value)
		}
	}
	encoder.Encoder.AddString(key, value)
}

func (encoder accessPrivacyEncoder) AddArray(key string, marshaler zapcore.ArrayMarshaler) error {
	if encoder.context == accessContextRequestHeaders || encoder.context == accessContextResponseHeaders {
		if isRedactedHeader(encoder.redactedHeaders, key) {
			return encoder.Encoder.AddArray(key, redactedArrayMarshaler)
		}
	}
	return encoder.Encoder.AddArray(key, marshaler)
}

func (encoder accessPrivacyEncoder) Clone() zapcore.Encoder {
	return accessPrivacyEncoder{Encoder: encoder.Encoder.Clone(), context: encoder.context, redactedHeaders: encoder.redactedHeaders}
}

func (encoder accessPrivacyEncoder) EncodeEntry(entry zapcore.Entry, fields []zapcore.Field) (*buffer.Buffer, error) {
	if !benchmarkAccessLogsEnabled.Load() {
		return emptyBufferPool.Get(), nil
	}
	if len(fields) == 0 {
		return encoder.Encoder.EncodeEntry(entry, nil)
	}
	var stack [16]zapcore.Field
	out := stack[:0]
	if len(fields) > len(stack) {
		out = make([]zapcore.Field, 0, len(fields))
	}
	var pooledWrappers [4]*privacyObjectMarshaler
	wrappedCount := 0
	var extraWrappers []*privacyObjectMarshaler
	for _, field := range fields {
		if field.Type == zapcore.ObjectMarshalerType {
			if nextCtx, needsWrap := nextAccessContext(encoder.context, field.Key); needsWrap {
				if orig, ok := field.Interface.(zapcore.ObjectMarshaler); ok {
					wrapper := privacyMarshalerPool.Get().(*privacyObjectMarshaler)
					wrapper.context = nextCtx
					wrapper.redactedHeaders = encoder.redactedHeaders
					wrapper.marshaler = orig
					field.Interface = wrapper
					if wrappedCount < len(pooledWrappers) {
						pooledWrappers[wrappedCount] = wrapper
						wrappedCount++
					} else {
						extraWrappers = append(extraWrappers, wrapper)
					}
				}
			}
		} else if field.Type == zapcore.StringType && encoder.context == accessContextRequest {
			switch field.Key {
			case "uri":
				field.String, _, _ = strings.Cut(field.String, "?")
			case "client_ip", "remote_ip":
				field.String = maskIP(field.String)
			}
		} else if field.Type == zapcore.ArrayMarshalerType && (encoder.context == accessContextRequestHeaders || encoder.context == accessContextResponseHeaders) {
			if isRedactedHeader(encoder.redactedHeaders, field.Key) {
				field.Interface = redactedArrayMarshaler
			}
		}
		out = append(out, field)
	}
	buf, err := encoder.Encoder.EncodeEntry(entry, out)
	for i := 0; i < wrappedCount; i++ {
		w := pooledWrappers[i]
		w.marshaler = nil
		w.redactedHeaders = nil
		privacyMarshalerPool.Put(w)
	}
	for _, w := range extraWrappers {
		w.marshaler = nil
		w.redactedHeaders = nil
		privacyMarshalerPool.Put(w)
	}
	return buf, err
}

type privacyObjectEncoder struct {
	zapcore.ObjectEncoder
	context         accessContext
	redactedHeaders map[string]struct{}
}

func (pe *privacyObjectEncoder) AddObject(key string, marshaler zapcore.ObjectMarshaler) error {
	nextCtx, needsWrap := nextAccessContext(pe.context, key)
	if !needsWrap {
		return pe.ObjectEncoder.AddObject(key, marshaler)
	}
	wrapper := privacyMarshalerPool.Get().(*privacyObjectMarshaler)
	wrapper.context = nextCtx
	wrapper.redactedHeaders = pe.redactedHeaders
	wrapper.marshaler = marshaler
	err := pe.ObjectEncoder.AddObject(key, wrapper)
	wrapper.marshaler = nil
	wrapper.redactedHeaders = nil
	privacyMarshalerPool.Put(wrapper)
	return err
}

func (pe *privacyObjectEncoder) AddString(key, value string) {
	if pe.context == accessContextRequest {
		switch key {
		case "uri":
			value, _, _ = strings.Cut(value, "?")
		case "client_ip", "remote_ip":
			value = maskIP(value)
		}
	}
	pe.ObjectEncoder.AddString(key, value)
}

func (pe *privacyObjectEncoder) AddArray(key string, marshaler zapcore.ArrayMarshaler) error {
	if pe.context == accessContextRequestHeaders || pe.context == accessContextResponseHeaders {
		if isRedactedHeader(pe.redactedHeaders, key) {
			return pe.ObjectEncoder.AddArray(key, redactedArrayMarshaler)
		}
	}
	return pe.ObjectEncoder.AddArray(key, marshaler)
}

type privacyObjectMarshaler struct {
	context         accessContext
	redactedHeaders map[string]struct{}
	marshaler       zapcore.ObjectMarshaler
}

func (m *privacyObjectMarshaler) MarshalLogObject(enc zapcore.ObjectEncoder) error {
	pe := privacyEncoderPool.Get().(*privacyObjectEncoder)
	pe.ObjectEncoder = enc
	pe.context = m.context
	pe.redactedHeaders = m.redactedHeaders
	err := m.marshaler.MarshalLogObject(pe)
	pe.ObjectEncoder = nil
	pe.redactedHeaders = nil
	privacyEncoderPool.Put(pe)
	return err
}

func isRedactedHeader(redacted map[string]struct{}, key string) bool {
	if len(redacted) == 0 {
		return false
	}
	if _, ok := redacted[key]; ok {
		return true
	}
	// Check if key is already canonical/lowercase ASCII; only canonicalize if mixed case not yet found.
	_, ok := redacted[http.CanonicalHeaderKey(key)]
	return ok
}

func maskIP(value string) string {
	if masked, ok := maskIPv4Fast(value); ok {
		return masked
	}
	var ip netip.Addr
	if address, err := netip.ParseAddrPort(value); err == nil {
		ip = address.Addr()
	} else {
		ip, err = netip.ParseAddr(strings.Trim(value, "[]"))
		if err != nil {
			return value
		}
	}
	ip = ip.Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(ip, bits).Masked().Addr().String()
}

// maskIPv4Fast masks standard dotted-decimal IPv4 ("a.b.c.d" or "a.b.c.d:port")
// to its /24 network address without allocating through netip.ParseAddrPort.
func maskIPv4Fast(value string) (string, bool) {
	n := len(value)
	if n < 7 {
		return "", false
	}
	// Strip optional ":port".
	end := n
	for i := 0; i < n; i++ {
		if value[i] == ':' {
			// Verify port digits (1..5 digits, <= 65535); otherwise let netip handle IPv6.
			if i == 0 || n-i-1 == 0 || n-i-1 > 5 {
				return "", false
			}
			port := 0
			for j := i + 1; j < n; j++ {
				d := value[j]
				if d < '0' || d > '9' {
					return "", false
				}
				port = port*10 + int(d-'0')
			}
			if port > 65535 {
				return "", false
			}
			end = i
			break
		}
	}
	if end < 7 || end > 15 {
		return "", false
	}
	dots := 0
	lastDot := -1
	octet := 0
	digits := 0
	for i := 0; i < end; i++ {
		c := value[i]
		if c == '.' {
			if digits == 0 || (digits > 1 && value[i-digits] == '0') || octet > 255 {
				return "", false
			}
			dots++
			if dots > 3 {
				return "", false
			}
			lastDot = i
			octet = 0
			digits = 0
			continue
		}
		if c < '0' || c > '9' {
			return "", false
		}
		octet = octet*10 + int(c-'0')
		digits++
		if digits > 3 {
			return "", false
		}
	}
	if dots != 3 || digits == 0 || (digits > 1 && value[end-digits] == '0') || octet > 255 {
		return "", false
	}
	if end == n && octet == 0 {
		return value, true
	}
	var buf [16]byte
	pos := copy(buf[:], value[:lastDot+1])
	buf[pos] = '0'
	return string(buf[:pos+1]), true
}

var (
	_ caddy.Provisioner       = (*AccessEncoder)(nil)
	_ zapcore.Encoder         = (*AccessEncoder)(nil)
	_ zapcore.ObjectMarshaler = (*privacyObjectMarshaler)(nil)
)
