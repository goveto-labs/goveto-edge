package compression

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/encode"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

const maxPooledBufferCap = 256 << 10

var (
	algorithmPriority = []string{"br", "gzip", "zstd", "deflate"}

	bufferPool = sync.Pool{
		New: func() any { return new(bytes.Buffer) },
	}
	bufferedWriterPool = sync.Pool{
		New: func() any { return new(bufferedResponseWriter) },
	}
	brotliWriterPool = sync.Pool{
		New: func() any { return brotli.NewWriterLevel(io.Discard, 5) },
	}
	gzipWriterPool = sync.Pool{
		New: func() any {
			w, _ := gzip.NewWriterLevel(io.Discard, 5)
			return w
		},
	}
	deflateWriterPool = sync.Pool{
		New: func() any {
			w, _ := zlib.NewWriterLevel(io.Discard, 5)
			return w
		},
	}
	zstdEncoderPool = sync.Pool{
		New: func() any {
			enc, _ := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault))
			return enc
		},
	}
)

func acquireBuffer() *bytes.Buffer {
	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func releaseBuffer(buf *bytes.Buffer) {
	if buf == nil || buf.Cap() > maxPooledBufferCap {
		return
	}
	buf.Reset()
	bufferPool.Put(buf)
}

type Handler struct {
	Extensions         []string `json:"extensions,omitempty"`
	ExcludedExtensions []string `json:"excluded_extensions,omitempty"`
	MIMETypes          []string `json:"mime_types,omitempty"`
	Recompress         bool     `json:"recompress,omitempty"`
	MinimumLength      int64    `json:"minimum_length,omitempty"`
	MaximumLength      int64    `json:"maximum_length,omitempty"`
	ExcludedPaths      []string `json:"excluded_paths,omitempty"`

	extensions         map[string]struct{}
	excludedExtensions map[string]struct{}
}

func init() { caddy.RegisterModule(Handler{}) }

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.goveto_compression",
		New: func() caddy.Module { return new(Handler) },
	}
}

func (h *Handler) Provision(caddy.Context) error {
	h.extensions = stringSet(h.Extensions)
	h.excludedExtensions = stringSet(h.ExcludedExtensions)
	return nil
}

func (h Handler) Validate() error {
	if h.MinimumLength < 0 || h.MaximumLength < 1 || h.MinimumLength > h.MaximumLength {
		return fmt.Errorf("invalid compression length range %d-%d", h.MinimumLength, h.MaximumLength)
	}
	return nil
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	algorithm := preferredAlgorithm(r)
	if algorithm == "" || requestBypassesCompression(r, h.ExcludedPaths, h.excludedExtensions) {
		return next.ServeHTTP(w, r)
	}

	writer := bufferedWriterPool.Get().(*bufferedResponseWriter)
	writer.ResponseWriter = w
	writer.variantETags = stripEncodingETags(r.Header, algorithm)
	writer.buffer.Reset()
	writer.policy = h
	writer.requestPath = r.URL.Path
	writer.status = http.StatusOK
	writer.wroteHeader = false
	writer.passthrough = false
	writer.writeErr = nil
	defer func() {
		writer.ResponseWriter = nil
		writer.variantETags = nil
		writer.policy = Handler{}
		writer.requestPath = ""
		if writer.buffer.Cap() > maxPooledBufferCap {
			writer.buffer = bytes.Buffer{}
		} else {
			writer.buffer.Reset()
		}
		bufferedWriterPool.Put(writer)
	}()

	err := next.ServeHTTP(writer, r)
	if err != nil {
		return err
	}
	return writer.finish(r, algorithm)
}

type bufferedResponseWriter struct {
	http.ResponseWriter
	buffer       bytes.Buffer
	policy       Handler
	requestPath  string
	variantETags map[string]string
	status       int
	wroteHeader  bool
	passthrough  bool
	writeErr     error
}

func (w *bufferedResponseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	if status >= 100 && status < 200 {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.status = status
	w.wroteHeader = true
	if status == http.StatusNotModified {
		header := w.Header()
		if variant, ok := w.variantETags[header.Get("ETag")]; ok {
			header.Set("ETag", variant)
			addVary(header, "Accept-Encoding")
			// The origin length describes the uncompressed representation.
			header.Del("Content-Length")
		}
	}
	// An explicit type can rule out compression before the first body byte.
	// Keep buffering unknown types for content sniffing at finish.
	if contentType := w.Header().Get("Content-Type"); contentType != "" && !w.policy.matches(w.requestPath, contentType) {
		_ = w.startPassthrough()
	}
}

func (w *bufferedResponseWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.passthrough {
		return w.ResponseWriter.Write(body)
	}
	if w.buffer.Len() == 0 {
		if contentLength, err := strconv.ParseInt(w.Header().Get("Content-Length"), 10, 64); err == nil && contentLength > w.policy.MaximumLength {
			if err = w.startPassthrough(); err != nil {
				return 0, err
			}
			return w.ResponseWriter.Write(body)
		}
	}
	if int64(w.buffer.Len()+len(body)) > w.policy.MaximumLength {
		if err := w.startPassthrough(); err != nil {
			return 0, err
		}
		return w.ResponseWriter.Write(body)
	}
	return w.buffer.Write(body)
}

func (w *bufferedResponseWriter) ReadFrom(reader io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{w}, reader)
}

func (w *bufferedResponseWriter) Flush() {
	_ = w.FlushError()
}

func (w *bufferedResponseWriter) FlushError() error {
	if err := w.startPassthrough(); err != nil {
		return err
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *bufferedResponseWriter) startPassthrough() error {
	if w.passthrough {
		return w.writeErr
	}
	w.passthrough = true
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(w.status)
	if w.buffer.Len() > 0 {
		_, w.writeErr = w.ResponseWriter.Write(w.buffer.Bytes())
		w.buffer.Reset()
	}
	return w.writeErr
}

func (w *bufferedResponseWriter) finish(r *http.Request, algorithm string) error {
	h := w.policy
	if w.passthrough {
		return w.writeErr
	}
	body := w.buffer.Bytes()
	if !responseCanHaveBody(r.Method, w.status) {
		// HEAD and 304 metadata describe a GET representation. The empty
		// response buffer tells us nothing about its length.
		w.ResponseWriter.WriteHeader(w.status)
		return nil
	}

	header := w.Header()
	if strings.Contains(strings.ToLower(header.Get("Cache-Control")), "no-transform") || header.Get("Content-Range") != "" {
		return w.writeResponse(body)
	}

	existingEncoding := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding")))
	if existingEncoding != "" {
		if !h.Recompress || existingEncoding == algorithm || strings.Contains(existingEncoding, ",") {
			return w.writeResponse(body)
		}
		decoded, err := decodeBody(existingEncoding, body, h.MaximumLength)
		if err != nil {
			return w.writeResponse(body)
		}
		body = decoded
		if int64(len(body)) < h.MinimumLength || int64(len(body)) > h.MaximumLength {
			return w.writeResponse(w.buffer.Bytes())
		}
	} else if int64(len(body)) < h.MinimumLength {
		return w.writeResponse(body)
	}

	contentType := header.Get("Content-Type")
	if contentType == "" {
		if len(body) > 0 {
			contentType = http.DetectContentType(body)
			header.Set("Content-Type", contentType)
		}
		if !h.matches(w.requestPath, contentType) {
			return w.writeResponse(w.buffer.Bytes())
		}
	}

	output := acquireBuffer()
	defer releaseBuffer(output)
	compressed, err := encodeBodyInto(output, algorithm, body)
	if err != nil {
		return err
	}
	header.Set("Content-Encoding", algorithm)
	header.Set("Content-Length", strconv.Itoa(len(compressed)))
	header.Del("Accept-Ranges")
	header.Del("Content-Md5")
	addVary(header, "Accept-Encoding")
	if etag := header.Get("Etag"); etag != "" && !strings.HasPrefix(etag, "W/") {
		if existingEncoding != "" {
			etag = strings.TrimSuffix(strings.TrimSuffix(etag, `"`), "-"+existingEncoding) + `"`
		}
		header.Set("Etag", fmt.Sprintf(`%s-%s"`, strings.TrimSuffix(etag, `"`), algorithm))
	}
	return w.writeResponse(compressed)
}

func (w *bufferedResponseWriter) writeResponse(body []byte) error {
	if w.Header().Get("Content-Length") == "" {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	w.ResponseWriter.WriteHeader(w.status)
	if len(body) == 0 {
		return nil
	}
	_, err := w.ResponseWriter.Write(body)
	return err
}

func (h Handler) matches(requestPath, contentType string) bool {
	// Event streams must stay live even for text/* or a matching extension.
	mediaType, _, err := mime.ParseMediaType(contentType)
	if mediaType == "text/event-stream" {
		return false
	}
	extension := strings.TrimPrefix(strings.ToLower(path.Ext(requestPath)), ".")
	if extension != "" {
		if _, excluded := h.excludedExtensions[extension]; excluded {
			return false
		}
		if _, supported := h.extensions[extension]; supported {
			return true
		}
	}
	if err != nil {
		return false
	}
	for _, allowed := range h.MIMETypes {
		if allowed == mediaType || (strings.HasSuffix(allowed, "/*") && strings.HasPrefix(mediaType, strings.TrimSuffix(allowed, "*"))) {
			return true
		}
	}
	return false
}

func requestBypassesCompression(r *http.Request, excludedPaths []string, excludedExtensions map[string]struct{}) bool {
	if r.Method == http.MethodConnect ||
		r.Header.Get("Sec-WebSocket-Key") != "" ||
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") ||
		strings.Contains(strings.ToLower(r.Header.Get("Cache-Control")), "no-transform") {
		return true
	}
	for _, prefix := range excludedPaths {
		if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, strings.TrimSuffix(prefix, "/")+"/") {
			return true
		}
	}
	extension := strings.TrimPrefix(strings.ToLower(path.Ext(r.URL.Path)), ".")
	_, excluded := excludedExtensions[extension]
	return extension != "" && excluded
}

// A comma inside a quoted entity tag is part of the tag, not a separator.
var entityTag = regexp.MustCompile(`(?:W/)?"[^"]*"`)

// stripEncodingETags remembers which strong validators were translated so
// that a 304 can identify the same representation as the original 200.
func stripEncodingETags(header http.Header, algorithm string) map[string]string {
	var variants map[string]string
	suffix := "-" + algorithm + `"`
	for i, line := range header.Values("If-None-Match") {
		if !strings.Contains(line, suffix) {
			continue
		}
		rewritten := entityTag.ReplaceAllStringFunc(line, func(tag string) string {
			base, ok := strings.CutSuffix(tag, suffix)
			if !ok || strings.HasPrefix(tag, "W/") {
				return tag
			}
			if variants == nil {
				variants = make(map[string]string)
				header["If-None-Match"] = append([]string(nil), header.Values("If-None-Match")...)
			}
			origin := base + `"`
			variants[origin] = tag
			return origin
		})
		if rewritten != line {
			header["If-None-Match"][i] = rewritten
		}
	}
	return variants
}

func preferredAlgorithm(r *http.Request) string {
	values := r.Header["Accept-Encoding"]
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		switch values[0] {
		case "br":
			return "br"
		case "gzip":
			return "gzip"
		case "zstd":
			return "zstd"
		case "deflate":
			return "deflate"
		case "":
			return ""
		}
	}
	for _, algorithm := range encode.AcceptedEncodings(r, algorithmPriority) {
		for _, supported := range algorithmPriority {
			if algorithm == supported {
				return algorithm
			}
		}
	}
	return ""
}

func responseCanHaveBody(method string, status int) bool {
	return method != http.MethodHead && status != http.StatusNoContent && status != http.StatusNotModified && (status < 100 || status >= 200)
}

func encodeBody(algorithm string, body []byte) ([]byte, error) {
	var output bytes.Buffer
	return encodeBodyInto(&output, algorithm, body)
}

func encodeBodyInto(output *bytes.Buffer, algorithm string, body []byte) ([]byte, error) {
	switch algorithm {
	case "br":
		writer := brotliWriterPool.Get().(*brotli.Writer)
		writer.Reset(output)
		_, writeErr := writer.Write(body)
		closeErr := writer.Close()
		writer.Reset(io.Discard)
		brotliWriterPool.Put(writer)
		if writeErr != nil {
			return nil, writeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return output.Bytes(), nil
	case "gzip":
		writer := gzipWriterPool.Get().(*gzip.Writer)
		writer.Reset(output)
		_, writeErr := writer.Write(body)
		closeErr := writer.Close()
		writer.Reset(io.Discard)
		gzipWriterPool.Put(writer)
		if writeErr != nil {
			return nil, writeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return output.Bytes(), nil
	case "zstd":
		encoder := zstdEncoderPool.Get().(*zstd.Encoder)
		output.Grow(len(body) + 128)
		dst := encoder.EncodeAll(body, output.AvailableBuffer())
		zstdEncoderPool.Put(encoder)
		return dst, nil
	case "deflate":
		writer := deflateWriterPool.Get().(*zlib.Writer)
		writer.Reset(output)
		_, writeErr := writer.Write(body)
		closeErr := writer.Close()
		writer.Reset(io.Discard)
		deflateWriterPool.Put(writer)
		if writeErr != nil {
			return nil, writeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return output.Bytes(), nil
	default:
		return nil, fmt.Errorf("unsupported compression algorithm %q", algorithm)
	}
}

func decodeBody(algorithm string, body []byte, maximumLength int64) ([]byte, error) {
	var reader io.ReadCloser
	switch algorithm {
	case "br":
		reader = io.NopCloser(brotli.NewReader(bytes.NewReader(body)))
	case "gzip":
		value, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		reader = value
	case "zstd":
		value, err := zstd.NewReader(bytes.NewReader(body), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		reader = value.IOReadCloser()
	case "deflate":
		value, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		reader = value
	default:
		return nil, fmt.Errorf("unsupported existing content encoding %q", algorithm)
	}
	defer reader.Close()
	decoded, err := io.ReadAll(io.LimitReader(reader, maximumLength+1))
	if err != nil {
		return nil, err
	}
	if int64(len(decoded)) > maximumLength {
		return nil, fmt.Errorf("decoded body exceeds maximum length")
	}
	return decoded, nil
}

func addVary(header http.Header, value string) {
	for _, current := range header.Values("Vary") {
		for item := range strings.SplitSeq(current, ",") {
			if strings.EqualFold(strings.TrimSpace(item), value) {
				return
			}
		}
	}
	header.Add("Vary", value)
}

func stringSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[strings.ToLower(value)] = struct{}{}
	}
	return result
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
