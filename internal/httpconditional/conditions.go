// Package httpconditional evaluates request preconditions for stored responses.
package httpconditional

import (
	"net/http"
	"strings"
)

// Status returns 304/412 when a precondition ends the request, or zero.
// A nil request or response, or a non-2xx response, yields zero.
// Evaluate conditions before selecting a byte range (RFC 9110 section 13.2.2).
func Status(request *http.Request, response *http.Response) int {
	if request == nil || response == nil || response.StatusCode < 200 || response.StatusCode >= 300 {
		return 0
	}
	return StatusHeader(request, response.StatusCode, response.Header)
}

// StatusHeader evaluates client preconditions against status and response headers
// without requiring an intermediate *http.Response allocation.
func StatusHeader(request *http.Request, statusCode int, responseHeader http.Header) int {
	if request == nil || statusCode < 200 || statusCode >= 300 {
		return 0
	}
	ifMatch := request.Header["If-Match"]
	ifUnmodified := request.Header["If-Unmodified-Since"]
	ifNoneMatch := request.Header["If-None-Match"]
	ifModified := request.Header["If-Modified-Since"]
	if len(ifMatch) == 0 && len(ifUnmodified) == 0 && len(ifNoneMatch) == 0 && len(ifModified) == 0 {
		return 0
	}
	get := request.Method == http.MethodGet || request.Method == http.MethodHead
	etag := responseHeader.Get("ETag")
	if value := joinHeaderValues(ifMatch); value != "" {
		if !matchETags(value, etag, false) {
			return http.StatusPreconditionFailed
		}
	} else if value := firstHeaderValue(ifUnmodified); value != "" {
		if modified, modifiedErr := http.ParseTime(responseHeader.Get("Last-Modified")); modifiedErr == nil {
			if since, err := http.ParseTime(value); err == nil && modified.After(since) {
				return http.StatusPreconditionFailed
			}
		}
	}
	if value := joinHeaderValues(ifNoneMatch); value != "" {
		if matchETags(value, etag, true) {
			if get {
				return http.StatusNotModified
			}
			return http.StatusPreconditionFailed
		}
	} else if get {
		if value := firstHeaderValue(ifModified); value != "" {
			if modified, modifiedErr := http.ParseTime(responseHeader.Get("Last-Modified")); modifiedErr == nil {
				if since, err := http.ParseTime(value); err == nil && !modified.After(since) {
					return http.StatusNotModified
				}
			}
		}
	}
	return 0
}

func firstHeaderValue(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func joinHeaderValues(values []string) string {
	switch len(values) {
	case 0:
		return ""
	case 1:
		return values[0]
	default:
		return strings.Join(values, ",")
	}
}

func RangeAllowed(request *http.Request, header http.Header) bool {
	value := request.Header.Get("If-Range")
	if value == "" {
		return true
	}
	if strings.HasPrefix(value, "\"") || strings.HasPrefix(value, "W/") {
		return !strings.HasPrefix(value, "W/") && value == header.Get("ETag")
	}
	date, err := http.ParseTime(value)
	modified, modifiedErr := http.ParseTime(header.Get("Last-Modified"))
	return err == nil && modifiedErr == nil && modified.Equal(date)
}

func matchETags(list, current string, weak bool) bool {
	if strings.TrimSpace(list) == "*" {
		return true
	}
	for list != "" {
		list = strings.TrimLeft(list, " \t,")
		prefix := ""
		if strings.HasPrefix(list, "W/") {
			prefix, list = "W/", list[2:]
		}
		if !strings.HasPrefix(list, "\"") {
			return false
		}
		end := strings.IndexByte(list[1:], '"')
		if end < 0 {
			return false
		}
		candidate := prefix + list[:end+2]
		list = list[end+2:]
		if weak && strings.TrimPrefix(candidate, "W/") == strings.TrimPrefix(current, "W/") {
			return true
		}
		if !weak && !strings.HasPrefix(candidate, "W/") && candidate == current {
			return true
		}
	}
	return false
}
