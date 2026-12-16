package edgeprotocol

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestJSONCodecMarshalLogBatchMatchesStdlib(t *testing.T) {
	now := time.Date(2026, 8, 14, 13, 28, 7, 123456789, time.UTC)
	cases := []*ClientMessage{
		{
			Logs: &AgentLogBatch{
				FirstID: 1,
				Through: 2,
				Bytes:   256,
				Records: []LogRecord{
					{ID: 1, Type: "access", SiteID: "site-1", ConfigVersion: 3, CreatedAt: now, Payload: json.RawMessage(`{"status":200,"path":"/a"}`)},
					{ID: 2, Type: "caddy", CreatedAt: now.Truncate(time.Second), Payload: json.RawMessage(`{"msg":"ok"}`)},
				},
			},
		},
		{
			Logs: &AgentLogBatch{
				Through: 0,
				Records: []LogRecord{},
			},
		},
		{
			Logs: &AgentLogBatch{
				Through: 5,
				Records: nil,
			},
		},
		{
			Logs: &AgentLogBatch{
				FirstID: 10,
				Through: 10,
				Records: []LogRecord{
					{ID: 10, Type: "access", SiteID: `site-"quoted"`, CreatedAt: now, Payload: json.RawMessage(`{"a":1}`)},
				},
			},
		},
	}
	codec := JSONCodec{}
	for idx, msg := range cases {
		got, err := codec.Marshal(msg)
		if err != nil {
			t.Fatalf("case %d: codec marshal: %v", idx, err)
		}
		want, err := json.Marshal(msg)
		if err != nil {
			t.Fatalf("case %d: stdlib marshal: %v", idx, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d mismatch:\n got: %s\nwant: %s", idx, got, want)
		}
	}
}

func BenchmarkJSONCodecLogBatch1000(b *testing.B) {
	now := time.Now().UTC()
	payload := json.RawMessage(`{"level":"info","ts":1797400000.123,"logger":"http.log.access.site_1","msg":"handled request","request":{"remote_ip":"192.0.2.0","client_ip":"192.0.2.0","proto":"HTTP/1.1","method":"GET","host":"example.test","uri":"/bytes/1024","headers":{"User-Agent":["bench"],"Accept":["*/*"]}},"bytes_read":0,"duration":0.00012,"size":1024,"status":200,"resp_headers":{"Content-Type":["application/octet-stream"],"X-Cache":["HIT"]}}`)
	records := make([]LogRecord, 1000)
	for i := range records {
		records[i] = LogRecord{
			ID: uint64(i + 1), Type: "access", SiteID: "site-1", ConfigVersion: 1,
			CreatedAt: now, Payload: payload,
		}
	}
	msg := &ClientMessage{Logs: &AgentLogBatch{FirstID: 1, Through: 1000, Bytes: uint64(1000 * len(payload)), Records: records}}
	codec := JSONCodec{}
	b.Run("JSONCodec", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := codec.Marshal(msg); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StdlibJSON", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := json.Marshal(msg); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestLogBatchCodecRejectsMalformedRecords(t *testing.T) {
	for _, rec := range []LogRecord{
		{Payload: json.RawMessage(`{"status":}`)},
		{Payload: json.RawMessage(`{}{}`)},
		{Payload: json.RawMessage(`{"key":[1,]}`)},
		{CreatedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Payload: json.RawMessage("{}")},
	} {
		msg := &ClientMessage{Logs: &AgentLogBatch{Records: []LogRecord{{Payload: json.RawMessage("{}")}, rec}}}
		if data, err := (JSONCodec{}).Marshal(msg); err == nil {
			t.Fatalf("accepted invalid batch: %s", data)
		}
	}
}

func FuzzLogBatchCodec(f *testing.F) {
	for _, payload := range []string{`{"ok":true}`, `{"status":}`, `{}{}`, `{"text":"<>&"}`, `[1,2]`} {
		f.Add(payload)
	}
	f.Fuzz(func(t *testing.T, payload string) {
		msg := &ClientMessage{Logs: &AgentLogBatch{Records: []LogRecord{{ID: 1, Type: "access", Payload: json.RawMessage(payload)}}}}
		encoded, err := (JSONCodec{}).Marshal(msg)
		want, stdErr := json.Marshal(msg)
		if (err == nil) != (stdErr == nil) {
			t.Fatalf("codec error %v, stdlib error %v", err, stdErr)
		}
		if err != nil {
			return
		}
		var normalized bytes.Buffer
		if err := json.Compact(&normalized, encoded); err != nil {
			t.Fatal(err)
		}
		var escaped bytes.Buffer
		json.HTMLEscape(&escaped, normalized.Bytes())
		if !bytes.Equal(escaped.Bytes(), want) {
			t.Fatalf("got %s want %s", encoded, want)
		}
	})
}

func TestSiteVersionLimits(t *testing.T) {
	versions := SiteVersions{}
	for i := range MaxSiteVersions {
		versions[strconv.Itoa(i)] = 1
	}
	for _, kind := range []string{"hello", "heartbeat"} {
		check := func(want bool) {
			t.Helper()
			encoded, err := json.Marshal(map[string]any{kind: map[string]any{"site_versions": versions}})
			if err != nil {
				t.Fatal(err)
			}
			var message ClientMessage
			err = json.Unmarshal(encoded, &message)
			if (err == nil) != want {
				t.Fatalf("%s count=%d err=%v", kind, len(versions), err)
			}
		}
		check(true)
		versions["extra"] = 1
		check(false)
		delete(versions, "extra")
	}
	for _, raw := range []string{`{"a":1,"a":2}`, `{"":1}`, `{"x":18446744073709551615}`, `{"` + strings.Repeat("x", maxSiteIDBytes+1) + `":1}`} {
		if err := json.Unmarshal([]byte(raw), &versions); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
