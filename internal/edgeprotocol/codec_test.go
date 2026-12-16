package edgeprotocol

import (
	"bytes"
	"encoding/json"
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
