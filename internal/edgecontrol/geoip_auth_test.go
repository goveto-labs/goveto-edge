package edgecontrol

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
)

func TestDownloadGeoIPRejectsCertificateNodeMismatch(t *testing.T) {
	certificate := &x509.Certificate{Subject: pkix.Name{CommonName: "node-a"}}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}},
	}})
	err := (&Gateway{}).DownloadGeoIP(&edgeprotocol.GeoIPDownloadRequest{NodeID: "node-b", SHA256: "version"}, &fakeGeoIPDownloadServer{ctx: ctx})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("certificate mismatch returned %v", err)
	}
}

func TestDownloadGeoIPReleasesLockBeforeStreaming(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "testdata", "GeoIP2-City-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "GeoIP2-City-Test.mmdb")
	if err := os.WriteFile(path, fixture, 0600); err != nil {
		t.Fatal(err)
	}

	const nodeID = "node-a"
	serial := big.NewInt(0x1a2b3c)
	sqlDB := sql.OpenDB(geoIPAuthConnector{serial: serial.Text(16)})
	t.Cleanup(func() { _ = sqlDB.Close() })

	initialData := bytes.Repeat([]byte("a"), geoIPChunkSize+17)
	initialStatus := edgeprotocol.GeoIPStatus{
		SHA256:     "initial-sha256",
		Size:       int64(len(initialData)),
		BuildEpoch: 1,
	}
	gateway := &Gateway{
		db: client.New(sqlDB),
		geoIP: &geoIPAsset{
			path:    path,
			poll:    time.Second,
			current: initialStatus,
			data:    initialData,
		},
	}

	certificate := &x509.Certificate{
		Subject:      pkix.Name{CommonName: nodeID},
		SerialNumber: serial,
	}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}},
	}})

	sendStarted := make(chan struct{})
	releaseSend := make(chan struct{})
	var received []byte
	stream := &fakeGeoIPDownloadServer{
		ctx: ctx,
		send: func(chunk *edgeprotocol.GeoIPChunk) error {
			if chunk.Offset == 0 {
				close(sendStarted)
				<-releaseSend
			}
			received = append(received, chunk.Data...)
			return nil
		},
	}

	downloadDone := make(chan error, 1)
	go func() {
		downloadDone <- gateway.DownloadGeoIP(&edgeprotocol.GeoIPDownloadRequest{
			NodeID: nodeID,
			SHA256: initialStatus.SHA256,
		}, stream)
	}()

	select {
	case <-sendStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("DownloadGeoIP did not start streaming")
	}

	// While DownloadGeoIP is stalled in stream.Send, a background refresh
	// acquiring mu.Lock() and concurrent heartbeat geoIPStatus() calls
	// acquiring mu.RLock() must complete without blocking.
	refreshDone := make(chan error, 1)
	go func() {
		changed, refreshErr := gateway.refreshGeoIP()
		if refreshErr == nil && !changed {
			refreshErr = errors.New("expected refreshGeoIP to load updated fixture")
		}
		refreshDone <- refreshErr
	}()

	select {
	case refreshErr := <-refreshDone:
		if refreshErr != nil {
			t.Fatalf("refreshGeoIP while download stalled: %v", refreshErr)
		}
	case <-time.After(2 * time.Second):
		close(releaseSend)
		t.Fatal("refreshGeoIP deadlocked while DownloadGeoIP was blocked in stream.Send")
	}

	statusDone := make(chan edgeprotocol.GeoIPStatus, 1)
	go func() {
		statusDone <- gateway.geoIPStatus()
	}()

	select {
	case updated := <-statusDone:
		if updated.SHA256 == "" || updated.SHA256 == initialStatus.SHA256 {
			t.Fatalf("unexpected updated geoIPStatus: %#v", updated)
		}
	case <-time.After(2 * time.Second):
		close(releaseSend)
		t.Fatal("geoIPStatus deadlocked while DownloadGeoIP was blocked in stream.Send")
	}

	close(releaseSend)
	select {
	case downloadErr := <-downloadDone:
		if downloadErr != nil {
			t.Fatalf("DownloadGeoIP returned error: %v", downloadErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DownloadGeoIP did not finish after send was unblocked")
	}

	if !bytes.Equal(received, initialData) {
		t.Fatalf("streamed data length = %d, want %d matching original immutable snapshot", len(received), len(initialData))
	}
}

type fakeGeoIPDownloadServer struct {
	ctx  context.Context
	send func(*edgeprotocol.GeoIPChunk) error
}

func (f *fakeGeoIPDownloadServer) Send(chunk *edgeprotocol.GeoIPChunk) error {
	if f.send != nil {
		return f.send(chunk)
	}
	return nil
}
func (f *fakeGeoIPDownloadServer) SetHeader(metadata.MD) error  { return nil }
func (f *fakeGeoIPDownloadServer) SendHeader(metadata.MD) error { return nil }
func (f *fakeGeoIPDownloadServer) SetTrailer(metadata.MD)       {}
func (f *fakeGeoIPDownloadServer) Context() context.Context     { return f.ctx }
func (f *fakeGeoIPDownloadServer) SendMsg(any) error            { return nil }
func (f *fakeGeoIPDownloadServer) RecvMsg(any) error            { return nil }

var _ grpc.ServerStream = (*fakeGeoIPDownloadServer)(nil)

type geoIPAuthConnector struct{ serial string }

func (c geoIPAuthConnector) Connect(context.Context) (driver.Conn, error) {
	return geoIPAuthConn{serial: c.serial}, nil
}
func (c geoIPAuthConnector) Driver() driver.Driver { return geoIPAuthDriver{serial: c.serial} }

type geoIPAuthDriver struct{ serial string }

func (d geoIPAuthDriver) Open(string) (driver.Conn, error) {
	return geoIPAuthConn{serial: d.serial}, nil
}

type geoIPAuthConn struct{ serial string }

func (geoIPAuthConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements are unsupported")
}
func (geoIPAuthConn) Close() error              { return nil }
func (geoIPAuthConn) Begin() (driver.Tx, error) { return nil, errors.New("transactions unsupported") }
func (c geoIPAuthConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	return &geoIPAuthRows{serial: c.serial}, nil
}

type geoIPAuthRows struct {
	serial string
	done   bool
}

func (*geoIPAuthRows) Columns() []string {
	return []string{"certificate_serial", "previous_certificate_serial", "previous_certificate_valid_until", "revoked_at"}
}
func (*geoIPAuthRows) Close() error { return nil }
func (r *geoIPAuthRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.serial
	dest[1] = nil
	dest[2] = nil
	dest[3] = nil
	return nil
}
