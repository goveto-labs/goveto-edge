package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"goveto-edge/internal/storage/gen/model"
)

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestVerifyFingerprint(t *testing.T) {
	key := testHostKey(t)
	if !IsHostKeyNotPinned(VerifyFingerprint(key, "")) || !IsHostKeyMismatch(VerifyFingerprint(key, ssh.FingerprintSHA256(testHostKey(t)))) || VerifyFingerprint(key, ssh.FingerprintSHA256(key)) != nil {
		t.Fatal("expected an exact host key fingerprint match")
	}
}

func TestHostKeyPartsUsesAuthorizedKeyFormatAndSHA256Fingerprint(t *testing.T) {
	key := testHostKey(t)
	keyType, publicKey, fingerprint := hostKeyParts(key)
	if keyType != "ssh-ed25519" {
		t.Fatalf("key type = %q", keyType)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		t.Fatalf("stored public key does not round-trip through authorized_keys format: %v", err)
	}
	if ssh.FingerprintSHA256(parsed) != fingerprint {
		t.Fatalf("fingerprint = %q, want %q", fingerprint, ssh.FingerprintSHA256(parsed))
	}
}

func TestSSHHostKeySummaryMatchesParts(t *testing.T) {
	key := testHostKey(t)
	keyType, fingerprint := SSHHostKeySummary(key)
	wantType, _, wantFingerprint := hostKeyParts(key)
	if keyType != wantType || fingerprint != wantFingerprint {
		t.Fatalf("summary = %q %q, want %q %q", keyType, fingerprint, wantType, wantFingerprint)
	}
	descType, descPublic, descFingerprint := DescribeHostKey(key)
	_, wantPublic, _ := hostKeyParts(key)
	if descType != wantType || descPublic != wantPublic || descFingerprint != wantFingerprint {
		t.Fatalf("describe = %q %q %q", descType, descPublic, descFingerprint)
	}
}

func TestHostKeyMismatchErrorIsPermanentAndDetectable(t *testing.T) {
	err := fmt.Errorf("wrap: %w", HostKeyMismatchError{Expected: "SHA256:a", Actual: "SHA256:b"})
	if !IsHostKeyMismatch(err) {
		t.Fatal("IsHostKeyMismatch did not detect wrapped mismatch")
	}
	if !IsHostKeyIssue(err) {
		t.Fatal("IsHostKeyIssue did not detect mismatch")
	}
	if !errors.Is(err, errPermanentInstallConfiguration) {
		t.Fatal("host key mismatch must be a permanent install error to stop retries")
	}
}

func TestHostKeyNotPinnedErrorIsPermanentAndDetectable(t *testing.T) {
	err := fmt.Errorf("wrap: %w", HostKeyNotPinnedError{})
	if !IsHostKeyNotPinned(err) {
		t.Fatal("IsHostKeyNotPinned did not detect wrapped error")
	}
	if !IsHostKeyIssue(err) {
		t.Fatal("IsHostKeyIssue did not detect missing pin")
	}
	if !errors.Is(err, errPermanentInstallConfiguration) {
		t.Fatal("missing pin must be a permanent install error to stop retries")
	}
}

func TestCheckPresentedHostKeyMatchMismatchAndMissingPin(t *testing.T) {
	key := testHostKey(t)
	other := testHostKey(t)
	_, publicKey, fingerprint := hostKeyParts(key)
	pinned := &model.NodeSSHHostKey{
		PublicKey:         publicKey,
		FingerprintSha256: fingerprint,
		KeyType:           key.Type(),
	}
	if err := checkPresentedHostKey(nil, key); !IsHostKeyNotPinned(err) {
		t.Fatalf("nil pin error = %v", err)
	}
	if err := checkPresentedHostKey(pinned, key); err != nil {
		t.Fatalf("matching key error = %v", err)
	}
	err := checkPresentedHostKey(pinned, other)
	if !IsHostKeyMismatch(err) {
		t.Fatalf("mismatch error = %v", err)
	}
	var mismatch HostKeyMismatchError
	if !errors.As(err, &mismatch) || mismatch.Expected != fingerprint {
		t.Fatalf("mismatch details = %+v", mismatch)
	}
}

func TestProbeHostKeyEndsBeforeAuthentication(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errors.New("authentication unexpected")
		},
		AuthLogCallback: func(ssh.ConnMetadata, string, error) { t.Error("probe attempted authentication") }}
	server.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, _, _, err := ssh.NewServerConn(conn, server); err == nil {
			t.Error("probe established a session")
		}
	}()
	key, err := ProbeHostKey(t.Context(), "127.0.0.1", uint16(listener.Addr().(*net.TCPAddr).Port))
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyFingerprint(key, ssh.FingerprintSHA256(signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
}
