// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package storage_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/storage"
)

func runStoreContractSuite(t *testing.T, store storage.Store) {
	t.Helper()
	ctx := context.Background()

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	if _, err := store.Get(ctx, "vault/meta/keyring.enc"); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound, got %v", err)
	}

	payloadA := []byte("alpha\x00\xff trailing ")
	payloadB := []byte("beta")
	payloadC := []byte{}

	if err := store.Put(ctx, "vault/projects/z/meta.enc", payloadA, "application/json"); err != nil {
		t.Fatalf("Put z failed: %v", err)
	}
	if err := store.Put(ctx, "vault/projects/a/meta.enc", payloadB, "application/json"); err != nil {
		t.Fatalf("Put a failed: %v", err)
	}
	if err := store.Put(ctx, "audit/2026/12/07/batch.jsonl.zst", payloadC, "application/zstd"); err != nil {
		t.Fatalf("Put empty object failed: %v", err)
	}

	gotA, err := store.Get(ctx, "vault/projects/z/meta.enc")
	if err != nil {
		t.Fatalf("Get z failed: %v", err)
	}
	if !bytes.Equal(gotA, payloadA) {
		t.Fatalf("Get z mismatch: got %x want %x", gotA, payloadA)
	}

	gotC, err := store.Get(ctx, "audit/2026/12/07/batch.jsonl.zst")
	if err != nil {
		t.Fatalf("Get empty object failed: %v", err)
	}
	if len(gotC) != 0 {
		t.Fatalf("expected empty object, got %d bytes", len(gotC))
	}

	all, err := store.List(ctx, "")
	if err != nil {
		t.Fatalf("List all failed: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 objects, got %d: %+v", len(all), all)
	}
	if all[0].Key != "audit/2026/12/07/batch.jsonl.zst" || all[1].Key != "vault/projects/a/meta.enc" || all[2].Key != "vault/projects/z/meta.enc" {
		t.Fatalf("unexpected sorted List output: %+v", all)
	}
	if all[2].Size != int64(len(payloadA)) {
		t.Fatalf("unexpected object size: got %d want %d", all[2].Size, len(payloadA))
	}

	vaultOnly, err := store.List(ctx, "vault/projects/")
	if err != nil {
		t.Fatalf("List prefix failed: %v", err)
	}
	if len(vaultOnly) != 2 || vaultOnly[0].Key != "vault/projects/a/meta.enc" || vaultOnly[1].Key != "vault/projects/z/meta.enc" {
		t.Fatalf("unexpected prefix List output: %+v", vaultOnly)
	}

	if err := store.Put(ctx, "vault/projects/a/meta.enc", []byte("beta-v2"), "application/json"); err != nil {
		t.Fatalf("overwrite Put failed: %v", err)
	}
	gotUpdated, err := store.Get(ctx, "vault/projects/a/meta.enc")
	if err != nil || !bytes.Equal(gotUpdated, []byte("beta-v2")) {
		t.Fatalf("overwrite Get mismatch: got=%q err=%v", gotUpdated, err)
	}

	if err := store.Delete(ctx, "vault/projects/a/meta.enc"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := store.Get(ctx, "vault/projects/a/meta.enc"); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound after Delete, got %v", err)
	}
	if err := store.Delete(ctx, "vault/projects/a/meta.enc"); err != nil {
		t.Fatalf("idempotent Delete failed: %v", err)
	}

	for _, badKey := range []string{"", "../escape", "vault/../escape", "vault\\bad", "vault/"} {
		if err := store.Put(ctx, badKey, []byte("x"), "application/octet-stream"); err == nil {
			t.Errorf("expected Put to reject bad key %q", badKey)
		}
		if _, err := store.Get(ctx, badKey); err == nil {
			t.Errorf("expected Get to reject bad key %q", badKey)
		}
		if err := store.Delete(ctx, badKey); err == nil {
			t.Errorf("expected Delete to reject bad key %q", badKey)
		}
	}
}

func TestMemoryStore(t *testing.T) {
	store, err := storage.NewFromConfig(config.StorageConfig{
		Driver: "memory",
		Prefix: "/boveda-test/",
	})
	if err != nil {
		t.Fatalf("NewFromConfig memory failed: %v", err)
	}
	if store.Driver() != "memory" || store.Bucket() != "" || store.Prefix() != "boveda-test" {
		t.Fatalf("unexpected store metadata: driver=%q bucket=%q prefix=%q", store.Driver(), store.Bucket(), store.Prefix())
	}

	runStoreContractSuite(t, store)

	ctx := context.Background()
	input := []byte("immutable")
	if err := store.Put(ctx, "vault/copy.enc", input, "application/octet-stream"); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	input[0] = 'X'

	fetched, err := store.Get(ctx, "vault/copy.enc")
	if err != nil || !bytes.Equal(fetched, []byte("immutable")) {
		t.Fatalf("expected defensive copy on Put: got=%q err=%v", fetched, err)
	}
	fetched[0] = 'Y'

	fetchedAgain, err := store.Get(ctx, "vault/copy.enc")
	if err != nil || !bytes.Equal(fetchedAgain, []byte("immutable")) {
		t.Fatalf("expected defensive copy on Get: got=%q err=%v", fetchedAgain, err)
	}
}

func TestMemoryStoreConcurrent(t *testing.T) {
	store := storage.NewMemoryStore("")
	ctx := context.Background()

	var waitGroup sync.WaitGroup
	for worker := range 8 {
		waitGroup.Add(1)
		go func(id int) {
			defer waitGroup.Done()
			key := fmt.Sprintf("vault/worker-%d.enc", id)
			payload := fmt.Appendf(nil, "payload-%d", id)
			if err := store.Put(ctx, key, payload, "application/octet-stream"); err != nil {
				t.Errorf("Put: %v", err)
				return
			}
			got, err := store.Get(ctx, key)
			if err != nil {
				t.Errorf("Get: %v", err)
				return
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("Get mismatch: got=%q want=%q", got, payload)
			}
			if _, err := store.List(ctx, "vault/"); err != nil {
				t.Errorf("List: %v", err)
			}
		}(worker)
	}
	waitGroup.Wait()
}

func TestFileStore(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewFromConfig(config.StorageConfig{
		Driver:  "file",
		FileDir: dir,
		Prefix:  "prod-vault",
	})
	if err != nil {
		t.Fatalf("NewFromConfig file failed: %v", err)
	}
	if store.Driver() != "file" || store.Bucket() != "" || store.Prefix() != "prod-vault" {
		t.Fatalf("unexpected FileStore metadata: driver=%q bucket=%q prefix=%q", store.Driver(), store.Bucket(), store.Prefix())
	}

	runStoreContractSuite(t, store)

	storedPath := filepath.Join(dir, "prod-vault", "vault", "projects", "z", "meta.enc")
	info, err := os.Stat(storedPath)
	if err != nil {
		t.Fatalf("stat stored file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected file mode 0600, got %o", info.Mode().Perm())
	}
}

func TestNewFromConfigRejectsUnsupportedDriver(t *testing.T) {
	if _, err := storage.NewFromConfig(config.StorageConfig{Driver: "unknown"}); err == nil {
		t.Fatal("expected error for unsupported driver")
	}
}

type fakeS3Server struct {
	mu          sync.Mutex
	bucket      string
	region      string
	accessKey   string
	secretKey   string
	maxPageSize int
	rejectHead  bool
	objects     map[string][]byte
	requests    []recordedS3Request
}

type recordedS3Request struct {
	Method        string
	Host          string
	Path          string
	Query         string
	Authorization string
	AmzDate       string
	PayloadHash   string
	ContentType   string
}

func newFakeS3Server(bucket, region, accessKey, secretKey string) *fakeS3Server {
	return &fakeS3Server{
		bucket:      bucket,
		region:      region,
		accessKey:   accessKey,
		secretKey:   secretKey,
		maxPageSize: 2,
		objects:     make(map[string][]byte),
	}
}

func (f *fakeS3Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	bodyBytes, err := io.ReadAll(request.Body)
	if err != nil {
		http.Error(writer, "read body failed", http.StatusInternalServerError)
		return
	}

	if err := f.verifySigV4(request, bodyBytes); err != nil {
		http.Error(writer, "SignatureDoesNotMatch: "+err.Error(), http.StatusForbidden)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, recordedS3Request{
		Method:        request.Method,
		Host:          request.Host,
		Path:          request.URL.Path,
		Query:         request.URL.RawQuery,
		Authorization: request.Header.Get("Authorization"),
		AmzDate:       request.Header.Get("X-Amz-Date"),
		PayloadHash:   request.Header.Get("X-Amz-Content-Sha256"),
		ContentType:   request.Header.Get("Content-Type"),
	})

	objectKey, isBucketRoot, ok := f.extractObjectKey(request)
	if !ok {
		http.Error(writer, "NoSuchBucket", http.StatusNotFound)
		return
	}

	if isBucketRoot {
		switch request.Method {
		case http.MethodHead:
			if f.rejectHead {
				http.Error(writer, "MethodNotAllowed", http.StatusMethodNotAllowed)
				return
			}
			writer.WriteHeader(http.StatusOK)
		case http.MethodGet:
			f.handleList(writer, request)
		default:
			http.Error(writer, "MethodNotAllowed", http.StatusMethodNotAllowed)
		}
		return
	}

	switch request.Method {
	case http.MethodPut:
		f.objects[objectKey] = append([]byte(nil), bodyBytes...)
		writer.WriteHeader(http.StatusOK)
	case http.MethodGet:
		data, exists := f.objects[objectKey]
		if !exists {
			http.Error(writer, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
			return
		}
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(data)
	case http.MethodDelete:
		delete(f.objects, objectKey)
		writer.WriteHeader(http.StatusNoContent)
	default:
		http.Error(writer, "MethodNotAllowed", http.StatusMethodNotAllowed)
	}
}

func (f *fakeS3Server) extractObjectKey(request *http.Request) (string, bool, bool) {
	trimmedPath := strings.TrimPrefix(request.URL.Path, "/")
	if strings.HasPrefix(request.Host, f.bucket+".") {
		if trimmedPath == "" {
			return "", true, true
		}
		return trimmedPath, false, true
	}
	if trimmedPath == f.bucket {
		return "", true, true
	}
	prefix := f.bucket + "/"
	if !strings.HasPrefix(trimmedPath, prefix) {
		return "", false, false
	}
	remainder := strings.TrimPrefix(trimmedPath, prefix)
	if remainder == "" {
		return "", true, true
	}
	return remainder, false, true
}

func (f *fakeS3Server) handleList(writer http.ResponseWriter, request *http.Request) {
	prefix := request.URL.Query().Get("prefix")
	continuationToken := request.URL.Query().Get("continuation-token")
	pageLimit := f.maxPageSize
	if rawMax := request.URL.Query().Get("max-keys"); rawMax != "" {
		if parsed, err := strconv.Atoi(rawMax); err == nil && parsed > 0 {
			pageLimit = parsed
		}
	}

	matchingKeys := make([]string, 0, len(f.objects))
	for key := range f.objects {
		if prefix == "" || strings.HasPrefix(key, prefix) {
			matchingKeys = append(matchingKeys, key)
		}
	}
	slices.Sort(matchingKeys)

	startIndex := 0
	if continuationToken != "" {
		parsedStart, err := strconv.Atoi(continuationToken)
		if err != nil || parsedStart < 0 || parsedStart > len(matchingKeys) {
			http.Error(writer, "InvalidArgument", http.StatusBadRequest)
			return
		}
		startIndex = parsedStart
	}

	endIndex := min(startIndex+pageLimit, len(matchingKeys))
	isTruncated := endIndex < len(matchingKeys)
	nextToken := ""
	if isTruncated {
		nextToken = strconv.Itoa(endIndex)
	}

	type xmlObject struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
	}
	type xmlResult struct {
		XMLName               xml.Name    `xml:"ListBucketResult"`
		Contents              []xmlObject `xml:"Contents"`
		IsTruncated           bool        `xml:"IsTruncated"`
		NextContinuationToken string      `xml:"NextContinuationToken,omitempty"`
	}

	result := xmlResult{
		IsTruncated:           isTruncated,
		NextContinuationToken: nextToken,
	}
	for _, key := range matchingKeys[startIndex:endIndex] {
		data := f.objects[key]
		sum := sha256.Sum256(data)
		result.Contents = append(result.Contents, xmlObject{
			Key:          key,
			LastModified: "2026-12-07T18:00:00Z",
			ETag:         `"` + hex.EncodeToString(sum[:8]) + `"`,
			Size:         int64(len(data)),
		})
	}

	encoded, err := xml.Marshal(result)
	if err != nil {
		http.Error(writer, "marshal xml failed", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/xml")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(encoded)
}

func (f *fakeS3Server) verifySigV4(request *http.Request, body []byte) error {
	amzDate := request.Header.Get("X-Amz-Date")
	payloadHash := request.Header.Get("X-Amz-Content-Sha256")
	authHeader := request.Header.Get("Authorization")
	if amzDate == "" || payloadHash == "" || authHeader == "" {
		return fmt.Errorf("missing sigv4 headers")
	}

	actualHashSum := sha256.Sum256(body)
	actualHash := hex.EncodeToString(actualHashSum[:])
	if payloadHash != actualHash {
		return fmt.Errorf("payload hash mismatch: header=%s actual=%s", payloadHash, actualHash)
	}

	dateStamp := amzDate[:8]
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, f.region)
	expectedPrefix := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=", f.accessKey, credentialScope)
	gotSignature, ok := strings.CutPrefix(authHeader, expectedPrefix)
	if !ok {
		return fmt.Errorf("unexpected authorization header format: %s", authHeader)
	}

	canonicalURI := request.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := encodeCanonicalQueryForTest(request.URL.Query())
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", request.Host, payloadHash, amzDate)
	canonicalRequest := strings.Join([]string{
		request.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		"host;x-amz-content-sha256;x-amz-date",
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	signingKey := testDeriveSigningKey(f.secretKey, dateStamp, f.region, "s3")
	expectedSignature := hex.EncodeToString(testHMAC(signingKey, stringToSign))
	if !hmac.Equal([]byte(gotSignature), []byte(expectedSignature)) {
		return fmt.Errorf("signature mismatch: got=%s want=%s", gotSignature, expectedSignature)
	}
	return nil
}

func testDeriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	keyDate := testHMAC([]byte("AWS4"+secretKey), dateStamp)
	keyRegion := testHMAC(keyDate, region)
	keyService := testHMAC(keyRegion, service)
	return testHMAC(keyService, "aws4_request")
}

func testHMAC(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func encodeCanonicalQueryForTest(values map[string][]string) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	var pairs []string
	for _, key := range keys {
		entries := append([]string(nil), values[key]...)
		slices.Sort(entries)
		for _, entry := range entries {
			pairs = append(pairs, testAWSEncode(key)+"="+testAWSEncode(entry))
		}
	}
	return strings.Join(pairs, "&")
}

func testAWSEncode(input string) string {
	var builder strings.Builder
	for index := range len(input) {
		character := input[index]
		if (character >= 'A' && character <= 'Z') ||
			(character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '-' || character == '_' || character == '.' || character == '~' {
			builder.WriteByte(character)
		} else {
			fmt.Fprintf(&builder, "%%%02X", character)
		}
	}
	return builder.String()
}

func TestS3StorePathStyleSigV4AndPagination(t *testing.T) {
	fake := newFakeS3Server("boveda-vault", "us-east-1", "AKIAEXAMPLE", "SECRETEXAMPLE")
	server := httptest.NewServer(fake)
	defer server.Close()

	fixedTime := time.Date(2026, 12, 7, 18, 30, 0, 0, time.UTC)
	store, err := storage.NewS3Store(config.StorageConfig{
		Driver:    "s3",
		Endpoint:  server.URL,
		Region:    "us-east-1",
		Bucket:    "boveda-vault",
		Prefix:    "env/prod",
		AccessKey: "AKIAEXAMPLE",
		SecretKey: "SECRETEXAMPLE",
	},
		storage.WithHTTPClient(server.Client()),
		storage.WithClock(func() time.Time { return fixedTime }),
	)
	if err != nil {
		t.Fatalf("NewS3Store failed: %v", err)
	}
	if store.Driver() != "s3" || store.Bucket() != "boveda-vault" || store.Prefix() != "env/prod" {
		t.Fatalf("unexpected S3Store metadata: driver=%q bucket=%q prefix=%q", store.Driver(), store.Bucket(), store.Prefix())
	}

	runStoreContractSuite(t, store)

	ctx := context.Background()
	for index := range 5 {
		key := fmt.Sprintf("vault/paginated/item-%02d.enc", index)
		if err := store.Put(ctx, key, fmt.Appendf(nil, "val-%d", index), "application/json"); err != nil {
			t.Fatalf("Put paginated item %d failed: %v", index, err)
		}
	}

	listed, err := store.List(ctx, "vault/paginated/")
	if err != nil {
		t.Fatalf("List paginated failed: %v", err)
	}
	if len(listed) != 5 {
		t.Fatalf("expected 5 paginated items, got %d", len(listed))
	}
	for index := range 5 {
		expectedKey := fmt.Sprintf("vault/paginated/item-%02d.enc", index)
		if listed[index].Key != expectedKey || listed[index].ETag == "" || listed[index].LastModified.IsZero() {
			t.Fatalf("unexpected listed item %d: %+v", index, listed[index])
		}
	}

	fake.mu.Lock()
	fake.rejectHead = true
	fake.mu.Unlock()
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping fallback on 405 failed: %v", err)
	}
}

func TestS3StoreVirtualHostStyle(t *testing.T) {
	fake := newFakeS3Server("mybucket", "eu-central-1", "AKIAVH", "SECRETVH")
	server := httptest.NewServer(fake)
	defer server.Close()

	transport := &http.Transport{}
	customClient := &http.Client{
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			cloned := request.Clone(request.Context())
			cloned.Host = request.URL.Host
			cloned.URL.Scheme = "http"
			cloned.URL.Host = strings.TrimPrefix(server.URL, "http://")
			return transport.RoundTrip(cloned)
		}),
	}

	store, err := storage.NewS3Store(config.StorageConfig{
		Driver:           "s3",
		Endpoint:         "http://objects.example.test",
		Region:           "eu-central-1",
		Bucket:           "mybucket",
		AccessKey:        "AKIAVH",
		SecretKey:        "SECRETVH",
		VirtualHostStyle: true,
	}, storage.WithHTTPClient(customClient), storage.WithVirtualHostStyle(true))
	if err != nil {
		t.Fatalf("NewS3Store virtual-host failed: %v", err)
	}

	ctx := context.Background()
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if err := store.Put(ctx, "vault/meta/keyring.enc", []byte("ring-bytes"), "application/json"); err != nil {
		t.Fatalf("Put failed: %v", err)
	}

	data, err := store.Get(ctx, "vault/meta/keyring.enc")
	if err != nil || !bytes.Equal(data, []byte("ring-bytes")) {
		t.Fatalf("Get mismatch: got=%q err=%v", data, err)
	}

	items, err := store.List(ctx, "vault/")
	if err != nil || len(items) != 1 || items[0].Key != "vault/meta/keyring.enc" {
		t.Fatalf("unexpected List output: items=%+v err=%v", items, err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.requests) == 0 {
		t.Fatal("expected recorded S3 requests")
	}
	for _, recorded := range fake.requests {
		if recorded.Host != "mybucket.objects.example.test" {
			t.Fatalf("expected virtual host mybucket.objects.example.test, got %q", recorded.Host)
		}
	}
}

func TestS3StoreErrorHandling(t *testing.T) {
	t.Run("constructor validation", func(t *testing.T) {
		if _, err := storage.NewS3Store(config.StorageConfig{}); err == nil {
			t.Fatal("expected error for empty S3 config")
		}
		if _, err := storage.NewS3Store(config.StorageConfig{
			Endpoint:  "ftp://bad-scheme",
			Bucket:    "b",
			AccessKey: "a",
			SecretKey: "s",
		}); err == nil {
			t.Fatal("expected error for invalid endpoint scheme")
		}
		if _, err := storage.NewS3Store(config.StorageConfig{
			Endpoint:  "https://s3.example.com",
			Bucket:    "b",
			Prefix:    "../bad",
			AccessKey: "a",
			SecretKey: "s",
		}); err == nil {
			t.Fatal("expected error for traversal prefix")
		}
	})

	t.Run("server 500 and malformed list responses", func(t *testing.T) {
		mode := "error500"
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			switch mode {
			case "error500":
				http.Error(writer, "InternalError", http.StatusInternalServerError)
			case "truncated-no-token":
				writer.WriteHeader(http.StatusOK)
				_, _ = writer.Write([]byte(`<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>`))
			case "bad-xml":
				writer.WriteHeader(http.StatusOK)
				_, _ = writer.Write([]byte(`<ListBucketResult><broken`))
			}
		}))
		defer server.Close()

		store, err := storage.NewS3Store(config.StorageConfig{
			Endpoint:  server.URL,
			Bucket:    "b",
			AccessKey: "a",
			SecretKey: "s",
		}, storage.WithHTTPClient(server.Client()))
		if err != nil {
			t.Fatalf("NewS3Store failed: %v", err)
		}

		ctx := context.Background()
		_, err = store.Get(ctx, "vault/a.enc")
		if err == nil || errors.Is(err, storage.ErrObjectNotFound) {
			t.Fatalf("expected non-not-found error on 500 Get, got %v", err)
		}
		if err := store.Put(ctx, "vault/a.enc", []byte("x"), "application/octet-stream"); err == nil {
			t.Fatal("expected Put error on 500")
		}
		if err := store.Delete(ctx, "vault/a.enc"); err == nil {
			t.Fatal("expected Delete error on 500")
		}
		if err := store.Ping(ctx); err == nil {
			t.Fatal("expected Ping error on 500")
		}
		if _, err := store.List(ctx, ""); err == nil {
			t.Fatal("expected List error on 500")
		}

		mode = "truncated-no-token"
		_, err = store.List(ctx, "")
		if err == nil || !strings.Contains(err.Error(), "continuation token") {
			t.Fatalf("expected continuation token error, got %v", err)
		}

		mode = "bad-xml"
		if _, err := store.List(ctx, ""); err == nil {
			t.Fatal("expected XML decode error")
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}
