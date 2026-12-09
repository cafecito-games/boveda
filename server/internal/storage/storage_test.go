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
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/storage"
)

func runStoreContractSuite(t *testing.T, store storage.Store) {
	t.Helper()
	ctx := context.Background()

	require.NoError(t, store.Ping(ctx))

	_, err := store.Get(ctx, "vault/meta/keyring.enc")
	require.ErrorIs(t, err, storage.ErrObjectNotFound)

	payloadA := []byte("alpha\x00\xff trailing ")
	payloadB := []byte("beta")
	payloadC := []byte{}

	require.NoError(t, store.Put(ctx, "vault/projects/z/meta.enc", payloadA, "application/json"))
	require.NoError(t, store.Put(ctx, "vault/projects/a/meta.enc", payloadB, "application/json"))
	require.NoError(t, store.Put(ctx, "audit/2026/12/07/batch.jsonl.zst", payloadC, "application/zstd"))

	gotA, err := store.Get(ctx, "vault/projects/z/meta.enc")
	require.NoError(t, err)
	assert.Equal(t, payloadA, gotA)

	gotC, err := store.Get(ctx, "audit/2026/12/07/batch.jsonl.zst")
	require.NoError(t, err)
	assert.Empty(t, gotC)

	all, err := store.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, all, 3)
	assert.Equal(t, "audit/2026/12/07/batch.jsonl.zst", all[0].Key)
	assert.Equal(t, "vault/projects/a/meta.enc", all[1].Key)
	assert.Equal(t, "vault/projects/z/meta.enc", all[2].Key)
	assert.Equal(t, int64(len(payloadA)), all[2].Size)

	vaultOnly, err := store.List(ctx, "vault/projects/")
	require.NoError(t, err)
	require.Len(t, vaultOnly, 2)
	assert.Equal(t, "vault/projects/a/meta.enc", vaultOnly[0].Key)
	assert.Equal(t, "vault/projects/z/meta.enc", vaultOnly[1].Key)

	require.NoError(t, store.Put(ctx, "vault/projects/a/meta.enc", []byte("beta-v2"), "application/json"))
	gotUpdated, err := store.Get(ctx, "vault/projects/a/meta.enc")
	require.NoError(t, err)
	assert.Equal(t, []byte("beta-v2"), gotUpdated)

	require.NoError(t, store.Delete(ctx, "vault/projects/a/meta.enc"))
	_, err = store.Get(ctx, "vault/projects/a/meta.enc")
	require.ErrorIs(t, err, storage.ErrObjectNotFound)
	require.NoError(t, store.Delete(ctx, "vault/projects/a/meta.enc"))

	for _, badKey := range []string{"", "../escape", "vault/../escape", "vault\\bad", "vault/"} {
		require.Error(t, store.Put(ctx, badKey, []byte("x"), "application/octet-stream"), "expected Put to reject bad key %q", badKey)
		_, err := store.Get(ctx, badKey)
		require.Error(t, err, "expected Get to reject bad key %q", badKey)
		require.Error(t, store.Delete(ctx, badKey), "expected Delete to reject bad key %q", badKey)
	}
}

func TestMemoryStore(t *testing.T) {
	store, err := storage.NewFromConfig(config.StorageConfig{
		Driver: "memory",
		Prefix: "/boveda-test/",
	})
	require.NoError(t, err)
	assert.Equal(t, "memory", store.Driver())
	assert.Empty(t, store.Bucket())
	assert.Equal(t, "boveda-test", store.Prefix())

	runStoreContractSuite(t, store)

	ctx := context.Background()
	input := []byte("immutable")
	require.NoError(t, store.Put(ctx, "vault/copy.enc", input, "application/octet-stream"))
	input[0] = 'X'

	fetched, err := store.Get(ctx, "vault/copy.enc")
	require.NoError(t, err)
	require.Equal(t, []byte("immutable"), fetched)
	fetched[0] = 'Y'

	fetchedAgain, err := store.Get(ctx, "vault/copy.enc")
	require.NoError(t, err)
	assert.Equal(t, []byte("immutable"), fetchedAgain)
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
			if !assert.NoError(t, store.Put(ctx, key, payload, "application/octet-stream")) {
				return
			}
			got, err := store.Get(ctx, key)
			if !assert.NoError(t, err) {
				return
			}
			assert.Equal(t, payload, got)
			_, err = store.List(ctx, "vault/")
			assert.NoError(t, err)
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
	require.NoError(t, err)
	assert.Equal(t, "file", store.Driver())
	assert.Empty(t, store.Bucket())
	assert.Equal(t, "prod-vault", store.Prefix())

	runStoreContractSuite(t, store)

	storedPath := filepath.Join(dir, "prod-vault", "vault", "projects", "z", "meta.enc")
	info, err := os.Stat(storedPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestObjectReadsAreBounded(t *testing.T) {
	const limit = 1024

	t.Run("file store", func(t *testing.T) {
		directory := t.TempDir()
		store, err := storage.NewFromConfig(config.StorageConfig{
			Driver:         "file",
			FileDir:        directory,
			MaxObjectBytes: limit,
		})
		require.NoError(t, err)

		atLimit := bytes.Repeat([]byte("a"), limit)
		require.NoError(t, store.Put(context.Background(), "vault/at-limit.enc", atLimit, "application/octet-stream"))
		readBack, err := store.Get(context.Background(), "vault/at-limit.enc")
		require.NoError(t, err)
		assert.Len(t, readBack, limit)

		// One byte past the limit is refused with a typed error, not truncated.
		require.NoError(t, store.Put(context.Background(), "vault/over-limit.enc", bytes.Repeat([]byte("a"), limit+1), "application/octet-stream"))
		_, err = store.Get(context.Background(), "vault/over-limit.enc")
		require.ErrorIs(t, err, storage.ErrObjectTooLarge)
	})

	t.Run("s3 store", func(t *testing.T) {
		// Count what the client actually reads from the response body, so the
		// assertion measures buffering by this code rather than socket buffers.
		counter := &countingReaderTransport{payloadByte: 'a'}
		store, err := storage.NewS3Store(
			config.StorageConfig{
				Endpoint:       "https://s3.example.com",
				Bucket:         "bucket",
				AccessKey:      "access",
				SecretKey:      "secret",
				MaxObjectBytes: limit,
			},
			storage.WithHTTPClient(&http.Client{Transport: counter}),
		)
		require.NoError(t, err)

		_, err = store.Get(context.Background(), "vault/huge.enc")
		require.ErrorIs(t, err, storage.ErrObjectTooLarge)
		assert.LessOrEqual(t, counter.bytesRead.Load(), int64(limit+1), "read past limit+1 bytes")
	})
}

// countingReaderTransport answers every GET with an endless body and records how many
// bytes the caller read from it.
type countingReaderTransport struct {
	payloadByte byte
	bytesRead   atomic.Int64
}

func (t *countingReaderTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       io.NopCloser(&countingEndlessReader{transport: t}),
		Request:    request,
	}, nil
}

type countingEndlessReader struct {
	transport *countingReaderTransport
}

func (r *countingEndlessReader) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = r.transport.payloadByte
	}
	r.transport.bytesRead.Add(int64(len(buffer)))
	return len(buffer), nil
}

func TestNewFromConfigRejectsUnsupportedDriver(t *testing.T) {
	_, err := storage.NewFromConfig(config.StorageConfig{Driver: "unknown"})
	require.Error(t, err)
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
	require.NoError(t, err)
	assert.Equal(t, "s3", store.Driver())
	assert.Equal(t, "boveda-vault", store.Bucket())
	assert.Equal(t, "env/prod", store.Prefix())

	runStoreContractSuite(t, store)

	ctx := context.Background()
	for index := range 5 {
		key := fmt.Sprintf("vault/paginated/item-%02d.enc", index)
		require.NoError(t, store.Put(ctx, key, fmt.Appendf(nil, "val-%d", index), "application/json"))
	}

	listed, err := store.List(ctx, "vault/paginated/")
	require.NoError(t, err)
	require.Len(t, listed, 5)
	for index := range 5 {
		expectedKey := fmt.Sprintf("vault/paginated/item-%02d.enc", index)
		assert.Equal(t, expectedKey, listed[index].Key)
		assert.NotEmpty(t, listed[index].ETag)
		assert.False(t, listed[index].LastModified.IsZero())
	}

	fake.mu.Lock()
	fake.rejectHead = true
	fake.mu.Unlock()
	require.NoError(t, store.Ping(ctx))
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
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, store.Ping(ctx))
	require.NoError(t, store.Put(ctx, "vault/meta/keyring.enc", []byte("ring-bytes"), "application/json"))

	data, err := store.Get(ctx, "vault/meta/keyring.enc")
	require.NoError(t, err)
	assert.Equal(t, []byte("ring-bytes"), data)

	items, err := store.List(ctx, "vault/")
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "vault/meta/keyring.enc", items[0].Key)

	fake.mu.Lock()
	defer fake.mu.Unlock()
	require.NotEmpty(t, fake.requests)
	for _, recorded := range fake.requests {
		assert.Equal(t, "mybucket.objects.example.test", recorded.Host)
	}
}

func TestS3StoreErrorHandling(t *testing.T) {
	t.Run("constructor validation", func(t *testing.T) {
		_, err := storage.NewS3Store(config.StorageConfig{})
		require.Error(t, err)
		_, err = storage.NewS3Store(config.StorageConfig{
			Endpoint:  "ftp://bad-scheme",
			Bucket:    "b",
			AccessKey: "a",
			SecretKey: "s",
		})
		require.Error(t, err)
		_, err = storage.NewS3Store(config.StorageConfig{
			Endpoint:  "https://s3.example.com",
			Bucket:    "b",
			Prefix:    "../bad",
			AccessKey: "a",
			SecretKey: "s",
		})
		require.Error(t, err)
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
		require.NoError(t, err)

		ctx := context.Background()
		_, err = store.Get(ctx, "vault/a.enc")
		require.Error(t, err)
		require.NotErrorIs(t, err, storage.ErrObjectNotFound)
		require.Error(t, store.Put(ctx, "vault/a.enc", []byte("x"), "application/octet-stream"))
		require.Error(t, store.Delete(ctx, "vault/a.enc"))
		require.Error(t, store.Ping(ctx))
		_, err = store.List(ctx, "")
		require.Error(t, err)

		mode = "truncated-no-token"
		_, err = store.List(ctx, "")
		require.ErrorContains(t, err, "continuation token")

		mode = "bad-xml"
		_, err = store.List(ctx, "")
		require.Error(t, err)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}
