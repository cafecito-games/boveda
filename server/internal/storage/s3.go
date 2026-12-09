// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package storage

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/config"
)

const (
	emptySHA256          = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	awsService           = "s3"
	awsAlgorithm         = "AWS4-HMAC-SHA256"
	defaultS3Region      = "us-east-1"
	defaultS3HTTPTimeout = 30 * time.Second
	maxErrorBodyBytes    = 4096
	maxListPages         = 10000
	// maxListResponseBytes bounds one ListObjectsV2 XML page. Pages hold at most
	// 1000 keys, so a response beyond this is not a page this client asked for.
	maxListResponseBytes = 8 << 20 // 8 MiB
)

// S3Option customizes an S3Store instance.
type S3Option func(*S3Store)

// WithHTTPClient overrides the HTTP client used by S3Store.
func WithHTTPClient(client *http.Client) S3Option {
	return func(store *S3Store) {
		if client != nil {
			store.httpClient = client
		}
	}
}

// WithClock overrides the UTC clock used for AWS Signature V4 timestamps.
func WithClock(clock func() time.Time) S3Option {
	return func(store *S3Store) {
		if clock != nil {
			store.now = clock
		}
	}
}

// WithVirtualHostStyle switches between path-style (default) and virtual-hosted-style bucket URLs.
func WithVirtualHostStyle(enabled bool) S3Option {
	return func(store *S3Store) {
		store.virtualHostStyle = enabled
	}
}

// S3Store implements Store using pure-Go AWS Signature V4 over net/http,
// compatible with Linode Object Storage (Ceph RGW), AWS S3, Cloudflare R2, and MinIO.
type S3Store struct {
	endpoint         *url.URL
	region           string
	bucket           string
	prefix           string
	accessKey        string
	secretKey        string
	virtualHostStyle bool
	httpClient       *http.Client
	now              func() time.Time
	maxObjectBytes   int64
}

// WithMaxObjectBytes bounds how many bytes a single Get will read. Values of zero or
// less select DefaultMaxObjectBytes.
func WithMaxObjectBytes(limit int64) S3Option {
	return func(store *S3Store) {
		store.maxObjectBytes = resolveMaxObjectBytes(limit)
	}
}

// NewS3Store constructs an S3Store from StorageConfig.
func NewS3Store(cfg config.StorageConfig, options ...S3Option) (*S3Store, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("s3 endpoint is required")
	}
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("s3 bucket is required")
	}
	if strings.TrimSpace(cfg.AccessKey) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, errors.New("s3 access_key and secret_key are required")
	}

	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"))
	if err != nil {
		return nil, fmt.Errorf("parse s3 endpoint %q: %w", cfg.Endpoint, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported s3 endpoint scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("s3 endpoint %q missing host", cfg.Endpoint)
	}

	normalizedPrefix, err := normalizeStorePrefix(cfg.Prefix)
	if err != nil {
		return nil, err
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = defaultS3Region
	}

	store := &S3Store{
		endpoint:         parsed,
		region:           region,
		bucket:           strings.Trim(strings.TrimSpace(cfg.Bucket), "/"),
		prefix:           normalizedPrefix,
		accessKey:        cfg.AccessKey,
		secretKey:        cfg.SecretKey,
		virtualHostStyle: cfg.VirtualHostStyle,
		httpClient:       &http.Client{Timeout: defaultS3HTTPTimeout},
		maxObjectBytes:   resolveMaxObjectBytes(cfg.MaxObjectBytes),
		now:              func() time.Time { return time.Now().UTC() },
	}
	for _, option := range options {
		if option != nil {
			option(store)
		}
	}
	return store, nil
}

// Driver returns "s3".
func (s *S3Store) Driver() string {
	return "s3"
}

// Bucket returns the configured S3 bucket name.
func (s *S3Store) Bucket() string {
	return s.bucket
}

// Prefix returns the configured S3 key prefix.
func (s *S3Store) Prefix() string {
	return s.prefix
}

// Get downloads the object at key from S3, returning ErrObjectNotFound on 404.
func (s *S3Store) Get(ctx context.Context, key string) ([]byte, error) {
	normalizedKey, err := normalizeObjectKey(key)
	if err != nil {
		return nil, err
	}
	physicalKey := s.physicalKey(normalizedKey)

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL(physicalKey), nil)
	if err != nil {
		return nil, fmt.Errorf("create s3 get request for %q: %w", key, err)
	}
	s.signRequest(request, emptySHA256)

	response, err := s.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("s3 get %q: %w", key, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
		return nil, ErrObjectNotFound
	}
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, maxErrorBodyBytes))
		return nil, fmt.Errorf("s3 get %q: unexpected status %d: %s", key, response.StatusCode, strings.TrimSpace(string(body)))
	}

	limit := resolveMaxObjectBytes(s.maxObjectBytes)
	// Read one byte past the limit so an oversized object is reported without
	// buffering all of it.
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read s3 object %q: %w", key, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrObjectTooLarge, key, limit)
	}
	return data, nil
}

// Put uploads data atomically to key in S3 with SHA-256 payload signing.
func (s *S3Store) Put(ctx context.Context, key string, data []byte, contentType string) error {
	normalizedKey, err := normalizeObjectKey(key)
	if err != nil {
		return err
	}
	physicalKey := s.physicalKey(normalizedKey)
	payloadHash := sha256Hex(data)

	var body io.Reader = http.NoBody
	if len(data) > 0 {
		body = bytes.NewReader(data)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPut, s.objectURL(physicalKey), body)
	if err != nil {
		return fmt.Errorf("create s3 put request for %q: %w", key, err)
	}
	request.ContentLength = int64(len(data))
	if strings.TrimSpace(contentType) == "" {
		contentType = "application/octet-stream"
	}
	request.Header.Set("Content-Type", contentType)
	s.signRequest(request, payloadHash)

	response, err := s.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("s3 put %q: %w", key, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		errorBody, _ := io.ReadAll(io.LimitReader(response.Body, maxErrorBodyBytes))
		return fmt.Errorf("s3 put %q: unexpected status %d: %s", key, response.StatusCode, strings.TrimSpace(string(errorBody)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
	return nil
}

// Delete removes key from S3, treating 404 as idempotent success.
func (s *S3Store) Delete(ctx context.Context, key string) error {
	normalizedKey, err := normalizeObjectKey(key)
	if err != nil {
		return err
	}
	physicalKey := s.physicalKey(normalizedKey)

	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.objectURL(physicalKey), nil)
	if err != nil {
		return fmt.Errorf("create s3 delete request for %q: %w", key, err)
	}
	s.signRequest(request, emptySHA256)

	response, err := s.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("s3 delete %q: %w", key, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
		return nil
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		errorBody, _ := io.ReadAll(io.LimitReader(response.Body, maxErrorBodyBytes))
		return fmt.Errorf("s3 delete %q: unexpected status %d: %s", key, response.StatusCode, strings.TrimSpace(string(errorBody)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
	return nil
}

type listBucketResult struct {
	Contents              []listBucketObject `xml:"Contents"`
	IsTruncated           bool               `xml:"IsTruncated"`
	NextContinuationToken string             `xml:"NextContinuationToken"`
}

type listBucketObject struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
}

// List enumerates all objects matching prefix using paginated S3 ListObjectsV2 requests.
func (s *S3Store) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	normalizedPrefix, err := normalizeListPrefix(prefix)
	if err != nil {
		return nil, err
	}
	physicalPrefix := s.physicalPrefix(normalizedPrefix)

	var (
		results           []ObjectInfo
		continuationToken string
	)

	for page := range maxListPages {
		query := url.Values{}
		query.Set("list-type", "2")
		if physicalPrefix != "" {
			query.Set("prefix", physicalPrefix)
		}
		if continuationToken != "" {
			query.Set("continuation-token", continuationToken)
		}

		request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.bucketURL(query), nil)
		if err != nil {
			return nil, fmt.Errorf("create s3 list request: %w", err)
		}
		s.signRequest(request, emptySHA256)

		response, err := s.httpClient.Do(request)
		if err != nil {
			return nil, fmt.Errorf("s3 list %q: %w", prefix, err)
		}

		body, readErr := io.ReadAll(io.LimitReader(response.Body, maxListResponseBytes+1))
		_ = response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read s3 list response: %w", readErr)
		}
		if len(body) > maxListResponseBytes {
			return nil, fmt.Errorf("%w: list page for %q exceeds %d bytes", ErrObjectTooLarge, prefix, maxListResponseBytes)
		}
		if response.StatusCode != http.StatusOK {
			snippet := strings.TrimSpace(string(body))
			if len(snippet) > maxErrorBodyBytes {
				snippet = snippet[:maxErrorBodyBytes]
			}
			return nil, fmt.Errorf("s3 list %q: unexpected status %d: %s", prefix, response.StatusCode, snippet)
		}

		var parsed listBucketResult
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("decode s3 list response: %w", err)
		}

		for _, item := range parsed.Contents {
			logicalKey, ok := s.stripPrefix(item.Key)
			if !ok || logicalKey == "" || strings.HasSuffix(logicalKey, "/") {
				continue
			}
			results = append(results, ObjectInfo{
				Key:          logicalKey,
				Size:         item.Size,
				LastModified: parseS3Time(item.LastModified),
				ETag:         strings.Trim(item.ETag, "\""),
			})
		}

		if !parsed.IsTruncated {
			break
		}
		if parsed.NextContinuationToken == "" || parsed.NextContinuationToken == continuationToken {
			return nil, errors.New("s3 list response truncated without advancing continuation token")
		}
		if page == maxListPages-1 {
			return nil, fmt.Errorf("s3 list exceeded maximum page limit (%d)", maxListPages)
		}
		continuationToken = parsed.NextContinuationToken
	}

	slices.SortFunc(results, func(left, right ObjectInfo) int {
		return cmp.Compare(left.Key, right.Key)
	})
	return results, nil
}

// Ping verifies bucket connectivity and credentials via HeadBucket (falling back to List max-keys=1 on 405).
func (s *S3Store) Ping(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, s.bucketURL(nil), nil)
	if err != nil {
		return fmt.Errorf("create s3 ping request: %w", err)
	}
	s.signRequest(request, emptySHA256)

	response, err := s.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("s3 ping bucket %q: %w", s.bucket, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
	_ = response.Body.Close()

	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		return nil
	}
	if response.StatusCode == http.StatusMethodNotAllowed {
		return s.pingViaList(ctx)
	}
	return fmt.Errorf("s3 ping bucket %q: unexpected status %d", s.bucket, response.StatusCode)
}

func (s *S3Store) pingViaList(ctx context.Context) error {
	query := url.Values{}
	query.Set("list-type", "2")
	query.Set("max-keys", "1")
	if s.prefix != "" {
		query.Set("prefix", s.prefix+"/")
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.bucketURL(query), nil)
	if err != nil {
		return fmt.Errorf("create s3 list ping request: %w", err)
	}
	s.signRequest(request, emptySHA256)

	response, err := s.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("s3 list ping bucket %q: %w", s.bucket, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, maxErrorBodyBytes))
		return fmt.Errorf("s3 ping bucket %q: unexpected status %d: %s", s.bucket, response.StatusCode, strings.TrimSpace(string(body)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
	return nil
}

func (s *S3Store) physicalKey(logicalKey string) string {
	if s.prefix == "" {
		return logicalKey
	}
	return path.Join(s.prefix, logicalKey)
}

func (s *S3Store) physicalPrefix(logicalPrefix string) string {
	if s.prefix == "" {
		return logicalPrefix
	}
	if logicalPrefix == "" {
		return s.prefix + "/"
	}
	return s.prefix + "/" + logicalPrefix
}

func (s *S3Store) stripPrefix(physicalKey string) (string, bool) {
	cleaned := strings.TrimPrefix(physicalKey, "/")
	if s.prefix == "" {
		return cleaned, true
	}
	stripped, ok := strings.CutPrefix(cleaned, s.prefix+"/")
	return stripped, ok
}

func (s *S3Store) bucketURL(query url.Values) string {
	cloned := *s.endpoint
	basePath := strings.TrimRight(cloned.Path, "/")
	if s.virtualHostStyle {
		if !strings.HasPrefix(cloned.Host, s.bucket+".") {
			cloned.Host = s.bucket + "." + cloned.Host
		}
		if basePath == "" {
			cloned.Path = "/"
		} else {
			cloned.Path = basePath + "/"
		}
	} else {
		cloned.Path = basePath + "/" + s.bucket
	}
	if len(query) > 0 {
		cloned.RawQuery = query.Encode()
	}
	return cloned.String()
}

func (s *S3Store) objectURL(physicalKey string) string {
	cloned := *s.endpoint
	basePath := strings.TrimRight(cloned.Path, "/")
	if s.virtualHostStyle {
		if !strings.HasPrefix(cloned.Host, s.bucket+".") {
			cloned.Host = s.bucket + "." + cloned.Host
		}
		cloned.Path = basePath + "/" + strings.TrimLeft(physicalKey, "/")
	} else {
		cloned.Path = basePath + "/" + s.bucket + "/" + strings.TrimLeft(physicalKey, "/")
	}
	return cloned.String()
}

func (s *S3Store) signRequest(request *http.Request, payloadHash string) {
	now := s.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	host := request.Host
	if host == "" {
		host = request.URL.Host
		request.Host = host
	}
	request.Header.Set("Host", host)
	request.Header.Set("X-Amz-Date", amzDate)
	request.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalURI := canonicalEncodePath(request.URL.Path)
	canonicalQuery := canonicalEncodeQuery(request.URL.Query())
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalRequest := strings.Join([]string{
		request.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, s.region, awsService)
	stringToSign := strings.Join([]string{
		awsAlgorithm,
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveSigningKey(s.secretKey, dateStamp, s.region, awsService)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authorizationHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		awsAlgorithm, s.accessKey, credentialScope, signedHeaders, signature)
	request.Header.Set("Authorization", authorizationHeader)
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	keyDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	keyRegion := hmacSHA256(keyDate, region)
	keyService := hmacSHA256(keyRegion, service)
	return hmacSHA256(keyService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonicalEncodePath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	segments := strings.Split(rawPath, "/")
	for index, segment := range segments {
		segments[index] = awsURIEncode(segment)
	}
	encoded := strings.Join(segments, "/")
	if !strings.HasPrefix(encoded, "/") {
		encoded = "/" + encoded
	}
	return encoded
}

func canonicalEncodeQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var pairs []string
	for _, key := range keys {
		entries := append([]string(nil), values[key]...)
		sort.Strings(entries)
		encodedKey := awsURIEncode(key)
		for _, entry := range entries {
			pairs = append(pairs, encodedKey+"="+awsURIEncode(entry))
		}
	}
	return strings.Join(pairs, "&")
}

func awsURIEncode(input string) string {
	var builder strings.Builder
	builder.Grow(len(input))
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

func parseS3Time(raw string) time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}
	}
	if parsed, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return parsed.UTC()
	}
	if parsed, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return parsed.UTC()
	}
	return time.Time{}
}
