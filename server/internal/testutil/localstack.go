// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package testutil

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// DefaultLocalStackImage is the pinned LocalStack image used for S3 integration tests.
	DefaultLocalStackImage = "localstack/localstack:4.14.0"
	// DefaultS3Region is the AWS region used in LocalStack S3 integration tests.
	DefaultS3Region = "us-east-1"
	// DefaultS3AccessKey is the dummy AWS access key accepted by LocalStack.
	DefaultS3AccessKey = "test"
	// DefaultS3SecretKey is the dummy AWS secret key accepted by LocalStack.
	DefaultS3SecretKey = "test"

	localStackReadyTimeout = 90 * time.Second
	emptyPayloadSHA256     = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// LocalStackEnv describes a reachable LocalStack S3 endpoint and credentials.
type LocalStackEnv struct {
	Endpoint    string
	Region      string
	AccessKey   string
	SecretKey   string
	containerID string
	managed     bool
}

var (
	sharedMu  sync.Mutex
	sharedEnv *LocalStackEnv
)

// StartSharedLocalStack returns a shared LocalStack S3 environment for a test package.
// When BOVEDA_TEST_S3_ENDPOINT is set, tests reuse that endpoint without managing Docker.
// Otherwise a throwaway LocalStack container is started and must be cleaned up via StopSharedLocalStack.
func StartSharedLocalStack() (*LocalStackEnv, error) {
	sharedMu.Lock()
	defer sharedMu.Unlock()

	if sharedEnv != nil {
		return sharedEnv, nil
	}

	region := envOrDefault("BOVEDA_TEST_S3_REGION", DefaultS3Region)
	accessKey := envOrDefault("BOVEDA_TEST_S3_ACCESS_KEY", DefaultS3AccessKey)
	secretKey := envOrDefault("BOVEDA_TEST_S3_SECRET_KEY", DefaultS3SecretKey)

	if endpoint := strings.TrimSpace(os.Getenv("BOVEDA_TEST_S3_ENDPOINT")); endpoint != "" {
		env := &LocalStackEnv{
			Endpoint:  strings.TrimRight(endpoint, "/"),
			Region:    region,
			AccessKey: accessKey,
			SecretKey: secretKey,
		}
		if err := waitForLocalStackS3(env.Endpoint, localStackReadyTimeout); err != nil {
			return nil, fmt.Errorf("localstack endpoint %q not ready: %w", env.Endpoint, err)
		}
		sharedEnv = env
		return sharedEnv, nil
	}

	image := envOrDefault("BOVEDA_TEST_LOCALSTACK_IMAGE", DefaultLocalStackImage)
	dockerArgs := []string{
		"run", "-d", "--rm",
		"-p", "127.0.0.1::4566",
		"-e", "SERVICES=s3",
		"-e", "AWS_DEFAULT_REGION=" + region,
		"-e", "EAGER_SERVICE_LOADING=1",
	}
	if authToken := strings.TrimSpace(os.Getenv("LOCALSTACK_AUTH_TOKEN")); authToken != "" {
		dockerArgs = append(dockerArgs, "-e", "LOCALSTACK_AUTH_TOKEN="+authToken)
	}
	dockerArgs = append(dockerArgs, image)

	runCmd := exec.Command("docker", dockerArgs...)
	var runStderr bytes.Buffer
	runCmd.Stderr = &runStderr
	runStdout, err := runCmd.Output()
	if err != nil {
		return nil, fmt.Errorf("start localstack container (%s): %w: %s", image, err, strings.TrimSpace(runStderr.String()))
	}
	containerID := strings.TrimSpace(string(runStdout))
	if lines := strings.Split(containerID, "\n"); len(lines) > 1 {
		containerID = strings.TrimSpace(lines[len(lines)-1])
	}

	portOutput, err := exec.Command("docker", "port", containerID, "4566/tcp").CombinedOutput()
	if err != nil {
		_ = exec.Command("docker", "rm", "-f", containerID).Run()
		return nil, fmt.Errorf("inspect localstack port for %s: %w: %s", containerID, err, strings.TrimSpace(string(portOutput)))
	}

	hostPort, err := parseDockerPortLine(string(portOutput))
	if err != nil {
		_ = exec.Command("docker", "rm", "-f", containerID).Run()
		return nil, fmt.Errorf("parse localstack port mapping %q: %w", strings.TrimSpace(string(portOutput)), err)
	}

	endpoint := "http://" + hostPort
	if err := waitForLocalStackS3(endpoint, localStackReadyTimeout); err != nil {
		logs, _ := exec.Command("docker", "logs", "--tail", "40", containerID).CombinedOutput()
		_ = exec.Command("docker", "rm", "-f", containerID).Run()
		return nil, fmt.Errorf("localstack container %s did not become ready at %s: %w\nlogs:\n%s", containerID, endpoint, err, strings.TrimSpace(string(logs)))
	}

	sharedEnv = &LocalStackEnv{
		Endpoint:    endpoint,
		Region:      region,
		AccessKey:   accessKey,
		SecretKey:   secretKey,
		containerID: containerID,
		managed:     true,
	}
	return sharedEnv, nil
}

// StopSharedLocalStack stops and removes the managed LocalStack container if one was started.
func StopSharedLocalStack() {
	sharedMu.Lock()
	env := sharedEnv
	sharedEnv = nil
	sharedMu.Unlock()

	if env != nil && env.managed && env.containerID != "" {
		_ = exec.Command("docker", "rm", "-f", env.containerID).Run()
	}
}

// CreateTestBucket creates a uniquely named S3 bucket in LocalStack for an individual test.
func (e *LocalStackEnv) CreateTestBucket(t *testing.T, prefix string) string {
	t.Helper()

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatalf("generate bucket suffix: %v", err)
	}
	sanitizedPrefix := strings.ToLower(strings.Trim(strings.TrimSpace(prefix), "-"))
	if sanitizedPrefix == "" {
		sanitizedPrefix = "boveda"
	}
	bucket := fmt.Sprintf("%s-%s", sanitizedPrefix, hex.EncodeToString(suffix[:]))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := e.createBucket(ctx, bucket); err != nil {
		t.Fatalf("create localstack s3 bucket %q: %v", bucket, err)
	}
	return bucket
}

func (e *LocalStackEnv) createBucket(ctx context.Context, bucket string) error {
	parsed, err := url.Parse(e.Endpoint)
	if err != nil {
		return fmt.Errorf("parse endpoint %q: %w", e.Endpoint, err)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/" + bucket

	request, err := http.NewRequestWithContext(ctx, http.MethodPut, parsed.String(), http.NoBody)
	if err != nil {
		return fmt.Errorf("create bucket request: %w", err)
	}
	signSigV4(request, e.Region, e.AccessKey, e.SecretKey, emptyPayloadSHA256)

	httpClient := &http.Client{Timeout: 10 * time.Second}
	response, err := httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("execute create bucket request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("create bucket %q returned status %d: %s", bucket, response.StatusCode, strings.TrimSpace(string(body)))
	}
	_, _ = io.Copy(io.Discard, response.Body)
	return nil
}

func waitForLocalStackS3(endpoint string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	healthURL := strings.TrimRight(endpoint, "/") + "/_localstack/health"
	httpClient := &http.Client{Timeout: 3 * time.Second}

	type healthPayload struct {
		Services map[string]string `json:"services"`
	}

	var lastErr error
	for time.Now().Before(deadline) {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, healthURL, nil)
		if err != nil {
			return err
		}
		response, err := httpClient.Do(request)
		if err != nil {
			lastErr = err
			time.Sleep(500 * time.Millisecond)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 64*1024))
		_ = response.Body.Close()
		if readErr != nil {
			lastErr = readErr
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if response.StatusCode == http.StatusOK {
			var payload healthPayload
			if jsonErr := json.Unmarshal(body, &payload); jsonErr == nil {
				status := strings.ToLower(strings.TrimSpace(payload.Services["s3"]))
				if status == "available" || status == "running" {
					return nil
				}
				lastErr = fmt.Errorf("s3 service status is %q", status)
			} else {
				lastErr = jsonErr
			}
		} else {
			lastErr = fmt.Errorf("health endpoint status %d", response.StatusCode)
		}
		time.Sleep(500 * time.Millisecond)
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("timed out after %s", timeout)
	}
	return lastErr
}

func parseDockerPortLine(output string) (string, error) {
	for line := range strings.SplitSeq(strings.TrimSpace(output), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimmed, nil
		}
	}
	return "", fmt.Errorf("empty port mapping")
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func signSigV4(request *http.Request, region, accessKey, secretKey, payloadHash string) {
	now := time.Now().UTC()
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

	canonicalURI := request.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalRequest := strings.Join([]string{
		request.Method,
		canonicalURI,
		"",
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	canonicalHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(canonicalHash[:]),
	}, "\n")

	keyDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	keyRegion := hmacSHA256(keyDate, region)
	keyService := hmacSHA256(keyRegion, "s3")
	signingKey := hmacSHA256(keyService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	request.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature,
	))
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}
