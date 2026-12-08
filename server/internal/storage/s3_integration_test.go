// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build integration

package storage_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/testutil"
)

var localStackEnv *testutil.LocalStackEnv

func TestMain(m *testing.M) {
	var err error
	localStackEnv, err = testutil.StartSharedLocalStack()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start localstack for storage integration tests: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	testutil.StopSharedLocalStack()
	os.Exit(code)
}

func TestLocalStackS3StoreContract(t *testing.T) {
	bucket := localStackEnv.CreateTestBucket(t, "boveda-storage")

	store, err := storage.NewFromConfig(config.StorageConfig{
		Driver:    "s3",
		Endpoint:  localStackEnv.Endpoint,
		Region:    localStackEnv.Region,
		Bucket:    bucket,
		Prefix:    "env/integration",
		AccessKey: localStackEnv.AccessKey,
		SecretKey: localStackEnv.SecretKey,
	})
	require.NoError(t, err)
	assert.Equal(t, "s3", store.Driver())
	assert.Equal(t, bucket, store.Bucket())
	assert.Equal(t, "env/integration", store.Prefix())

	runStoreContractSuite(t, store)

	// Verify prefix isolation: an unprefixed store sees the physical keys under env/integration/.
	rawStore, err := storage.NewS3Store(config.StorageConfig{
		Driver:    "s3",
		Endpoint:  localStackEnv.Endpoint,
		Region:    localStackEnv.Region,
		Bucket:    bucket,
		AccessKey: localStackEnv.AccessKey,
		SecretKey: localStackEnv.SecretKey,
	})
	require.NoError(t, err)

	ctx := context.Background()
	physicalObjects, err := rawStore.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, physicalObjects, 2)
	assert.Equal(t, "env/integration/audit/2026/12/07/batch.jsonl.zst", physicalObjects[0].Key)
	assert.Equal(t, "env/integration/vault/projects/z/meta.enc", physicalObjects[1].Key)
	assert.NotEmpty(t, physicalObjects[1].ETag)
	assert.False(t, physicalObjects[1].LastModified.IsZero())
}

func TestLocalStackS3StoreVirtualHostStyle(t *testing.T) {
	bucket := localStackEnv.CreateTestBucket(t, "boveda-vhost")

	parsedEndpoint, err := url.Parse(localStackEnv.Endpoint)
	require.NoError(t, err)

	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)

	vhostClient := &http.Client{
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			cloned := request.Clone(request.Context())
			cloned.Host = request.URL.Host
			cloned.URL.Scheme = parsedEndpoint.Scheme
			cloned.URL.Host = parsedEndpoint.Host
			return transport.RoundTrip(cloned)
		}),
	}

	store, err := storage.NewS3Store(config.StorageConfig{
		Driver:           "s3",
		Endpoint:         "http://s3.localhost.localstack.cloud",
		Region:           localStackEnv.Region,
		Bucket:           bucket,
		Prefix:           "vhost-prefix",
		AccessKey:        localStackEnv.AccessKey,
		SecretKey:        localStackEnv.SecretKey,
		VirtualHostStyle: true,
	}, storage.WithHTTPClient(vhostClient))
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, store.Ping(ctx))

	payload := []byte(`{"v":1,"kid":"kek-v1","nonce":"abc","ct":"xyz"}`)
	require.NoError(t, store.Put(ctx, "vault/meta/keyring.enc", payload, "application/json"))

	got, err := store.Get(ctx, "vault/meta/keyring.enc")
	require.NoError(t, err)
	assert.Equal(t, payload, got)

	items, err := store.List(ctx, "vault/")
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "vault/meta/keyring.enc", items[0].Key)

	require.NoError(t, store.Delete(ctx, "vault/meta/keyring.enc"))
	_, err = store.Get(ctx, "vault/meta/keyring.enc")
	require.ErrorIs(t, err, storage.ErrObjectNotFound)
}

func TestLocalStackS3StoreMultiPageList(t *testing.T) {
	bucket := localStackEnv.CreateTestBucket(t, "boveda-pages")

	store, err := storage.NewS3Store(config.StorageConfig{
		Driver:    "s3",
		Endpoint:  localStackEnv.Endpoint,
		Region:    localStackEnv.Region,
		Bucket:    bucket,
		Prefix:    "paginated",
		AccessKey: localStackEnv.AccessKey,
		SecretKey: localStackEnv.SecretKey,
	})
	require.NoError(t, err)

	const totalObjects = 1025
	ctx := context.Background()
	jobs := make(chan int, totalObjects)
	for index := range totalObjects {
		jobs <- index
	}
	close(jobs)

	var (
		waitGroup sync.WaitGroup
		errMu     sync.Mutex
		firstErr  error
	)
	for range 24 {
		waitGroup.Go(func() {
			for index := range jobs {
				key := fmt.Sprintf("vault/batch/item-%04d.enc", index)
				if putErr := store.Put(ctx, key, fmt.Appendf(nil, "payload-%04d", index), "application/octet-stream"); putErr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = putErr
					}
					errMu.Unlock()
					return
				}
			}
		})
	}
	waitGroup.Wait()
	require.NoError(t, firstErr)

	listed, err := store.List(ctx, "vault/batch/")
	require.NoError(t, err)
	require.Len(t, listed, totalObjects)
	assert.Equal(t, "vault/batch/item-0000.enc", listed[0].Key)
	assert.Equal(t, fmt.Sprintf("vault/batch/item-%04d.enc", totalObjects-1), listed[totalObjects-1].Key)
}

func TestLocalStackS3StoreMissingBucketFailsPing(t *testing.T) {
	store, err := storage.NewS3Store(config.StorageConfig{
		Driver:    "s3",
		Endpoint:  localStackEnv.Endpoint,
		Region:    localStackEnv.Region,
		Bucket:    "boveda-nonexistent-bucket-check",
		AccessKey: localStackEnv.AccessKey,
		SecretKey: localStackEnv.SecretKey,
	})
	require.NoError(t, err)

	err = store.Ping(context.Background())
	require.Error(t, err)
}
