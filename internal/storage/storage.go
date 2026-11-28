package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type Store struct {
	client *minio.Client
	bucket string
}

func New(endpoint, accessKey, secretKey, bucket string, useSSL bool) (*Store, error) {
	client, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(accessKey, secretKey, ""), Secure: useSSL})
	if err != nil {
		return nil, err
	}
	return &Store{client: client, bucket: bucket}, nil
}

func (store *Store) EnsureBucket(ctx context.Context) error {
	exists, err := store.client.BucketExists(ctx, store.bucket)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return store.client.MakeBucket(ctx, store.bucket, minio.MakeBucketOptions{})
}

func (store *Store) UploadURL(ctx context.Context, objectKey string) (string, error) {
	u, err := store.client.PresignedPutObject(ctx, store.bucket, objectKey, 15*time.Minute)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

func (store *Store) Stat(ctx context.Context, objectKey string) (int64, error) {
	info, err := store.client.StatObject(ctx, store.bucket, objectKey, minio.StatObjectOptions{})
	if err != nil {
		return 0, err
	}
	return info.Size, nil
}

func (store *Store) Download(ctx context.Context, objectKey string) (*minio.Object, error) {
	if objectKey == "" {
		return nil, fmt.Errorf("object key is required")
	}
	object, err := store.client.GetObject(ctx, store.bucket, objectKey, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	return object, nil
}

func (store *Store) Bucket() string { return store.bucket }
