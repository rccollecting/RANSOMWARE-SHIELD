//go:build integration

package natstest

import (
	"bytes"
	"context"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// NATSImage is pinned by digest (nats-server 2.15.3) like the Postgres image.
const NATSImage = "nats:2-alpine@sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a"

// NATSConfigPath is where the server reads its config inside the container.
const NATSConfigPath = "/etc/nats/nats-server.conf"

// StartNATS starts a throwaway nats-server with the given files mounted
// (path in the container to content) and returns its client URL. The files
// must include NATSConfigPath. The container is terminated when the test ends.
func StartNATS(t testing.TB, files map[string][]byte) string {
	t.Helper()
	ctx := context.Background()
	var mounts []testcontainers.ContainerFile
	for path, content := range files {
		mounts = append(mounts, testcontainers.ContainerFile{
			Reader: bytes.NewReader(content), ContainerFilePath: path, FileMode: 0o644,
		})
	}
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        NATSImage,
			ExposedPorts: []string{"4222/tcp"},
			Cmd:          []string{"--config", NATSConfigPath},
			Files:        mounts,
			WaitingFor:   wait.ForLog("Server is ready"),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start nats: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })

	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatalf("nats host: %v", err)
	}
	port, err := ctr.MappedPort(ctx, "4222/tcp")
	if err != nil {
		t.Fatalf("nats port: %v", err)
	}
	return "nats://" + host + ":" + port.Port()
}
