package bootstrap

import (
	"testing"

	redisadapter "github.com/rcooler/aegrail/hub/internal/adapters/redis"
)

// Without Redis the Hub must get nil interfaces, not interfaces holding a nil client: it compares
// them with nil to fall back to inline correlation, unlocked workers and no shared rate limit, and
// a typed nil passed those checks and panicked on first use.
func TestRedisPortsWithoutRedisAreNilInterfaces(t *testing.T) {
	jobs, locks, rateLimiter := redisPorts(nil)
	if jobs != nil || locks != nil || rateLimiter != nil {
		t.Fatalf("redisPorts(nil) = %#v, %#v, %#v; want three nil interfaces", jobs, locks, rateLimiter)
	}
}

func TestRedisPortsWithRedisUseTheClient(t *testing.T) {
	client := &redisadapter.Client{}
	jobs, locks, rateLimiter := redisPorts(client)
	if jobs != client || locks != client || rateLimiter != client {
		t.Fatalf("redisPorts(client) = %#v, %#v, %#v; want the client three times", jobs, locks, rateLimiter)
	}
}
