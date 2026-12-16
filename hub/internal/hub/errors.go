package hub

import (
	"errors"

	"github.com/rcooler/aegrail/hub/internal/ports"
)

var ErrHubNotFound = ports.ErrHubNotFound

var ErrHubOwnerRequired = ports.ErrHubOwnerRequired
var ErrHubLastOwner = ports.ErrHubLastOwner

var ErrHubUserExists = ports.ErrHubUserExists

var ErrAgentAlreadyProvisioned = ports.ErrAgentAlreadyProvisioned

// ErrHubUnavailable indicates a transient storage or dependency failure that
// callers (including Agents) should retry rather than treating as a permanent
// client error.
var ErrHubUnavailable = errors.New("hub storage unavailable")
