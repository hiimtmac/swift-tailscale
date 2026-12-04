//go:build tools

// Package tools pins the exit-node acceptance fixture's commands to the
// reviewed tailscale.com release: userspace tailscaled and its CLI.
package tools

import (
	_ "tailscale.com/cmd/tailscale"
	_ "tailscale.com/cmd/tailscaled"
)
