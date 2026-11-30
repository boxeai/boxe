// Package origdst reads the original destination of a TCP connection that
// nftables redirected to a boxe-node listener (SO_ORIGINAL_DST), as
// docs/dev/contracts/node-listeners.md describes.
package origdst

import "errors"

// ErrUnsupported: the platform has no SO_ORIGINAL_DST.
var ErrUnsupported = errors.New("SO_ORIGINAL_DST is Linux only")
