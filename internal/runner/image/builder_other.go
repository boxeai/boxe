//go:build !linux

package image

import (
	"context"
	"errors"
)

func (*Store) runBuilderVM(context.Context, string, string, int64, string) error {
	return errors.New("builder microVM requires Linux")
}
