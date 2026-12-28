package clidoc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"
)

func TestParseFailure(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	for _, tc := range []struct {
		ctx   context.Context
		input string
		cause error
		want  failure.Code
	}{
		{ctx, "private", context.Canceled, failure.CodeCancelled},
		{expired, "private", context.DeadlineExceeded, failure.CodeTimeout},
		{t.Context(), strings.Repeat("\n", parse.DefaultMaxLines+1), parse.ErrLimit, failure.CodeLimit},
	} {
		_, err := open(tc.ctx, "test", capture.Output{Command: "private", Raw: tc.input}, nil)
		if !errors.Is(err, tc.cause) || failure.Primary(err) != tc.want || strings.Contains(err.Error(), "private") {
			t.Errorf("%v: got %v, want %s", tc.cause, err, tc.want)
		}
	}
}
