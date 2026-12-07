package progress

import (
	"context"
	"testing"
)

func TestWithAndSend(t *testing.T) {
	ctx := t.Context()
	Send(ctx, Event{Kind: Begin})
	if With(ctx, nil) != ctx {
		t.Fatal("With(ctx, nil) changed the context")
	}
	var got int
	ctx = With(ctx, func(e Event) { got = e.Step })
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	Send(child, Event{Kind: Begin, Step: 2})
	if got != 2 {
		t.Fatalf("receiver got step %d, want 2", got)
	}
}
