// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package taskloop

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunReturnsErrClosedWhenLoopClosing(t *testing.T) {
	loop := New(func() {})

	blockStarted := make(chan struct{})
	releaseBlock := make(chan struct{})
	blockDone := make(chan struct{})
	go func() {
		defer close(blockDone)
		_ = loop.Run(context.Background(), func(context.Context) {
			close(blockStarted)
			<-releaseBlock
		})
	}()
	<-blockStarted

	var secondRan atomic.Bool
	errCh := make(chan error, 1)
	go func() {
		errCh <- loop.Run(context.Background(), func(context.Context) {
			secondRan.Store(true)
		})
	}()

	time.Sleep(10 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		loop.Close()
		close(closeDone)
	}()

	var (
		gotErr   error
		gotReply bool
	)
	select {
	case gotErr = <-errCh:
		gotReply = true
	case <-time.After(time.Second):
	}

	close(releaseBlock)

	select {
	case <-closeDone:
	case <-time.After(time.Second):
		assert.Fail(t, "Close did not return")
	}

	select {
	case <-blockDone:
	case <-time.After(time.Second):
		assert.Fail(t, "first Run did not return")
	}

	require.True(t, gotReply, "Run did not return after loop close")
	require.ErrorIs(t, gotErr, ErrClosed)
	assert.False(t, secondRan.Load(), "second task should not excute after loop is closed")
}

func TestCloseWithPreStopConcurrentWaits(t *testing.T) {
	loop := New(func() {})

	blockStarted := make(chan struct{})
	releaseBlock := make(chan struct{})
	go func() {
		_ = loop.Run(context.Background(), func(context.Context) {
			close(blockStarted)
			<-releaseBlock
		})
	}()
	<-blockStarted

	const closers = 8
	var preStopCalls atomic.Int32
	closeReturned := make(chan struct{}, closers)
	var wg sync.WaitGroup
	wg.Add(closers)
	for range closers {
		go func() {
			defer wg.Done()
			loop.CloseWithPreStop(func() {
				preStopCalls.Add(1)
			})
			closeReturned <- struct{}{}
		}()
	}

	assert.Eventually(t, func() bool {
		return preStopCalls.Load() == 1
	}, time.Second, time.Millisecond)

	select {
	case <-closeReturned:
		assert.Fail(t, "CloseWithPreStop returned before the active task finished")
	case <-time.After(10 * time.Millisecond):
	}

	close(releaseBlock)
	wg.Wait()

	assert.Equal(t, int32(1), preStopCalls.Load())
}
