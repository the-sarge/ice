// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25 && !js

package ice

import (
	"context"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v5"
	"github.com/stretchr/testify/require"
)

type deadlineBlockingPacketConn struct {
	*blockingWritePacketConn
	writeDeadlineSet  chan struct{}
	writeDeadlineOnce sync.Once
}

func newDeadlineBlockingPacketConn() *deadlineBlockingPacketConn {
	return &deadlineBlockingPacketConn{
		blockingWritePacketConn: newBlockingWritePacketConn(),
		writeDeadlineSet:        make(chan struct{}),
	}
}

func (b *deadlineBlockingPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	b.writeStartedOnce.Do(func() {
		close(b.writeStarted)
	})

	select {
	case <-b.closed:
		return 0, io.ErrClosedPipe
	case <-b.writeDeadlineSet:
		return 0, os.ErrDeadlineExceeded
	}
}

func (b *deadlineBlockingPacketConn) SetDeadline(t time.Time) error {
	return b.SetWriteDeadline(t)
}

func (b *deadlineBlockingPacketConn) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		b.writeDeadlineOnce.Do(func() {
			close(b.writeDeadlineSet)
		})
	}

	return nil
}

func TestUDPMuxWriteWatchdogIdleClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := newDeadlineBlockingPacketConn()
		mux, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: pc})
		require.NoError(t, err)
		defer func() { require.NoError(t, mux.Close()) }()
		idle, err := mux.GetConn("idle", pc.LocalAddr())
		require.NoError(t, err)
		writer, err := mux.GetConn("writer", pc.LocalAddr())
		require.NoError(t, err)

		result := make(chan error, 1)
		go func() {
			_, writeErr := writer.WriteTo([]byte("packet"), pc.LocalAddr())
			result <- writeErr
		}()
		<-pc.writeStarted

		// Candidate shutdown aborts writes before closing its mux connection.
		aborter, ok := idle.(writeAborter)
		require.True(t, ok)
		require.NoError(t, aborter.abortWrite())
		require.NoError(t, idle.Close())
		require.Equal(t, 5*time.Second, mux.writeAbortGrace)
		time.Sleep(5 * time.Second)
		synctest.Wait()

		select {
		case <-pc.writeDeadlineSet:
			require.FailNow(t, "closing idle A expired B's shared write deadline")
		default:
		}
		require.Empty(t, result, "B must remain pending after A's watchdog expires")
		require.NoError(t, mux.Close())
		require.ErrorIs(t, <-result, io.ErrClosedPipe)
	})
}

func TestAgentCloseAbortsBlockedUDPMuxWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled))
		require.NoError(t, err)

		udpConn := newDeadlineBlockingPacketConn()
		udpMux, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()

		muxedConn, err := udpMux.GetConn(agent.localUfrag, udpConn.LocalAddr())
		require.NoError(t, err)

		local, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.1", Port: 1, Component: ComponentRTP})
		require.NoError(t, err)
		local.start(agent, muxedConn, agent.startedCh)

		remote, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.2", Port: 2, Component: ComponentRTP})
		require.NoError(t, err)

		msg, err := stun.Build(stun.BindingRequest, stun.TransactionID)
		require.NoError(t, err)

		runErr := make(chan error, 1)
		go func() {
			runErr <- agent.loop.Run(agent.loop, func(context.Context) {
				agent.sendSTUN(msg, local, remote)
			})
		}()

		select {
		case <-udpConn.writeStarted:
		case <-time.After(6 * time.Second):
			require.Fail(t, "timed out waiting for UDP mux write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent.Close()
		}()

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			_ = udpConn.Close()
			<-closeErr
			require.Fail(t, "agent close did not abort blocked UDP mux write")
		}

		require.NoError(t, <-runErr)
	})
}

func TestAgentCloseAbortsBlockedUDPMuxSrflxGatherWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		udpConn := newDeadlineBlockingPacketConn()
		udpMux, err := NewUniversalUDPMuxDefault(UniversalUDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()
		agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive}), WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeSTUN, Host: "192.0.2.2", Port: 3478}})}
		agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled), WithUDPMuxSrflx(udpMux))
		require.NoError(t, err)

		require.NoError(t, agent.OnCandidate(func(Candidate) {}))
		require.NoError(t, agent.Gather(agentGatherOptions...))

		select {
		case <-udpConn.writeStarted:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for UDP mux srflx gather write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent.Close()
		}()

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "agent close did not abort blocked UDP mux srflx gather write")
		}
	})
}

func TestAgentCloseDoesNotAbortOtherAgentUDPMuxSrflxGatherWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		udpConn := newDeadlineBlockingPacketConn()
		udpMux, err := NewUniversalUDPMuxDefault(UniversalUDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()

		agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive}), WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeSTUN, Host: "192.0.2.2", Port: 3478}})}
		newSrflxAgent := func(t *testing.T) *Agent {
			t.Helper()
			agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled), WithUDPMuxSrflx(udpMux))
			require.NoError(t, err)

			return agent
		}

		agent1 := newSrflxAgent(t)
		defer func() {
			_ = agent1.Close()
		}()

		agent2 := newSrflxAgent(t)
		defer func() {
			_ = agent2.Close()
		}()

		require.NoError(t, agent2.OnCandidate(func(Candidate) {}))
		require.NoError(t, agent2.Gather(agentGatherOptions...))

		select {
		case <-udpConn.writeStarted:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for second agent UDP mux srflx gather write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent1.Close()
		}()

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "first agent close blocked")
		}

		select {
		case <-udpConn.writeDeadlineSet:
			require.FailNow(t, "first agent close aborted another agent's UDP mux srflx gather write")
		case <-time.After(5 * time.Second):
		}

		secondCloseErr := make(chan error, 1)
		go func() {
			secondCloseErr <- agent2.Close()
		}()

		select {
		case <-udpConn.writeDeadlineSet:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "second agent close did not abort its own UDP mux srflx gather write")
		}

		select {
		case err := <-secondCloseErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "second agent close blocked")
		}
	})
}

func TestAgentCloseClearsSharedUDPMuxAbortDeadlineForOtherAgent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		udpConn := newBlockingDeadlinePacketConn()
		udpMux, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()

		newMuxAgent := func(t *testing.T) *Agent {
			t.Helper()
			agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
			var agent *Agent
			agent, err = NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled), WithUDPMux(udpMux), WithIncludeLoopback())
			require.NoError(t, err)

			gatherAndCollectCandidates(t, agent, agentGatherOptions...)

			return agent
		}

		agent1 := newMuxAgent(t)
		defer func() {
			_ = agent1.Close()
		}()

		agent2 := newMuxAgent(t)
		defer func() {
			_ = agent2.Close()
		}()

		onlyLocalCandidate := func(t *testing.T, agent *Agent) Candidate {
			t.Helper()

			var candidates []Candidate
			candidates, err = agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Len(t, candidates, 1)

			return candidates[0]
		}

		local1 := onlyLocalCandidate(t, agent1)
		local2 := onlyLocalCandidate(t, agent2)

		remote1, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.2", Port: 2, Component: ComponentRTP})
		require.NoError(t, err)

		remote2, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.3", Port: 3, Component: ComponentRTP})
		require.NoError(t, err)

		msg, err := stun.Build(stun.BindingRequest, stun.TransactionID)
		require.NoError(t, err)

		firstRunErr := make(chan error, 1)
		go func() {
			firstRunErr <- agent1.loop.Run(agent1.loop, func(context.Context) {
				agent1.sendSTUN(msg, local1, remote1)
			})
		}()

		select {
		case <-udpConn.firstWriteStarted:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for first agent write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent1.Close()
		}()

		select {
		case <-udpConn.deadlineSet:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for UDP mux abort deadline")
		}

		close(udpConn.allowFirstReturn)

		select {
		case <-udpConn.deadlineCleared:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for UDP mux abort deadline to clear")
		}

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for first agent close")
		}

		require.NoError(t, <-firstRunErr)

		select {
		case <-udpConn.closed:
			require.FailNow(t, "shared UDP socket was closed by first agent")
		default:
		}

		const payload = "second"
		secondResult := make(chan struct {
			n   int
			err error
		}, 1)
		go func() {
			var n int
			var writeErr error
			runErr := agent2.loop.Run(agent2.loop, func(context.Context) {
				n, writeErr = local2.writeTo([]byte(payload), remote2)
			})
			if writeErr == nil {
				writeErr = runErr
			}
			secondResult <- struct {
				n   int
				err error
			}{n: n, err: writeErr}
		}()

		select {
		case result := <-secondResult:
			require.NoError(t, result.err)
			require.Equal(t, len(payload), result.n)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for second agent write")
		}
	})
}

func TestInitialCheckingGeneration(t *testing.T) {
	const (
		initialUfrag    = "initial"
		initialPassword = "initial-password-with-enough-bits"
		newPassword     = "replacement-password-with-enough-bits"
	)

	start := func(t *testing.T, failedTimeout time.Duration) (*Agent, func(...ConnectionState)) {
		t.Helper()

		ip := net.IPv4(10, 0, 0, 1)
		addr := &net.UDPAddr{IP: ip, Port: 5001}
		agent, err := NewAgent(
			WithNet(newHostGatherNet(addr)),
			WithUDPMux(newSequencedUDPMux(false, []net.Addr{addr})),
			WithMulticastDNSMode(MulticastDNSModeDisabled),
			WithCheckInterval(time.Second),
			WithDisconnectedTimeout(5*time.Second),
			WithFailedTimeout(failedTimeout),
		)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, agent.Close()) })

		var (
			mu     sync.Mutex
			states []ConnectionState
		)
		require.NoError(t, agent.OnConnectionStateChange(func(state ConnectionState) {
			mu.Lock()
			states = append(states, state)
			mu.Unlock()
		}))
		expectStates := func(want ...ConnectionState) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			got := slices.Clone(states)
			mu.Unlock()
			require.Equal(t, want, got)
		}
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))
		require.NoError(t, agent.Gather(WithCandidateTypes(nil),
			WithLocalCredentials(initialUfrag, initialPassword)))
		_, err = agent.StartDial("remote", "remote-password")
		require.NoError(t, err)
		expectStates(ConnectionStateChecking)

		time.Sleep(8500 * time.Millisecond)

		return agent, expectStates
	}

	t.Run("both credentials change and a host arrives", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			agent, expectStates := start(t, 5*time.Second)

			require.NoError(t, agent.Gather(WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
				WithCandidateTypes([]CandidateType{CandidateTypeHost}),
				WithLocalCredentials("replacement", newPassword)))
			synctest.Wait()
			fresh, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Len(t, fresh, 1)

			// Host publication forces the first new check at 8.5s.
			time.Sleep(2500 * time.Millisecond) // 11s
			expectStates(ConnectionStateChecking)
			current, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Equal(t, fresh, current)

			time.Sleep(7500 * time.Millisecond) // 18.5s, exactly the allowance
			expectStates(ConnectionStateChecking)
			current, err = agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Equal(t, fresh, current)

			time.Sleep(time.Second) // 19.5s, first cycle beyond the allowance
			expectStates(ConnectionStateChecking, ConnectionStateFailed)
			current, err = agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Empty(t, current)
		})
	})

	t.Run("password only without a host", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			agent, expectStates := start(t, 5*time.Second)
			require.NoError(t, agent.Gather(WithCandidateTypes(nil), WithLocalCredentials(initialUfrag, newPassword)))
			// Without publication the first new cycle is the scheduled check at 9s.
			time.Sleep(10500 * time.Millisecond) // 19s
			expectStates(ConnectionStateChecking)
			time.Sleep(time.Second)
			expectStates(ConnectionStateChecking, ConnectionStateFailed)
		})
	})

	t.Run("new host with unchanged credentials", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			agent, expectStates := start(t, 5*time.Second)
			require.NoError(t, agent.Gather(WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
				WithCandidateTypes([]CandidateType{CandidateTypeHost}),
				WithLocalCredentials(initialUfrag, initialPassword)))
			synctest.Wait()
			current, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Len(t, current, 1)
			// Publication shifts the next scheduled check to 9.5s but keeps the original start.
			time.Sleep(time.Second)
			expectStates(ConnectionStateChecking)
			time.Sleep(time.Second)
			expectStates(ConnectionStateChecking, ConnectionStateFailed)
		})
	})

	for _, tc := range []struct {
		name   string
		change func(*testing.T, *Agent)
	}{
		{"rejected gather", func(t *testing.T, agent *Agent) {
			require.ErrorIs(t, agent.Gather(WithLocalCredentials("replacement", "short")), ErrLocalPwdInsufficientBits)
		}},
		{"role switch", func(t *testing.T, agent *Agent) {
			require.NoError(t, agent.loop.Run(agent.loop, func(context.Context) { agent.setRole(false) }))
		}},
		{"remote credentials", func(t *testing.T, agent *Agent) {
			require.NoError(t, agent.SetRemoteCredentials("other-remote", "other-password"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				agent, expectStates := start(t, 5*time.Second)
				tc.change(t, agent)
				time.Sleep(1500 * time.Millisecond) // 10s
				expectStates(ConnectionStateChecking)
				time.Sleep(time.Second)
				expectStates(ConnectionStateChecking, ConnectionStateFailed)
			})
		})
	}

	t.Run("disabled failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			agent, expectStates := start(t, 0)
			require.NoError(t, agent.Gather(WithCandidateTypes(nil), WithLocalCredentials(initialUfrag, newPassword)))
			time.Sleep(12 * time.Second)
			expectStates(ConnectionStateChecking)
		})
	})
}
