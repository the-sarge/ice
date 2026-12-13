// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package ice

import (
	"testing"

	"github.com/pion/stun/v5"
	"github.com/stretchr/testify/require"
)

type controlledChecks struct {
	t         *testing.T
	agent     *Agent
	conn      *mockPacketConnWithCapture
	a, b      *CandidatePair
	callbacks []string
}

func newControlledChecks(t *testing.T) *controlledChecks {
	t.Helper()
	agent, local, remote := createRenominationTestAgent(t, false)
	t.Cleanup(func() { require.NoError(t, agent.GracefulClose()) })
	other, err := NewCandidateHost(&CandidateHostConfig{
		Network: "udp", Address: "127.0.0.1", Port: 54322, Component: ComponentRTP, Priority: 1,
	})
	require.NoError(t, err)
	conn := &mockPacketConnWithCapture{}
	host, ok := local.(*CandidateHost)
	require.True(t, ok)
	host.conn = conn
	c := &controlledChecks{t: t, agent: agent, conn: conn, a: agent.addPair(local, remote), b: agent.addPair(local, other)}
	require.Greater(t, c.a.priority(), c.b.priority())
	require.NoError(t, agent.OnSelectedCandidatePairChange(func(_ Candidate, selected Candidate) {
		c.callbacks = append(c.callbacks, selected.ID())
	}))

	return c
}

func (c *controlledChecks) request(pair *CandidatePair, nomination stun.Setter) {
	c.t.Helper()
	msg := stun.MustBuild(stun.BindingRequest, stun.TransactionID, nomination)
	before := len(c.conn.sentPackets)
	c.agent.getSelector().HandleBindingRequest(msg, pair.Local, pair.Remote)
	require.Greater(c.t, len(c.conn.sentPackets), before)
	ack := &stun.Message{Raw: c.conn.sentPackets[before]}
	require.NoError(c.t, ack.Decode())
	require.Equal(c.t, stun.BindingSuccess, ack.Type)
	require.Equal(c.t, msg.TransactionID, ack.TransactionID)
}

func (c *controlledChecks) pending(pair *CandidatePair, nomination stun.Setter) func() {
	c.t.Helper()
	before := len(c.conn.sentPackets)
	c.request(pair, nomination)
	require.Len(c.t, c.conn.sentPackets, before+2)
	check := &stun.Message{Raw: c.conn.sentPackets[before+1]}
	require.NoError(c.t, check.Decode())
	require.Equal(c.t, stun.BindingRequest, check.Type)
	reply := stun.MustBuild(check, stun.BindingSuccess)

	return func() {
		c.agent.getSelector().HandleSuccessResponse(reply, pair.Local, pair.Remote, pair.Remote.addrPort())
	}
}

func (c *controlledChecks) expectSelections(pairs ...*CandidatePair) {
	c.t.Helper()
	selected := c.agent.getSelectedPair()
	require.NotNil(c.t, selected)
	require.Equal(c.t, pairs[len(pairs)-1].id, selected.id)
	c.agent.selectedCandidatePairNotifier.notifiers.Wait()
	var want []string
	for _, pair := range pairs {
		want = append(want, pair.Remote.ID())
	}
	require.Equal(c.t, want, c.callbacks)
}

func TestControlledNumberedOrder(t *testing.T) {
	t.Run("older succeeds first", func(t *testing.T) {
		c := newControlledChecks(t)
		finishA := c.pending(c.a, Nomination(5))
		finishB := c.pending(c.b, Nomination(10))
		finishA()
		c.expectSelections(c.a)
		finishB()
		c.expectSelections(c.a, c.b)
	})
	t.Run("newer succeeds first", func(t *testing.T) {
		c := newControlledChecks(t)
		finishA := c.pending(c.a, Nomination(5))
		finishB := c.pending(c.b, Nomination(10))
		finishB()
		c.expectSelections(c.b)
		finishA()
		c.expectSelections(c.b)
	})
	t.Run("ordinary choice is spent after its first success", func(t *testing.T) {
		c := newControlledChecks(t)
		finishA := c.pending(c.a, UseCandidate())
		finishAgain := c.pending(c.a, stun.NewUsername("check"))
		finishA()
		c.expectSelections(c.a)
		c.pending(c.b, Nomination(10))()
		finishAgain()
		c.expectSelections(c.a, c.b)
		require.Equal(t, uint64(2), c.a.ResponsesReceived())
		require.NotZero(t, c.a.LastResponseReceivedAt())
	})
	t.Run("only a new ordinary nomination can supersede B", func(t *testing.T) {
		c := newControlledChecks(t)
		first := c.pending(c.a, UseCandidate())
		second := c.pending(c.a, Nomination(5))
		c.pending(c.b, Nomination(10))()
		first()
		c.expectSelections(c.b)
		second()
		c.expectSelections(c.b)
		require.Equal(t, uint64(2), c.a.ResponsesReceived())
		c.request(c.a, UseCandidate())
		c.expectSelections(c.b, c.a)
	})
	t.Run("fresh ordinary choice while an older number waits", func(t *testing.T) {
		c := newControlledChecks(t)
		first := c.pending(c.a, Nomination(5))
		c.pending(c.b, Nomination(10))()
		second := c.pending(c.a, UseCandidate())
		first()
		c.expectSelections(c.b, c.a)
		second()
		c.expectSelections(c.b, c.a)
		require.Equal(t, uint64(2), c.a.ResponsesReceived())
	})
	t.Run("role change drops both pending choices", func(t *testing.T) {
		c := newControlledChecks(t)
		first := c.pending(c.a, UseCandidate())
		second := c.pending(c.a, Nomination(5))
		c.agent.setRole(true)
		c.agent.setRole(false)
		first()
		second()
		require.Nil(t, c.agent.getSelectedPair())
		c.pending(c.b, Nomination(0))()
		c.expectSelections(c.b)
	})
	t.Run("already valid choice survives late and replayed responses", func(t *testing.T) {
		c := newControlledChecks(t)
		c.pending(c.b, stun.NewUsername("check"))()
		finish := c.pending(c.a, Nomination(5))
		c.request(c.b, Nomination(10))
		c.request(c.a, Nomination(10))
		c.request(c.a, Nomination(5))
		c.expectSelections(c.b)
		finish()
		c.expectSelections(c.b)
		require.Equal(t, uint64(1), c.a.ResponsesReceived())
		finish() // Replay of the consumed transaction.
		require.Equal(t, uint64(1), c.a.ResponsesReceived())
		c.expectSelections(c.b)
	})
	t.Run("confirmation advances without another callback", func(t *testing.T) {
		c := newControlledChecks(t)
		c.pending(c.b, Nomination(10))()
		finish := c.pending(c.a, Nomination(15))
		c.expectSelections(c.b)
		c.request(c.b, Nomination(20))
		finish()
		c.expectSelections(c.b)
	})
	t.Run("replacement keeps the latest choice on the pair", func(t *testing.T) {
		c := newControlledChecks(t)
		first := c.pending(c.b, Nomination(5))
		finishA := c.pending(c.a, Nomination(10))
		second := c.pending(c.b, Nomination(15))
		replacement, err := NewCandidateHost(&CandidateHostConfig{
			Network: "udp", Address: c.b.Remote.Address(), Port: c.b.Remote.Port(), Component: ComponentRTP,
		})
		require.NoError(t, err)
		c.agent.replaceRemoteInPairs(c.b.Remote, replacement)
		current := c.agent.findPair(c.b.Local, replacement)
		require.NotNil(t, current)
		require.Equal(t, c.b.id, current.id)
		finishA()
		first()
		second()
		c.expectSelections(c.a, current)
		require.Same(t, replacement, c.agent.getSelectedPair().Remote)
	})
	t.Run("new generation accepts zero and discards pending checks", func(t *testing.T) {
		c := newControlledChecks(t)
		c.pending(c.a, Nomination(5))()
		old := c.pending(c.b, Nomination(10))
		c.agent.startGatherGeneration(&gatherConfig{localUfrag: testLocalUfrag, localPwd: testLocalPwd})
		c.a = c.agent.addPair(c.a.Local, c.a.Remote)
		c.b = c.agent.addPair(c.b.Local, c.b.Remote)
		old()
		require.Nil(t, c.agent.getSelectedPair())
		c.pending(c.a, UseCandidate())()
		c.pending(c.b, Nomination(0))()
		c.expectSelections(c.a, c.a, c.b)
	})
}
