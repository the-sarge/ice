// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func hostCandidate() *CandidateHost {
	return &CandidateHost{candidateType: CandidateTypeHost, component: ComponentRTP}
}

func prflxCandidate() *CandidatePeerReflexive {
	return &CandidatePeerReflexive{candidateType: CandidateTypePeerReflexive, component: ComponentRTP}
}

func srflxCandidate() *CandidateServerReflexive {
	return &CandidateServerReflexive{candidateType: CandidateTypeServerReflexive, component: ComponentRTP}
}

func relayCandidate() *CandidateRelay {
	return &CandidateRelay{candidateType: CandidateTypeRelay, component: ComponentRTP, relayLocalPreference: relayProtocolPreference(udp)}
}

func TestCandidatePairPriority(t *testing.T) {
	for _, test := range []struct {
		Pair         *CandidatePair
		WantPriority uint64
	}{
		{Pair: newCandidatePair(hostCandidate(), hostCandidate(), false), WantPriority: 9151067050536279807},
		{Pair: newCandidatePair(hostCandidate(), hostCandidate(), true), WantPriority: 9151067050536279807},
		{Pair: newCandidatePair(hostCandidate(), prflxCandidate(), true), WantPriority: 7998145546197868288},
		{Pair: newCandidatePair(hostCandidate(), prflxCandidate(), false), WantPriority: 7998145546197868287},
		{Pair: newCandidatePair(hostCandidate(), srflxCandidate(), true), WantPriority: 7277569605986361088},
		{Pair: newCandidatePair(hostCandidate(), srflxCandidate(), false), WantPriority: 7277569605986361087},
		{Pair: newCandidatePair(hostCandidate(), relayCandidate(), true), WantPriority: 35781406860713728},
		{Pair: newCandidatePair(hostCandidate(), relayCandidate(), false), WantPriority: 35781406860713727},
	} {
		require.Equal(t, test.Pair.priority(), test.WantPriority)
	}
}

func TestCandidatePairEquality(t *testing.T) {
	pairA := newCandidatePair(hostCandidate(), srflxCandidate(), true)
	pairB := newCandidatePair(hostCandidate(), srflxCandidate(), false)

	require.True(t, pairA.equal(pairB))
}

func TestNilCandidatePairString(t *testing.T) {
	var nilCandidatePair *CandidatePair
	require.Empty(t, nilCandidatePair.String())
}

func TestCandidatePairState_String(t *testing.T) {
	tests := []struct {
		name string
		in   CandidatePairState
		want string
	}{
		{"waiting", CandidatePairStateWaiting, "waiting"},
		{"in-progress", CandidatePairStateInProgress, "in-progress"},
		{"failed", CandidatePairStateFailed, "failed"},
		{"succeeded", CandidatePairStateSucceeded, "succeeded"},
		{"unknown", CandidatePairState(255), "Unknown candidate pair state"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.in.String())
		})
	}
}

func TestCandidatePairEqual_NilCases(t *testing.T) {
	// both nil -> true
	var a *CandidatePair
	var b *CandidatePair
	require.True(t, a.equal(b), "both nil pairs should be equal")

	// left non-nil, right nil -> false
	a = newCandidatePair(hostCandidate(), srflxCandidate(), true)
	require.False(t, a.equal(nil), "non-nil vs nil should be false")

	// left nil, right non-nil -> false
	require.False(t, (*CandidatePair)(nil).equal(a), "nil vs non-nil should be false")
}

func TestCandidatePair_TimeGetters_DefaultZero(t *testing.T) {
	p := newCandidatePair(hostCandidate(), srflxCandidate(), true)

	require.True(t, p.FirstRequestSentAt().IsZero(), "FirstRequestSentAt should be zero by default")
	require.True(t, p.LastRequestSentAt().IsZero(), "LastRequestSentAt should be zero by default")
	require.True(t, p.FirstResponseReceivedAt().IsZero(), "FirstResponseReceivedAt should be zero by default")
	require.True(t, p.LastResponseReceivedAt().IsZero(), "LastResponseReceivedAt should be zero by default")
	require.True(t, p.FirstRequestReceivedAt().IsZero(), "FirstRequestReceivedAt should be zero by default")
	require.True(t, p.LastRequestReceivedAt().IsZero(), "LastRequestReceivedAt should be zero by default")
}

func TestCandidatePair_ID(t *testing.T) {
	pair := newCandidatePair(hostCandidate(), srflxCandidate(), true)

	// Default ID should be 0
	require.Equal(t, uint64(0), pair.ID())

	// Set ID
	pair.id = 42
	require.Equal(t, uint64(42), pair.ID())
}

func TestCandidatePairPacketTimestamps(t *testing.T) {
	pair := newCandidatePair(hostCandidate(), hostCandidate(), false)

	require.Zero(t, pair.LastPacketSentAt())
	require.Zero(t, pair.LastPacketReceivedAt())

	now := time.Now()
	pair.UpdatePacketSent(1)
	pair.UpdatePacketReceived(1)

	require.WithinDuration(t, now, pair.LastPacketSentAt(), 10*time.Millisecond)
	require.WithinDuration(t, now, pair.LastPacketReceivedAt(), 10*time.Millisecond)
}

func TestCandidatePairTrafficZeroAndFreshIsolation(t *testing.T) {
	var zeroA, zeroB CandidatePair

	require.Zero(t, zeroA.PacketsSent())
	require.Zero(t, zeroA.PacketsReceived())
	require.Zero(t, zeroA.BytesSent())
	require.Zero(t, zeroA.BytesReceived())
	require.True(t, zeroA.LastPacketSentAt().IsZero())
	require.True(t, zeroA.LastPacketReceivedAt().IsZero())

	// Nonpositive updates remain no-ops on zero values.
	zeroA.UpdatePacketSent(0)
	zeroA.UpdatePacketSent(-5)
	zeroA.UpdatePacketReceived(0)
	zeroA.UpdatePacketReceived(-3)
	require.Zero(t, zeroA.PacketsSent())
	require.Zero(t, zeroA.PacketsReceived())
	require.Zero(t, zeroA.BytesSent())
	require.Zero(t, zeroA.BytesReceived())
	require.True(t, zeroA.LastPacketSentAt().IsZero())
	require.True(t, zeroA.LastPacketReceivedAt().IsZero())

	zeroA.UpdatePacketSent(4)
	zeroA.UpdatePacketReceived(9)
	require.Equal(t, uint64(1), zeroA.PacketsSent())
	require.Equal(t, uint64(4), zeroA.BytesSent())
	require.Equal(t, uint64(1), zeroA.PacketsReceived())
	require.Equal(t, uint64(9), zeroA.BytesReceived())
	require.False(t, zeroA.LastPacketSentAt().IsZero())
	require.False(t, zeroA.LastPacketReceivedAt().IsZero())

	// Distinct zero-value pairs stay independent.
	require.Zero(t, zeroB.PacketsSent())
	require.Zero(t, zeroB.PacketsReceived())
	require.Zero(t, zeroB.BytesSent())
	require.Zero(t, zeroB.BytesReceived())
	require.True(t, zeroB.LastPacketSentAt().IsZero())
	require.True(t, zeroB.LastPacketReceivedAt().IsZero())

	// Distinct fresh live pairs start independent traffic histories.
	freshA := newCandidatePair(hostCandidate(), hostCandidate(), true)
	freshB := newCandidatePair(hostCandidate(), hostCandidate(), true)
	freshA.UpdatePacketSent(12)
	freshA.UpdatePacketReceived(15)
	freshB.UpdatePacketSent(0)
	freshB.UpdatePacketReceived(-1)

	require.Equal(t, uint64(1), freshA.PacketsSent())
	require.Equal(t, uint64(12), freshA.BytesSent())
	require.Equal(t, uint64(1), freshA.PacketsReceived())
	require.Equal(t, uint64(15), freshA.BytesReceived())

	require.Zero(t, freshB.PacketsSent())
	require.Zero(t, freshB.BytesSent())
	require.Zero(t, freshB.PacketsReceived())
	require.Zero(t, freshB.BytesReceived())
	require.True(t, freshB.LastPacketSentAt().IsZero())
	require.True(t, freshB.LastPacketReceivedAt().IsZero())
}

func TestCandidatePairTrafficRetainsNewestTimestampAcrossReplacement(t *testing.T) {
	oldPair := newCandidatePair(hostCandidate(), prflxCandidate(), true)
	newPair := replacePairRemote(oldPair, hostCandidate())

	base := time.Now()
	older := getMonoNanos(base.Add(time.Second))
	newer := getMonoNanos(base.Add(2 * time.Second))
	newest := getMonoNanos(base.Add(3 * time.Second))

	// Send direction: newer update commits on published view before delayed older update on old view.
	newPair.trafficStats().recordPacketSentAt(5, newer)
	oldPair.trafficStats().recordPacketSentAt(3, older)
	require.Equal(t, uint64(2), newPair.PacketsSent())
	require.Equal(t, uint64(8), newPair.BytesSent())
	require.True(t, newPair.LastPacketSentAt().Equal(getMonoTime(newer)))
	require.True(t, oldPair.LastPacketSentAt().Equal(getMonoTime(newer)))

	// A strictly newer sample still advances the timestamp; nonpositive writes stay no-ops.
	oldPair.trafficStats().recordPacketSentAt(2, newest)
	newPair.trafficStats().recordPacketSentAt(0, newest+int64(time.Second))
	require.Equal(t, uint64(3), newPair.PacketsSent())
	require.Equal(t, uint64(10), newPair.BytesSent())
	require.True(t, newPair.LastPacketSentAt().Equal(getMonoTime(newest)))

	// Receive direction: newer update commits on published view before delayed older update on old view.
	newPair.trafficStats().recordPacketReceivedAt(7, newer)
	oldPair.trafficStats().recordPacketReceivedAt(4, older)
	require.Equal(t, uint64(2), newPair.PacketsReceived())
	require.Equal(t, uint64(11), newPair.BytesReceived())
	require.True(t, newPair.LastPacketReceivedAt().Equal(getMonoTime(newer)))
	require.True(t, oldPair.LastPacketReceivedAt().Equal(getMonoTime(newer)))

	// A strictly newer sample still advances the timestamp; nonpositive reads stay no-ops.
	oldPair.trafficStats().recordPacketReceivedAt(6, newest)
	newPair.trafficStats().recordPacketReceivedAt(-1, newest+int64(time.Second))
	require.Equal(t, uint64(3), newPair.PacketsReceived())
	require.Equal(t, uint64(17), newPair.BytesReceived())
	require.True(t, newPair.LastPacketReceivedAt().Equal(getMonoTime(newest)))
}
