// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"context"
	"time"
)

// GetCandidatePairsStats returns a list of candidate pair stats.
func (a *Agent) GetCandidatePairsStats() []CandidatePairStats {
	var res []CandidatePairStats
	err := a.loop.Run(a.loop, func(_ context.Context) {
		result := make([]CandidatePairStats, 0, len(a.checklist))
		for _, cp := range a.checklist {
			result = append(result, candidatePairStats(cp))
		}
		res = result
	})
	if err != nil {
		a.log.Errorf("Failed to get candidate pairs stats: %v", err)

		return []CandidatePairStats{}
	}

	return res
}

// GetSelectedCandidatePairStats returns a candidate pair stats for selected candidate pair.
// Returns false if there is no selected pair.
func (a *Agent) GetSelectedCandidatePairStats() (CandidatePairStats, bool) {
	isAvailable := false
	var res CandidatePairStats
	err := a.loop.Run(a.loop, func(_ context.Context) {
		sp := a.getSelectedPair()
		if sp == nil {
			return
		}

		isAvailable = true
		res = candidatePairStats(sp)
	})
	if err != nil {
		a.log.Errorf("Failed to get selected candidate pair stats: %v", err)

		return CandidatePairStats{}, false
	}

	return res, isAvailable
}

// candidatePairStats reads the pair on the Agent loop.
func candidatePairStats(cp *CandidatePair) CandidatePairStats {
	return CandidatePairStats{
		Timestamp:                     time.Now(),
		LocalCandidateID:              cp.Local.ID(),
		RemoteCandidateID:             cp.Remote.ID(),
		State:                         cp.state,
		Nominated:                     cp.nominated,
		PacketsSent:                   cp.PacketsSent(),
		PacketsReceived:               cp.PacketsReceived(),
		BytesSent:                     cp.BytesSent(),
		BytesReceived:                 cp.BytesReceived(),
		LastPacketSentTimestamp:       cp.LastPacketSentAt(),
		LastPacketReceivedTimestamp:   cp.LastPacketReceivedAt(),
		FirstRequestTimestamp:         cp.FirstRequestSentAt(),
		LastRequestTimestamp:          cp.LastRequestSentAt(),
		FirstResponseTimestamp:        cp.FirstResponseReceivedAt(),
		LastResponseTimestamp:         cp.LastResponseReceivedAt(),
		FirstRequestReceivedTimestamp: cp.FirstRequestReceivedAt(),
		LastRequestReceivedTimestamp:  cp.LastRequestReceivedAt(),
		TotalRoundTripTime:            cp.TotalRoundTripTime(),
		CurrentRoundTripTime:          cp.CurrentRoundTripTime(),
		RequestsReceived:              cp.RequestsReceived(),
		RequestsSent:                  cp.RequestsSent(),
		ResponsesReceived:             cp.ResponsesReceived(),
		ResponsesSent:                 cp.ResponsesSent(),
	}
}

// GetLocalCandidatesStats returns a list of local candidates stats.
func (a *Agent) GetLocalCandidatesStats() []CandidateStats {
	return a.getCandidatesStats(true)
}

// GetRemoteCandidatesStats returns a list of remote candidates stats.
func (a *Agent) GetRemoteCandidatesStats() []CandidateStats {
	return a.getCandidatesStats(false)
}

// getCandidatesStats returns a list of candidates stats.
func (a *Agent) getCandidatesStats(isLocal bool) []CandidateStats {
	var res []CandidateStats
	err := a.loop.Run(a.loop, func(_ context.Context) {
		var candidateMap map[NetworkType][]Candidate
		if isLocal {
			candidateMap = a.localCandidates
		} else {
			candidateMap = a.remoteCandidates
		}

		result := make([]CandidateStats, 0, len(candidateMap))
		for networkType, candidate := range candidateMap {
			for _, cand := range candidate {
				relayProtocol := ""

				if isLocal && cand.Type() == CandidateTypeRelay {
					if cRelay, ok := cand.(*CandidateRelay); ok {
						relayProtocol = cRelay.RelayProtocol()
					}
				}

				stat := CandidateStats{
					Timestamp:     time.Now(),
					ID:            cand.ID(),
					NetworkType:   networkType,
					IP:            cand.Address(),
					Port:          cand.Port(),
					CandidateType: cand.Type(),
					Priority:      cand.Priority(),
					// URL string
					RelayProtocol: relayProtocol,
				}
				result = append(result, stat)
			}
		}
		res = result
	})
	if err != nil {
		a.log.Errorf("Failed to get candidate pair stats: %v", err)

		return []CandidateStats{}
	}

	return res
}
