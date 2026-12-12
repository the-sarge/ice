# ICE

ICE finds possible network paths between peers, checks which paths work and selects a candidate pair to carry traffic.

## Language

### Gathering and connectivity

**Gathering pass**

One attempt to discover local candidates. Several passes can add candidates to the same ICE generation.

**ICE generation**

The period of connectivity negotiation associated with one set of ICE credentials. In this project, a later gathering pass that changes either local credential starts a new generation.

**Initial checking timeout**

The time allowed for connectivity checks to establish an initial connection within an ICE generation. It is distinct from the time allowed to discover candidates or to recover a disconnected path.

**Candidate network type**

The combination of transport protocol and IP family of a candidate, such as UDP over IPv4 or TCP over IPv6. The transport used to reach a TURN server is a separate choice.

### Paths and selection

**Host candidate**

A candidate derived from an address on a local network interface. Its advertised address and port can differ from the listener that carries its traffic.

**Candidate pair**

One local candidate and one remote candidate considered together as a possible path between peers.

**Valid pair**

A candidate pair that has satisfied the connectivity requirements for the agent’s role and mode.

**Nomination**

The controlling agent’s choice of a candidate pair for traffic. A nomination can arrive before the controlled agent has established that the pair is valid.

**Renomination**

A later choice of candidate pair during the same ICE generation. With numbered nominations, a larger value identifies a newer choice regardless of delivery order.

**Selected pair**

The pair currently chosen to carry traffic. Another pair can pass a connectivity check without becoming the selected pair.

### Shared sockets

**Username fragment (ufrag)**

The part of an ICE credential that identifies one peer in connectivity checks. A local fragment can be reused when the local password changes.

**UDP mux (UDP multiplexer)**

A way for several ICE connections to share a UDP socket. A new peer’s connectivity check identifies its destination by the local username fragment.

**UDP mux registration**

The association between a local username fragment, an IP family and a logical connection on a shared UDP socket. Several handles can refer to the same registration.

**TCP mux (TCP multiplexer)**

A shared TCP listener that directs an incoming connection to the ICE exchange identified by the first connectivity check. An incoming connection can arrive before the local agent claims it.
