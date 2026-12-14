# 92. Rotating seal keys: forward secrecy of the inner seal against the node key

## 1. The gap

An exit's seal keys (X25519 for the `/v1` suite, X-Wing for `/v2`) derive by
HKDF from its node identity seed and a generation number
(`warrenguard-multihop-server` `seal_keys.rs`, warren-core doc 119 section 11).
HPKE runs in base mode. Whoever records sealed frames at an entry relay and
later obtains the seed opens every one of them: every generation derives from
the seed, so the generation rotation of doc 119 moves the key without moving
the secret it comes from. The seed is baked into the node's image and held
on the operator machines, so it outlives every session it protects.

## 2. The rule

An exit seals with keys it draws at random, keeps in memory and on the RAM
overlay only, and erases at a fixed deadline. The node key certifies each such
key set with one short signature, so a client can verify the key it seals to
without the offline operational signer, and the API that relays the
certificate cannot substitute a key of its own. After the erasure, nothing on
the node, in its image or on any operator machine opens a frame sealed to the
erased keys.

## 3. The statement

```text
SealRotationStatement {
    node_id:    [u8; 16],      // the exit id the directory names
    seal_keys:  Vec<TypedKey>, // same encoding as NodeDescriptorV3::seal_keys, strongest first
    not_before: u64,           // unix seconds
    not_after:  u64,           // unix seconds, not_after - not_before <= 2 * PERIOD
}
payload   = WARREN_PKI_NODE_SEAL_ROTATION_V1 || postcard(statement fields)
signature = the node key's frozen-format signature over payload
```

`WARREN_PKI_NODE_SEAL_ROTATION_V1` (`warren/multihop/v1/node-signs-seal-rotation`) is a new context string, so no other signed
message of the node can be replayed as a statement. The statement carries no
endpoint, no address and no wallet material. Its golden vector lives in
`warren-vectors` (`seal_rotation_v1.json`): the payload bytes, a signature
under a fixed seed, and refusals (another context, a window wider than two
periods, a key of the wrong length, a node id the directory does not name).

`PERIOD` is 24 hours. An exit draws a new set every `PERIOD`, certifies it for
`2 * PERIOD`, and holds the previous set until that set's `not_after`. A
client always finds a set it may seal to that the exit still opens.

## 4. The exit

- At start it reads `/var/lib/warren/seal-rotation.key` (owner `warren`, 0600,
  on the tmpfs overlay, like `quic-restart.key`): the current and the previous
  set with their deadlines. A process restart keeps them; a reboot draws new
  ones. A set past its `not_after` is erased from the file and from memory
  (`Zeroizing`) before anything else.
- It opens a setup with the ring of doc 119 extended: the current rotating
  set, the previous rotating set while live, then the seed-derived generation
  keys while the deployer still accepts them. The wire carries no key id, as
  today: the order of trial is the order above, and the creation budget is
  spent once per frame.
- It hands the current statement to its control plane (the deployer posts it
  with the heartbeat). The engine exposes the statement and the ring; it does
  not know about any API.
- A knob refuses the seed-derived keys once every client in service seals to
  the rotating ones (`WARREN_EXIT_SEAL_ROTATION_ONLY`, off by default). With it
  on, the seed opens nothing that crosses the node.

## 5. The client

- The client verifies a statement against the node's identity key as the
  signed multi-hop directory vouches for it (`NodeDescriptorV3::identity_keys`),
  checks `node_id`, the window against its clock (a small skew allowance) and
  the key lengths, and then seals to the statement's strongest suite that
  meets its seal floor, in place of the directory's seal keys.
- No valid statement: it seals to the directory's keys, as today. A client
  floor (`require_seal_rotation`) refuses that fallback once the fleet serves
  statements; the floor is raised the way doc 34's capability floors are.
- A statement never weakens a dial: the suite chosen from it must reach the
  same seal floor the directory's keys would have had to reach.

## 6. Transport, outside the engine

The deployer carries the statement from the exit to the client. In Warren: the
exit posts it with its heartbeat, warren-api keeps the latest per node and
serves it in the signed `/v3/exits` relay list (`nodes[].seal_rotation`, hex of
the signed statement). The API's envelope adds freshness; the node signature
is what the client trusts.

## 7. Order of the campaign

1. Engine: the statement type, its signer and verifier, the vector; the
   exit's rotating ring with the tmpfs file; the client selection.
2. Contract: `nodes[].seal_rotation` in `RelayListV3`, carried to the client
   model.
3. warren-api: accept the statement in the heartbeat, serve it.
4. warren-exit: draw, persist, rotate, post.
5. Clients (Rust SDK, app on three platforms, TypeScript and Dart SDKs): seal
   to the statement's keys.
6. Releases, then `WARREN_EXIT_SEAL_ROTATION_ONLY` per node, then the client
   floor.
