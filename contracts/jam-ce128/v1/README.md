# JAMNP-S CE128 v1 vectors

These vectors describe the narrow raw-response contract used by the JAM
Explorer native client. They are language-neutral fixtures, not a claim that a
response is finalized or that its block body has been authenticated.

`ce128-v1.json` stores bytes as lowercase hexadecimal so the vectors remain
readable in source control. A conforming requester sends the `request_wire_hex`
bytes on a fresh bidirectional QUIC stream, cleanly finishes its transmit half,
and receives precisely one framed response before a clean peer FIN.

The native client returns only the deframed `response_payload_hex` bytes. A
collector must extract an original header prefix from that payload and compare
its BLAKE2b-256 digest against a separately trusted expected header hash.

The vectors cover raw message framing only. Full block/header fixtures remain
owned by the upstream Smoldot snapshot and any future versioned JAM codec
contract.
