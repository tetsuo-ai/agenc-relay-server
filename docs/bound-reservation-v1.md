# Original bound reservation

An attached binding principal can retrieve the signed carrier limits its group actually consumed. The BIND transaction records the complete reservation object address and its reservation ID under the accepted conversation and binding identifiers. A later signed reservation for the same route has a distinct identity. The retained address owns the original envelope through the normal security-proof object accounting.

## Negotiation

The client capability is `agenc.ag/bound-reservation` with value `v1.<profile>`. The profile is unpadded base64url of SHA-256 over the ASCII bytes `agenc-chat bound reservation profile v1`, the raw 32-byte terminal-root profile hash, and SHA-256 of this document’s exact committed bytes, concatenated in that order. Both federation peers select FHELLO version 4 and this exact profile. The link includes the version-3 operations and requires successful companion negotiation.

After accepting the ordinary ARC-MLS capability and its prerequisites, the client opts in on its original connection with a single `CAP REQ :agenc.ag/bound-reservation`. Discovery sends the original target a private CAP NEW naming the exact value and a positive ACK naming the capability. Loss of the selected federation link withdraws the capability and invalidates that session. Version 1 through 3 links keep their existing grammar.

## Registered query

An attached device of a current binding principal that belongs to the route sends a labeled `EGROUP FETCH RESERVATION <conversation-id> <binding-id>`. Both identifiers are canonical, unpadded base64url encodings of 32 bytes. On the enhanced link opcode 46 carries those two fixed-width values in that order and has no payload. It uses the existing single request fragment, registered origin, bounded result and replay limits.

The coordinator checks the current route, binding, attached account, and its original BIND record. It returns the ordinary labeled snapshot object page containing exactly one complete, hash-checked RESERVATION object with no next cursor. A binding created without that record, including an older installation or a successor created through another operation, returns EMPTY OBJECTS. A wrong binding, unauthorized principal or retired connection cannot establish any carrier limits. This read does not renew the reservation or authorize another BIND.

The client checks the original label, batch, live BOUND, mailbox attachment, registered issuer and negotiated link. It authenticates the reservation signature under the independent bound sequencer and verifies the profile, network, route type, concrete instance or Direct nonce, route binding and credential against the signed accepted BOUND. Only the consumed grant’s object and fragment limits apply, intersected with the local and hard profile ceilings. Its original BIND expiry is historical.
