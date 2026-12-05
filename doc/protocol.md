
# Nostr - Iroh communication protocol

## Overview 

This protocol is intended to make it easy to make Iroh bridge between standard websocket-based client and/or relay.

## Messages framing

The message in this proposed Nostr-Iroh protocol is the standard websocket-based Nostr protocol message (UTF-8 JSON text, as defined in NIP-01), prefixed by 4-bytes big-endian (network byte order) unsigned integer specifying the length of the paylad in bytes.

## Stream and sessions

Connection is initiated by the client. Once connection is estabilished, the client MAY open multliple Iroh bidirectional streams. Over each client-opened bidirectional stream, the client MUST transmit messages to a single logical context or session (such as subscription lifecycle, Negentropy reconciliation or event publishing). The relay MUST send responses corresponding to messages on that stream back over the same stream.

By the closure of a stream by a side, we understand sending a frame with the FIN flag set. In typical Iroh implementations it is usually implemented by the `finish()` method call on the _send-stream_ object.

The Relay MAY open at most one bidirectional stream to the client to transmit `NOTICE` or `AUTH` messages. The client MUST send responses to an `AUTH` over the same relay-opened stream. The stream MAY be closed by the relay if it doesn't await for an reply from the client and re-opened again if necessary. The client SHOULD not close the stream by itself, but SHOULD close it in the response to the relay's closure.

### Closing a subscription

* The client MAY close the subscription stream at any time, which is equivalent to sending the `CLOSE` message. The relay MAY also close the stream immediately, or send the `CLOSED` message first.
* If the relay wants to close the subscription by itself, it SHOULD send the `CLOSED` message before closing the stream. The client then SHOULD also close its side of the stream.

### Closing an event publishing stream

After publishing an event (i.e. sending an `EVENT` message), the client MAY close the stream from its side and SHOULD close the stream if the relay sends `OK` message or if the relay closes the stream.

If the event was successfully published, the relay MAY send an `OK` message or close the stream immediately. If the event wasn't published, the relay SHOULD send the `OK` message and then close the stream.

### Closing a Negentropy reconciliation

The client MAY close its side of the stream or send a `NEG-CLOSE` message first. The relay SHOULD close its side of the stream immediately after receiving a `NEG-CLOSE` from the client or when the client closes its stream side.
