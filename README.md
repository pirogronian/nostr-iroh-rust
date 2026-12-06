
# Nostr Iroh Rust

Protocol and its implementation in Rust which helps to connect standard Nostr WebSocket-based relay and client interfaces with an Iroh bridge.

## Main Components

### Executables

There are two executables acting as Iroh bridge heads:

- `relay-proxy`, which listens on an Iroh endpoint on a relay side,
- `client-proxy`, which listens on a standard TCP port on a client side.

See `doc` folder for usage details.

### The library

The library contains various routines used by both `relay-proxy` and `client-proxy`, as well as a helper struct for build client with in-process proxy integration. The documentation is yet to be written.

### The protocol document

See [doc/protocol.djot](doc/protocol.djot)

## Requirements and building

- Rust (current stable toolchain + `cargo`)
- Libraries (main):
 - `tokio`
 - `tokio_websockets`
 - `iroh`
 - `sonic_rs`

Building production version:

```bash
cargo build --release
```

Binaries go to `./target/release`.
