
# Relay proxy CLI executable

The `relay-proxy` CLI executable exposes a standard WebSocket Nostr relay through an Iroh endpoint with the Nostr-Iroh protocol (described in [protocol.md](protocol.md)).

Most of the configuration parameters can be set in the config file. The config file may be provided on the command line via `-c <path>`. Otherwise it will be searched in the standard system and user directories. Standard config directories may vary between platforms, but on most GNU-based systems it will be `/etc/nostrirohrelayproxy` for the system directory and `$XDG_CONFIG_HOME/nostrirohrelayproxy` for the user directory. The default config file name is `config.toml`. Options in the user's config file replace options set in a system-wide config file.

## Config file options

- `max_connections: <uint>` - Maximum concurrent connections. `0` means no limit.

- `max_streams: <uint>` - Maximum number of streams per connection. `0` means no limit.

- `relay_addr: "<string>"` - A URL address of the Nostr relay.

- `[endpoint]` - Section with Iroh endpoint options. See [iroh_endpoint.md](iroh_endpoint.md).

- `[tls]` - Section with TLS client configuration:

    - `mozilla_roots: <boolean>` - Whether to include root TLS certificates from Mozilla. Default: true.

    - `[tls.allowed]` - Files with additional allowed certificates.

    - `[tls.forbidden]` - Files with forbidden certificates. Certificates defined in them will be subtracted from allowed and root certificates.

    - `[tls.crls]` - Files with CRL revoked certificates.

    Above sections: `[tls.allowed]`, `[tls.forbidden]` and `[tls.crls]` may contain only two options: `der_files: [<file list>]` and `pem_files: [<file list>]`, containing lists of files with DER and PEM format accordingly.

- `print_iroh_messages: <boolean>` - Whether to print messages incoming from Iroh endpoint directly to stdout. For debugging only.

- `print_websocket_messages: <boolean>` - Whether to print messages incoming from WebSocket directly to stdout. For debugging only.
