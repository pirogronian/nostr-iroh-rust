
# Client proxy CLI executable

The `client-proxy` CLI executable bridges a Nostr-Iroh relay interface (described in [protocol.md](protocol.md)) to standard WebSocket-based Nostr clients.

Most of the configuration parameters can be set in the config file. The config file may be provided on the command line via `-c <path>`. Otherwise it will be searched in the standard system and user directories. Standard config directories may vary between platforms, but on most GNU-based systems it will be `/etc/nostrirohclientproxy` for the system directory and `$XDG_CONFIG_HOME/nostrirohclientproxy` for the user directory. The default config file name is `config.toml`. Options in the user's config file replace options set in a system-wide config file.

## Config file options

- `max_connections: <uint>` - Maximum concurrent connections. `0` means no limit.

- `max_streams: <uint>` - Maximum number of streams per connection. `0` means no limit.

- `bind_addr: "<string>"` - A socket address of the TCP listener, in a `<IP>:<port>` format.

- `remote_id: "<string>"` - Remote target Iroh endpoint ID in hex format.

- `[endpoint]` - Section with Iroh endpoint options. See [iroh_endpoint.md](protocol.md).

- `[tls]` - Section with TLS server configuration:

    - `enabled: <boolean>` - Whether to use TLS on accepted connections. Default: `false`.

    - `chain_files: [<list of strings>]` - List of files in DER or PEM format, constituting the certificate chain.

    - `secret_key_file: "<string>"` - Path to the secret key's file in DER or PEM format.

- `print_iroh_messages: <boolean>` - Whether to print messages incoming from Iroh endpoint directly to stdout. For debugging only.

- `print_websocket_messages: <boolean>` - Whether to print messages incoming from WebSocket directly to stdout. For debugging only.
