
# Iroh endpoint configuration

Both executables, `relay-proxy` and `client-proxy` create an Iroh endpoint. The endpoint may work on defaults, but an external configuration is possible through appropriate section in a config file. Avaliable options of this section are:

* `preset: "<string>"` - available values: `Empty`, `Minimal`, `N0` (default), `N0DisableRelay`.

* `relay_mode: <string>` - available values: `Disabled` (default with presets `Empty` and `N0DisableRelay`), `Default`, `Staging`, `Custom` (requires `relays` to be non-empty).

* `relays: [<list of strings>]` - used if `relay_mode` is set to `Custom`. Each list item is a Iroh relay's URL address.

* `secret_key_file: "<string>"` - path to a file storing an endpoint's secret key. If file doesn't exist, executable will generate a new secret key. If file doesnt'exist but its path is set, it will be created and new secret key will be written to it.
