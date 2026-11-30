# `webauthn-rp-proxy`

`webauthn-rp-proxy` is a stand-alone binary for using `webauthn-rs` via a JSON interface. This lets
you use `webauthn-rs` in a non-Rust project.

This provides a limited subset of `webauthn-rs`' features, and still requires your own JavaScript
(or native code) to perform WebAuthn ceremonies.

## Building

```sh
cargo build --release
```

The final binary will be in `../target/release/webauthn-rp-proxy`.

## Usage

`webauthn-rp-proxy` is intended to be called from another program **running on the server side**.
It reads JSON from standard input and writes the response to standard output.

`webauthn-rp-proxy` expects a request as JSON over `stdin`, and will prepare a response as JSON
over `stdout`.

### Responses

On success, the exit code will be `0`. The all successful response JSON objects will contain two
fields:

- `client`: (optional) information that is to be sent to the browser.
- `server`: information to be stored privately on the server side, and
  **must not be sent to a client**, else **security will be compromised**.

Storing `server` state securely is the respnosibility of your application.

On failure (or errors), the exit code will be non-zero, and it will return a JSON object with a
single `error` key:

```json
{"error": "example error message"}
```

The `--pretty-print` option will cause it to format the output a bit nicer.

### Common required request parameters

All "start" requests require the following parameters:

* `rp_id`: Relying party ID, eg: `example.com`
* `rp_origin`: The origin of the WebAuthn request, eg: `https://example.com`

## Subcommands

`webauthn-rp-proxy`'s first command line argument is a subcommand, for example:

```sh
webauthn-rp-proxy register-start
```

These are a server-side step in a WebAuthn ceremony:

- `register-start`: prepare a request to make a new credential (`navigator.credentials.create`)

- `register-finish`: validate the response from the authenticator, and finalise creating a
  credential

- `authenticate-start`: prepare a request to authenticate with a credential
  (`navigator.credentials.get`)

- `authenticate-finish`: validate the response from the authenticator

### register-start

#### Request

* All [common required request parameters](#common-required-request-parameters).
* `user_name`: Human-usable account identifier, eg: `alice@example.com`.
* `user_display_name`: Human-usable account display name, eg: `Alice Example`.
* `uuid`: Opaque user identifier as a UUID. This must not change even if other account details change.
* `exclude_credentials`: (optional) array of base64url encoded credential IDs for the user's
  existing credentials.

#### Successful response

* `client`: JSON object to send to `navigator.credentials.create()`.
* `server`: an opaque object to store securely on the server side for the lifetime of this
  registration ceremony.

### register-finish

#### Request

* All [common required request parameters](#common-required-request-parameters).
* `register_public_key_credential`: the `PublicKeyCredential` returned from the browser as a JSON object.
* `passkey_registration`: the `server` field from the [register-start](#register-start) response.

#### Successful response

* `server`: the created passkey, to be stored with the user's other passkeys:
  * 

### authenticator-start

#### Request

* All [common required request parameters](#common-required-request-parameters).
* `passkeys`: an array of passkeys for this user from [register-finish](#register-finish)
  response(s). There must be at least one.

#### Successful response

* `client`: JSON object to send to `navigator.credentials.get()`.
* `server`: an opaque object to store securely on the server side for the lifetime of this
  authentication ceremony.

### authenticate-finish

#### Request

* All [common required request parameters](#common-required-request-parameters).
* `passkey_authentication`: the `server` field from the [authenticate-start](#authenticator-start) response.
* `pubilc_key_credential`: the `PublicKeyCredential` returned from the browser as a JSON object.

#### Response

* `server`: the credential used to authenticate.

## Testing

Integration tests can be run with:

```sh
cargo test
```

WASI targets don't (yet) support spawning processes, so you need to run the integration test as a
native binary that spawns a WASI runtime to run `webauthn-rp-proxy`:

```sh
cargo build --target wasm32-wasip2 --release
WEBAUTHN_RP_PROXY="./tests/run_wasmtime.sh" cargo test -- --no-capture
```

You should see messages like this when successful:

```
Running webauthn-rp-proxy via: "./tests/run_wasmtime.sh"
```
