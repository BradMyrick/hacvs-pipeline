# Real `cast` output, captured once

`cast` 1.9.0 from Foundry 1.9.0, the version `docker/pins.env` pins, as the tools image
carries it. No stage was run to get these files. Every payload is synthetic and every
signature was made with Anvil's first public test key. No reviewer signed anything here.

## What `cast` does with EIP-712 typed data, and what it does not

- **It signs with `cast wallet sign --data --from-file <payload>`.** The payload is the
  positional argument. The signature is `0x` and 130 hex characters (65 bytes), and the
  same payload and key give the same signature every time.
- **It verifies with `cast wallet verify --data --from-file <payload> --address <addr>
  <sig>`.** On success it prints `Validation succeeded. Address <addr> signed this
  message.` and exits 0. The address is printed in checksummed capitals whatever case it
  was given in (`verify-lowercase-address.txt`).
- **Every way it can fail, fails.** A wrong address, a changed message, another domain,
  another chain id and the other recovery id each exit 1 with `Validation failed.
  Address ... did not sign this message.` A payload with no `primaryType`, a `bytes32`
  that is not 32 bytes, a file that is not JSON and a missing file exit 1 with the
  reason. A signature that is not 65 bytes of hex exits 2 before anything is read.
- **A message field the type does not declare changes nothing.** In `verify-unknown-field`
  the payload's message carries an extra field, and the signature made without it still
  verifies (`verify-unknown-field.txt`). So nothing may be concluded from a payload file
  that was stored beside a signature. A gate rebuilds the typed data from the engagement's
  own digests and requires the stored payload to equal it.
- **The type's name may be long.** `HacvspRatification` is read as it stands, and a
  `uint64` field and a pretty-printed payload are taken.
- **`--account` names a keystore file under `~/.foundry/keystores`, and needs a name**
  (`sign-account-without-name.txt`). It does not take a raw key: given one, cast looks for
  a keystore of that name. The keystore password is asked on the terminal, or read from
  `--password-file`. With no terminal and no password, cast fails
  (`sign-keystore-promptless.txt`); with `ETH_PASSWORD` set it looks for a password file
  of that name (`sign-keystore.err`).
- **`cast wallet sign --private-key <key>` needs no device.** Only the tests use it, with
  Anvil's public test keys. `hacvsp sign` does not offer it.
- `--from-file` without `--data`, and a missing payload argument, are usage errors (exit 2).
- An empty `--private-key` value, a payload file that does not exist and a wallet of a name that
  has no keystore each exit 1 with the reason (`Failed to decode private key`,
  `failed to read from ...`, `Keystore file ... does not exist`).

## Files

| File | What was run | Exit |
|---|---|---|
| `version.txt` | `cast --version` | 0 |
| `sign-help.txt`, `verify-help.txt` | `cast wallet sign --help`, `cast wallet verify --help` | 0 |
| `payload.json` | the typed data every case below reads: one `HacsvpRatification` | |
| `signature.txt` | `cast wallet sign --data --from-file payload.json --private-key <Anvil key 0>` | 0 |
| `verify-ok.txt` | `cast wallet verify` with that signature and Anvil key 0's address | 0 |
| `verify-lowercase-address.txt` | the same, the address in lower case | 0 |
| `verify-unknown-field.txt` | a payload whose message has a field the type does not declare | 0 |
| `verify-wrong-address.err` | another Anvil address | 1 |
| `verify-tampered.err` | the message's `engagement` changed after signing | 1 |
| `verify-other-domain.err` | domain version `2` | 1 |
| `verify-other-chain.err` | chain id `5` | 1 |
| `verify-other-recovery-id.err` | the signature's last two characters changed from `1c` to `1b` | 1 |
| `verify-no-primary.err` | no `primaryType` | 1 |
| `verify-short-bytes32.err` | `commit` given as `0xcccc` | 1 |
| `verify-not-json.err` | a file that is not JSON | 1 |
| `verify-missing-file.err` | a file that does not exist | 1 |
| `verify-not-hex.err`, `verify-short-signature.err` | a signature that is not hex, and one cut short | 2 |
| `sign-missing-file.err` | signing a file that does not exist | 1 |
| `sign-no-data.err` | `--from-file` without `--data` | 2 |
| `sign-account-without-name.txt` | `--account` with no name | 2 |
| `sign-unknown-account.txt` | `--account nobody` | 1 |
| `sign-keystore.err` | `--account anvil0` with `ETH_PASSWORD` set | 1 |
| `sign-keystore-promptless.txt` | `--account anvil0`, no password, no terminal | 1 |
| `sign-wrong-password.txt` | `--account anvil0` with `ETH_PASSWORD=wrong` | 1 |
| `keystore/import.txt` | `cast wallet import anvil0 --private-key <Anvil key 0> --unsafe-password ...` | 0 |
| `keystore/list.txt` | `cast wallet list` | 0 |
| `keystore/sign-account-password-file.txt` | `cast wallet sign --data --from-file payload.json --account anvil0 --password-file <file>` | 0 |

Each file is cast's stdout (`.txt`) or stderr (`.err`), byte for byte. The four signing cases whose text sits in a `.txt` file although it is an error
(`sign-account-without-name`, `sign-keystore-promptless`, `sign-unknown-account`,
`sign-wrong-password`) were captured with stderr joined to stdout, and hold nothing else.
