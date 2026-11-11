# RLN - RGB Lightning Node

RGB-enabled LN node daemon ported from [rgb-lightning-sample], which is based
on [ldk-sample].

The node enables the possibility to create payment channels containing assets
issued using the RGB protocol, as well as routing RGB asset denominated
payments across multiple channels, given that they all possess the necessary
liquidity. In this way, RGB assets can be transferred with the same user
experience and security assumptions of regular Bitcoin Lightning Network
payments. This is achieved by adding to each lightning commitment transaction a
dedicated extra output containing the anchor to the RGB state transition.

More context on how RGB works on the Lightning Network can be found
[here](https://docs.rgb.info/lightning-network-compatibility).

The RGB functionality for now can be tested only in regtest or testnet
environments, but an advanced user may be able to apply changes in order to use
it also on other networks.
Please be careful, this software is early alpha, we do not take any
responsibility for loss of funds or any other issue you may encounter.

Also note that [rust-lightning] has been changed in order to support RGB
channels,
[here](https://github.com/RGB-Tools/rust-lightning/compare/v0.2.2...rgb)
a comparison with `v0.2.2`, the version we applied the changes to.

## Install

Clone the project, including (shallow) submodules:
```sh
git clone https://github.com/RGB-Tools/rgb-lightning-node --recurse-submodules --shallow-submodules
```

Then, from the project root, install the `rgb-lightning-node` binary by
running:
```sh
cargo install --locked --path .
```

The docker image can be built with:
```sh
docker build -t rgb-lightning-node .
```

### Indexer support

Support for the indexer protocols is behind cargo features, `bitcoind`,
`electrum` and `esplora` (all enabled by default). At least one of them needs to
be enabled; the `transaction-sync` backend additionally requires `electrum` or
`esplora`, since LDK cannot sync against bitcoind in that mode.

The RGB wallet can use a bitcoind node (with `-txindex` enabled) directly as its
indexer: provide the RPC username and password via `bitcoind_auth` when
unlocking. Cookie file authentication isn't supported: configure the RPC
credentials with `-rpcauth` (or `-rpcuser`/`-rpcpassword`). This is independent
from the LDK [sync mode](#sync-modes), which is selected via `ldk_chain_sync`.

To support electrum indexers only:
```sh
cargo install --locked --path . --no-default-features --features electrum,block-sync,transaction-sync
```

To support esplora indexers only:
```sh
cargo install --locked --path . --no-default-features --features esplora,block-sync,transaction-sync
```

To support a bitcoind indexer only (`block-sync` is then the only available
chain sync backend):
```sh
cargo install --locked --path . --no-default-features --features bitcoind,block-sync
```

### Chain sync support

Support for the chain sync backends is behind cargo features, `block-sync` and
`transaction-sync` (both enabled by default). At least one of them needs to be
enabled. See [Sync modes](#sync-modes) for what each backend does.

To support the block-sync backend only:
```sh
cargo install --locked --path . --no-default-features --features block-sync,bitcoind,electrum,esplora
```

To support the transaction-sync backend only:
```sh
cargo install --locked --path . --no-default-features --features transaction-sync,bitcoind,electrum,esplora
```

## Run

In order to operate, the node will need:
- a bitcoind node (only for the `BlockSync` [sync mode](#sync-modes) or when
  used as the RGB wallet indexer)
- an indexer instance (electrum or esplora), unless the RGB wallet uses
  bitcoind as its indexer and LDK runs in `BlockSync` mode

Once services are running, daemons can be started.
Each daemon needs to be started in a separate shell with `rgb-lightning-node`,
specifying:
- node data directory (positional argument)
- node listening port (`--daemon-listening-port`, default: 3001)
- LN peer listening port (`--ldk-peer-listening-port`, default: 9735)
- network (`--network`, default: testnet)

### Regtest

To easily start the required services on a regtest network, run:
```sh
./regtest.sh start
```

This command will create the directories needed by the services, start the
docker containers and mine some blocks. The regtest docker stack also starts
an RGB proxy on port 3000; it is only needed when using proxy-based
`transport_endpoints` (see [RGB consignment transport](#rgb-consignment-transport)).

The test environment will always start in a clean state, taking down previous
running services (if any) and re-creating data directories.

Here's an example of how to start three regtest nodes, each one using the
shared regtest services provided by docker compose:
```sh
# 1st shell
rgb-lightning-node dataldk0/ --daemon-listening-port 3001 \
    --ldk-peer-listening-port 9735 --network regtest \
    --disable-authentication

# 2nd shell
rgb-lightning-node dataldk1/ --daemon-listening-port 3002 \
    --ldk-peer-listening-port 9736 --network regtest \
    --disable-authentication

# 3rd shell
rgb-lightning-node dataldk2/ --daemon-listening-port 3003 \
    --ldk-peer-listening-port 9737 --network regtest \
    --disable-authentication
```

To instead run node in docker use the following template:
```sh
docker run \
    --rm -it \
    -p 3001:3001 \
    -v RLNdata1:/RLNdata \
    --network rgb-lightning-node_default \
    rgb-lightning-node \
        --daemon-listening-port 3001 \
        --ldk-peer-listening-port 9735 \
        --network regtest \
        --disable-authentication \
        RLNdata
```
Notes:
- this persists data across runs in the `RLNdata1` volume; to start from
  scratch delete it with `docker volume rm RLNdata1`
- the container runs as an unprivileged user (uid/gid `1000:1000`). A fresh
  named volume, as in the example above, is automatically owned by that user.
  If a bind-mount is used instead, the host directory needs to be writable by
  uid/gid `1000:1000` before starting the container

To send some bitcoins to a node, first get a bitcoin address with the POST
`/address` API, then run:
```sh
./regtest.sh sendtoaddress <address> <amount>
```

To mine, run:
```sh
./regtest.sh mine <blocks>
```

To stop running services and to cleanup data directories, run:
```sh
./regtest.sh stop
```

For more info about regtest utility commands, run:
```sh
./regtest.sh -h
```

When unlocking regtest nodes use the following local services:
- bitcoind_rpc_username: user
- bitcoind_rpc_password: password
- bitcoind_rpc_host: localhost
- bitcoind_rpc_port: 18443
- indexer_url: 127.0.0.1:50001

To use the regtest bitcoind as the RGB wallet indexer instead:
- indexer_url: http://127.0.0.1:18443
- bitcoind_auth: `{"type": "UserPass", "value": {"username": "user", "password": "password"}}`

To unlock a regtest nodes running in docker use the following local services:
- bitcoind_rpc_username: user
- bitcoind_rpc_password: password
- bitcoind_rpc_host: bitcoind
- bitcoind_rpc_port: 18443
- indexer_url: electrs:50001

### Testnet

#### Testnet3

When running the node on the testnet3 network the docker services are not needed
because the node will use some public services.

Here's an example of how to start three testnet3 nodes, each one using the
external testnet3 services:

```sh
# 1st shell
rgb-lightning-node dataldk0/ --daemon-listening-port 3001 \
    --ldk-peer-listening-port 9735 --network testnet \
    --disable-authentication

# 2nd shell
rgb-lightning-node dataldk1/ --daemon-listening-port 3002 \
    --ldk-peer-listening-port 9736 --network testnet \
    --disable-authentication

# 3rd shell
rgb-lightning-node dataldk2/ --daemon-listening-port 3003 \
    --ldk-peer-listening-port 9737 --network testnet \
    --disable-authentication
```

When unlocking testnet3 nodes you can use the following services:
- bitcoind_rpc_username: user
- bitcoind_rpc_username: password
- bitcoind_rpc_host: electrum.iriswallet.com
- bitcoind_rpc_port: 18332
- indexer_url: ssl://electrum.iriswallet.com:50013

#### Testnet4

To run testnet4 use the same options as testnet3 except for:
- CLI arg: `--network testnet4`
- bitcoind_rpc_port: 18443
- indexer_url: ssl://electrum.iriswallet.com:50053

## Use

Once daemons are running, they can be operated via REST JSON APIs.

For example, using curl:
```bash
curl -X POST -H "Content-type: application/json" \
    -d '{"ticker": "USDT", "name": "Tether", "amounts": [666], "precision": 0}' \
    http://localhost:3001/issueasset
```

The node currently exposes the following APIs:
- `/address` (POST)
- `/assetbalance` (POST)
- `/assetmetadata` (POST)
- `/backup` (POST)
- `/btcbalance` (POST)
- `/changepassword` (POST)
- `/checkindexerurl` (POST)
- `/checkproxyendpoint` (POST)
- `/closechannel` (POST)
- `/connectpeer` (POST)
- `/createutxos` (POST)
- `/decodelninvoice` (POST)
- `/decodergbinvoice` (POST)
- `/decodeswapstring` (POST)
- `/disconnectpeer` (POST)
- `/estimatefee` (POST)
- `/failtransfers` (POST)
- `/getassetmedia` (POST)
- `/getchannelid` (POST)
- `/getconsignment` (POST)
- `/getpayment` (POST)
- `/getswap` (POST)
- `/inflate` (POST)
- `/init` (POST)
- `/invoicestatus` (POST)
- `/issueassetcfa` (POST)
- `/issueassetifa` (POST)
- `/issueassetnia` (POST)
- `/issueassetuda` (POST)
- `/keysend` (POST)
- `/link` (POST)
- `/listassets` (POST)
- `/listchannels` (GET)
- `/listpayments` (GET)
- `/listpeers` (GET)
- `/listswaps` (GET)
- `/listtransactions` (POST)
- `/listtransfers` (POST)
- `/listunspents` (POST)
- `/lninvoice` (POST)
- `/lock` (POST)
- `/makerexecute` (POST)
- `/makerinit` (POST)
- `/networkinfo` (GET)
- `/nodeinfo` (GET)
- `/openchannel` (POST)
- `/postassetmedia` (POST)
- `/provideoutofbandack` (POST)
- `/provideoutofbandconsignment` (POST)
- `/refreshtransfers` (POST)
- `/restore` (POST)
- `/revoketoken` (POST)
- `/rgbinvoice` (POST)
- `/sendbtc` (POST)
- `/sendonionmessage` (POST)
- `/sendpayment` (POST)
- `/sendrgb` (POST)
- `/shutdown` (POST)
- `/signmessage` (POST)
- `/sync` (POST)
- `/taker` (POST)
- `/unlock` (POST)

To get more details about the available APIs see the [OpenAPI specification].
A Swagger UI for the `master` branch is generated from the specification and
available at https://rgb-tools.github.io/rgb-lightning-node.
Otherwise a local copy can be exposed. To do so, from the project root, run:

```sh
docker run --rm -it \
  -p 8246:8080 \
  -e SWAGGER_JSON=/var/specs/openapi.yaml \
  -v $PWD/openapi.yaml:/var/specs/openapi.yaml \
  swaggerapi/swagger-ui
```
It can then be accessed by pointing a browser at `http://localhost:8246`.

If a daemon is running on your machine on one of the example ports
given above, you can even call the APIs directly from the Swagger UI.

To stop the daemon, exit with the `/shutdown` API (or press `Ctrl+C`).

### Authentication

RLN provides API authentication via [Biscuit tokens].

#### One-time setup

First, generate a root keypair. This keypair is your issuer key: the private
half signs new tokens, and the public half is shared with your node so it can
verify them.

```sh
# install the biscuit CLI (or download a prebuilt binary from the Biscuit releases page)
cargo install biscuit-cli

# generate a root keypair (prints both keys)
biscuit keypair

# alternatively, you can export just the private key
biscuit keypair --only-private-key > private-key-file
# and later derive the public key from it
biscuit keypair --from-file private-key-file --only-public-key
```

Save the private key in a secure way (e.g. in a secret manager).

When starting the node, pass the public key with:
```sh
--root-public-key <public_key>
```
To **disable** authentication provide the explicit `--disable-authentication`
arg and do not provide any key.

#### Minting tokens

You can now create Biscuit tokens that will allow calling the authenticated
APIs.

Tokens must carry a **role**, these are the available roles:

- **admin** token (full access):
    ```sh
    echo 'role("admin");' \
      | biscuit generate --private-key-file private-key-file -
    ```

- **read-only** token (allows access only to endpoints that do not make any
  write operations):
    ```sh
    echo 'role("read-only");' \
      | biscuit generate --private-key-file private-key-file -
    ```
- **custom** token (allows access only to the specified API paths), for
  example:
    ```sh
    echo 'role("custom");
          right("api", "/nodeinfo");
          right("api", "/networkinfo");' \
      | biscuit generate --private-key-file private-key-file -
    ```

Tokens can also carry an **expiry** date. Add a `check` clause to enforce
expiration, for example:
```sh
echo 'role("admin");
      check if time($t), $t <= 2025-08-30T00:00:00Z;' \
  | biscuit generate --private-key-file private-key-file -
```

#### Using tokens

All authenticated requests must include the Biscuit token in the
`Authorization` header:

```sh
curl -H "Authorization: Bearer <token>" [...] http://<node-address>/networkinfo
```

In the Swagger UI you can add the token by clicking the Authorize button (lock
icon) at the top right, pasting the token and clicking Authorize.

#### Revoking tokens

A token can be revoked before its expiration.
When you revoke a token, the node will reject any future request carrying that
token.
The node exposes a `/revoketoken` endpoint for this purpose.
Internally, the node extracts the token’s revocation identifiers and adds them
to its revocation list. Every request checks this list before authenticating.

### RGB consignment transport

RGB consignments can be exchanged in three ways:

- **Lightning P2P**: automatic during channel opening and LN RGB payments.
- **Out-of-band**: pass empty `transport_endpoints` to `/rgbinvoice` and
  `/sendrgb`, then exchange the consignment and ACK manually via
  `/getconsignment`, `/provideoutofbandconsignment`, and
  `/provideoutofbandack`. No extra service required.
- **RGB proxy**: pass proxy URLs in `transport_endpoints`; consignments and
  ACKs are relayed automatically by an [RGB proxy server]. Use
  `/checkproxyendpoint` to validate a URL. The `encryption` field of
  `/rgbinvoice` sets whether the sender must (`Required`), may (`Optional`) or
  must not (`Unsupported`) encrypt the consignment and media it uploads to the
  proxy; when omitted, it defaults to `Required`.

Example proxy URLs (only when using proxy transport):

| Environment | `transport_endpoints` |
|-------------|-----------------------|
| Local | `rpc://127.0.0.1:3000/json-rpc` |
| Public | `rpcs://proxy.iriswallet.com/0.2/json-rpc` |

### Bridged assets

Bridged assets (BFA schema) are backed by tokens locked on a bridge contract
on an EVM chain, so validating their mints requires querying that chain. To
receive them, provide a trusted EVM JSON-RPC endpoint for each chain via the
`evm_chains` field of the `/unlock` payload, keyed by EIP-155 chain ID, e.g.:

```json
"evm_chains": {
  "1": {
    "rpc_url": "https://evm.example.com",
    "min_mint_lock_blocks": 20,
    "max_mint_lock_blocks": 100
  }
}
```

Each endpoint is checked when unlocking. The node trusts it to report the
chain state faithfully, so use an endpoint you control or trust. Receiving a
bridged asset from a chain with no configured endpoint fails.

Like IFA assets, bridged assets are not available on mainnet, where
`evm_chains` is ignored.

### Asset links

An IFA asset can be issued with its link right (`link_right` in
`/issueassetifa`), which can be spent once via `/link` to point the asset to
another contract (e.g. one replacing it). The new asset can declare the one it
replaces via `linked_from_contract` at issuance. Both links are reported by
`/assetmetadata`.

IFA assets, and so links, are not available on mainnet.

## Sync modes

The node keeps LDK in sync with the chain in one of two ways, selected at unlock
time via the `ldk_chain_sync` field of the `/unlock` payload (see the
`UnlockRequest` schema in `openapi.yaml` for the exact shape):

- `BlockSync`: consume full blocks from a trusted/local `bitcoind` over JSON-RPC.
  The `bitcoind_rpc_*` parameters are provided under this mode's `config`. This
  is the more trust-minimized option, since the node does not rely on an indexer
  to tell it which transactions are relevant.
- `TransactionSync`: sync through an electrum/esplora indexer, so no `bitcoind`
  is needed. The indexer LDK syncs against is given under this mode's `config`
  via `indexer_url` and can differ from the one the RGB wallet uses.

Both modes are available in a stock build. See
[Chain sync support](#chain-sync-support) to build with only one of them.

## Test

Tests for a few scenarios using the regtest network are included. The same
services and data directories as the regtest.sh script are used, so the two
cannot run at the same time.

Tests can be executed with:
```sh
cargo test
```

### Coverage

Tests can also be run gathering code coverage, using [cargo-llvm-cov].

To run the tests and generate an HTML coverage report:
```sh
./coverage.sh
```
The report path is output at the end of the run.

To only run some test(s):
```sh
./coverage.sh -t <test_name>
```

See `./coverage.sh --help` for the available options.

## Projects using RLN

Here is a list of projects using RLN, in alphabetical order:
- [Iris Wallet desktop]
- [KaleidoSwap]
- [Lnfi]
- [Spectrum]
- [Thunderstack]
- [Tiramisu Wallet]


[Biscuit tokens]: https://www.biscuitsec.org/
[RGB proxy server]: https://github.com/RGB-Tools/rgb-proxy-server
[ldk-sample]: https://github.com/lightningdevkit/ldk-sample
[OpenAPI specification]: /openapi.yaml
[rgb-lightning-sample]: https://github.com/RGB-Tools/rgb-lightning-sample
[rust-lightning]: https://github.com/lightningdevkit/rust-lightning
[Iris Wallet desktop]: https://github.com/RGB-Tools/iris-wallet-desktop
[KaleidoSwap]: https://kaleidoswap.com/
[Lnfi]: https://www.lnfi.network/
[Spectrum]: https://rgbspectrum.pages.dev/
[Thunderstack]: https://thunderstack.org/
[Tiramisu Wallet]: https://mainnet.tiramisuwallet.com/
[cargo-llvm-cov]: https://github.com/taiki-e/cargo-llvm-cov
