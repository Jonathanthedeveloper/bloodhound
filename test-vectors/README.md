# Test vectors

These fixtures are used by `tests/unit_test.cpp` and `tests/cli_test.sh`.

| File | Source | What it covers |
|---|---|---|
| `bip39_vectors.json` | Official BIP-39 test vectors from [trezor/python-mnemonic `vectors.json`](https://github.com/trezor/python-mnemonic/blob/master/vectors.json) (MIT) | Entropy, mnemonic, PBKDF2-HMAC-SHA512 seed with passphrase `TREZOR`, and master BIP-32 xprv for all 8 bundled wordlists (24 vectors each) |
| `bip39_japanese_vectors.json` | [bip32JP BIP-39 Japanese test vectors](https://github.com/bip32JP/bip32JP.github.io/blob/master/test_JP_BIP39.json) | Japanese mnemonics with ideographic spaces and Unicode NFKD passphrases (including compatibility characters such as `㍍`), seed and master xprv |
| `bip32_vectors.txt` | [BIP-32 specification, Test Vectors](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) (BSD-2-Clause) | BIP-32 master/child derivation from seeds, including hardened paths and leading-zero vectors |

The chain/address/path vectors in the test suites cover Bitcoin (legacy, nested SegWit,
native SegWit, CashAddr), Litecoin, Ethereum, Solana, Cosmos, Ripple, Stellar, Tron,
Sui, Aptos, NEAR and others. Passphrase and Unicode-normalization cases are tested
against the official vectors above rather than against generated expectations.
