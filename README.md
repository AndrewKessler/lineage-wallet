# Tiny Wallet publication receipt update

This update adds `--json` to `mint-item`. It preserves the existing signing and submission implementation and emits a machine-readable receipt containing the selected address, metadata byte length, SHA-256 of the exact metadata bytes, and the complete mempool response. It only populates `genesis_hash` when the response contains an explicitly named genesis-hash field; it deliberately does not mistake a generic transaction `hash` for an item genesis hash.

Example from the wallet project directory:

```powershell
$metadata = Get-Content "C:\agents\auction-protocol\prepared\artwork-item.json" -Raw | ConvertFrom-Json | ConvertTo-Json -Compress
cargo run -- mint-item $metadata --address-index 0 --wallet "C:\rust_projects\lineage_wallet_art_test\wallet.json" --json
```

Keep `wallet.json` private. The receipt contains public submission information, not secret key material.


## Publishing exact metadata from a file

To avoid Windows shell quoting changes to structured metadata, use `--metadata-file`:

```powershell
cargo run -- mint-item --metadata-file C:\agents\auction-protocol\prepared\artwork-item.json --address-index 0 --wallet C:\rust_projects\lineage_wallet_art_test\wallet.json --json
```

The wallet reads the UTF-8 file contents verbatim, checks the 800-byte limit, and reports the SHA-256 of the exact metadata string submitted. The legacy positional `METADATA` form remains supported for simple values. Do not supply both forms.
