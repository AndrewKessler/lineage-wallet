use anyhow::{bail, Context, Result};
use bip39::{Language, Mnemonic};
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Network;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::OsRng, RngCore};
use reqwest::Client;
use rpassword::prompt_password;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_MEMPOOL: &str = "https://mempool.lineage.to";
const TOKEN_FRACTION: u64 = 72_072_000;
const ITEM_DEFAULT: u64 = 1;
const ITEM_METADATA_MAX_BYTES: usize = 800;

#[derive(Parser)]
#[command(name = "tiny_wallet")]
#[command(about = "Minimal Lineage wallet")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create the next wallet address
    New {
        #[arg(short, long, default_value = "wallet.json")]
        wallet: PathBuf,

        #[arg(long, default_value = "address.txt")]
        address_file: PathBuf,
    },

    /// Show wallet addresses
    Address {
        /// Optional address index
        index: Option<u32>,

        #[arg(short, long, default_value = "wallet.json")]
        wallet: PathBuf,
    },

    /// Show wallet balance
    Balance {
        /// Optional address index
        index: Option<u32>,

        #[arg(short, long, default_value = "wallet.json")]
        wallet: PathBuf,

        #[arg(long, default_value = DEFAULT_MEMPOOL)]
        mempool: String,
    },

    /// Mint a Lineage item
    MintItem {
        /// Item metadata as an opaque command-line string (legacy mode).
        #[arg(
            value_name = "METADATA",
            required_unless_present = "metadata_file",
            conflicts_with = "metadata_file"
        )]
        metadata: Option<String>,

        /// Read item metadata verbatim from a UTF-8 file.
        #[arg(
            long,
            value_name = "PATH",
            required_unless_present = "metadata",
            conflicts_with = "metadata"
        )]
        metadata_file: Option<PathBuf>,

        /// Address index to receive the item. Defaults to newest address.
        #[arg(long)]
        address_index: Option<u32>,

        #[arg(short, long, default_value = "wallet.json")]
        wallet: PathBuf,

        #[arg(long, default_value = DEFAULT_MEMPOOL)]
        mempool: String,

        /// Emit a machine-readable JSON publication receipt
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WalletAddress {
    index: u32,
    address: String,
    public_key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WalletFile {
    network: String,
    seed_phrase: String,
    bip39_passphrase: String,
    addresses: Vec<WalletAddress>,
}

/// Compatible with both the old single-address wallet.json
/// and the new multi-address format.
#[derive(Debug, Deserialize)]
struct WalletFileOnDisk {
    network: String,
    seed_phrase: String,
    bip39_passphrase: String,

    #[serde(default)]
    addresses: Option<Vec<WalletAddress>>,

    // Legacy fields
    #[serde(default)]
    address_index: Option<u32>,

    #[serde(default)]
    address: Option<String>,

    #[serde(default)]
    public_key_hex: Option<String>,
}

struct DerivedKey {
    signing_key: SigningKey,
    address: String,
    public_key_hex: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::New {
            wallet,
            address_file,
        } => {
            new_address(&wallet, &address_file).await?;
        }

        Commands::Address { index, wallet } => {
            show_addresses(&wallet, index)?;
        }

        Commands::Balance {
            index,
            wallet,
            mempool,
        } => {
            show_balance(&wallet, index, &mempool).await?;
        }

        Commands::MintItem {
            metadata,
            metadata_file,
            address_index,
            wallet,
            mempool,
            json,
        } => {
            // Preserve file bytes exactly (after UTF-8 decoding); do not route
            // structured JSON through Windows command-line tokenization.
            let metadata = match (metadata, metadata_file) {
                (Some(value), None) => value,
                (None, Some(path)) => fs::read_to_string(&path)
                    .with_context(|| format!("failed to read metadata file {}", path.display()))?,
                _ => bail!("provide exactly one of METADATA or --metadata-file"),
            };
            mint_item(&wallet, address_index, &metadata, &mempool, json).await?;
        }
    }

    Ok(())
}

// -----------------------------------------------------------------------------
// Wallet loading / saving
// -----------------------------------------------------------------------------

fn load_wallet(path: &Path) -> Result<WalletFile> {
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;

    let old: WalletFileOnDisk = serde_json::from_str(&text)
        .with_context(|| format!("invalid wallet JSON in {}", path.display()))?;

    // New format.
    if let Some(addresses) = old.addresses {
        if addresses.is_empty() {
            bail!("wallet.json contains no addresses");
        }

        return Ok(WalletFile {
            network: old.network,
            seed_phrase: old.seed_phrase,
            bip39_passphrase: old.bip39_passphrase,
            addresses,
        });
    }

    // Legacy format.
    let address = old
        .address
        .context("legacy wallet.json is missing 'address'")?;

    let public_key_hex = old
        .public_key_hex
        .context("legacy wallet.json is missing 'public_key_hex'")?;

    let index = old.address_index.unwrap_or(0);

    println!("Migrating legacy wallet.json to multi-address format...");

    Ok(WalletFile {
        network: old.network,
        seed_phrase: old.seed_phrase,
        bip39_passphrase: old.bip39_passphrase,
        addresses: vec![WalletAddress {
            index,
            address,
            public_key_hex,
        }],
    })
}

fn save_wallet(path: &Path, wallet: &WalletFile) -> Result<()> {
    let text = serde_json::to_string_pretty(wallet)?;

    fs::write(path, text).with_context(|| format!("failed to write {}", path.display()))?;

    Ok(())
}

fn write_address_file(path: &Path, wallet: &WalletFile) -> Result<()> {
    let mut text = String::new();

    for address in &wallet.addresses {
        text.push_str(&format!("{} {}\n", address.index, address.address));
    }

    fs::write(path, text).with_context(|| format!("failed to write {}", path.display()))?;

    Ok(())
}

// -----------------------------------------------------------------------------
// Key derivation
// -----------------------------------------------------------------------------

fn derive_key(seed_phrase: &str, bip39_passphrase: &str, index: u32) -> Result<DerivedKey> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, seed_phrase)
        .context("invalid BIP39 seed phrase")?;

    let seed = mnemonic.to_seed(bip39_passphrase);

    let secp = Secp256k1::new();

    let master =
        Xpriv::new_master(Network::Bitcoin, &seed).context("failed to create BIP32 master key")?;

    let child_number = ChildNumber::from_hardened_idx(index).context("invalid address index")?;

    let child = master
        .derive_priv(&secp, &[child_number])
        .context("failed to derive child key")?;

    let xpriv_string = child.to_string();
    let xpriv_bytes = xpriv_string.as_bytes();

    if xpriv_bytes.len() < 32 {
        bail!("derived xpriv string is unexpectedly short");
    }

    let mut ed_seed = [0u8; 32];
    ed_seed.copy_from_slice(&xpriv_bytes[..32]);

    let signing_key = SigningKey::from_bytes(&ed_seed);

    let public_key = signing_key.verifying_key().to_bytes();

    let address = address_from_public_key(&public_key);

    let public_key_hex = hex_encode(&public_key);

    Ok(DerivedKey {
        signing_key,
        address,
        public_key_hex,
    })
}

fn address_from_public_key(public_key: &[u8; 32]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(public_key);

    let hash = hasher.finalize();

    hex_encode(&hash)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

// -----------------------------------------------------------------------------
// New address
// -----------------------------------------------------------------------------

async fn new_address(wallet_path: &Path, address_file: &Path) -> Result<()> {
    let client = Client::new();

    let mut wallet = if wallet_path.exists() {
        load_wallet(wallet_path)?
    } else {
        println!("No wallet found. Creating a new wallet...");

        let mut entropy = [0u8; 16];

        let mut rng = OsRng;
        rng.fill_bytes(&mut entropy);

        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .context("failed to create mnemonic")?;

        let mnemonic_phrase = mnemonic.to_string();

        println!();
        println!("New wallet seed phrase:");
        println!();
        println!("{}", mnemonic_phrase);
        println!();

        let bip39_passphrase = prompt_password("BIP39 passphrase: ")?;

        let first_key = derive_key(&mnemonic_phrase, &bip39_passphrase, 0)?;

        WalletFile {
            network: "lineage-testnet".to_string(),
            seed_phrase: mnemonic_phrase,
            bip39_passphrase,
            addresses: vec![WalletAddress {
                index: 0,
                address: first_key.address,
                public_key_hex: first_key.public_key_hex,
            }],
        }
    };

    let next_index = wallet
        .addresses
        .iter()
        .map(|a| a.index)
        .max()
        .map(|i| i + 1)
        .unwrap_or(0);

    let mut candidate_index = next_index;

    loop {
        let derived = derive_key(
            &wallet.seed_phrase,
            &wallet.bip39_passphrase,
            candidate_index,
        )?;

        let already_registered = wallet
            .addresses
            .iter()
            .any(|a| a.address == derived.address);

        if already_registered {
            candidate_index += 1;
            continue;
        }

        println!("Checking address #{} on chain...", candidate_index);

        let has_utxos = address_has_utxos(&client, DEFAULT_MEMPOOL, &derived.address).await?;

        if has_utxos {
            println!("Address #{} is already active. Skipping.", candidate_index);

            candidate_index += 1;
            continue;
        }

        wallet.addresses.push(WalletAddress {
            index: candidate_index,
            address: derived.address.clone(),
            public_key_hex: derived.public_key_hex.clone(),
        });

        wallet.addresses.sort_by_key(|a| a.index);

        save_wallet(wallet_path, &wallet)?;
        write_address_file(address_file, &wallet)?;

        println!();
        println!("Created address #{}:", candidate_index);
        println!("{}", derived.address);
        println!();
        println!("Saved to {}", wallet_path.display());

        return Ok(());
    }
}

// -----------------------------------------------------------------------------
// Address commands
// -----------------------------------------------------------------------------

fn show_addresses(wallet_path: &Path, index: Option<u32>) -> Result<()> {
    let wallet = load_wallet(wallet_path)?;

    match index {
        Some(index) => {
            let address = wallet
                .addresses
                .iter()
                .find(|a| a.index == index)
                .with_context(|| format!("address index {} is not registered", index))?;

            println!("{}", address.address);
        }

        None => {
            for address in &wallet.addresses {
                println!("#{} {}", address.index, address.address);
            }
        }
    }

    Ok(())
}

// -----------------------------------------------------------------------------
// Balance
// -----------------------------------------------------------------------------

async fn show_balance(wallet_path: &Path, index: Option<u32>, mempool: &str) -> Result<()> {
    let wallet = load_wallet(wallet_path)?;

    let addresses: Vec<&WalletAddress> = match index {
        Some(index) => {
            let address = wallet
                .addresses
                .iter()
                .find(|a| a.index == index)
                .with_context(|| format!("address index {} is not registered", index))?;

            vec![address]
        }

        None => wallet.addresses.iter().collect(),
    };

    let address_strings: Vec<String> = addresses.iter().map(|a| a.address.clone()).collect();

    let response = query_balances(&Client::new(), mempool, &address_strings).await?;

    let (token_raw, items) = extract_balance(&response);

    println!();

    match index {
        Some(index) => {
            println!("Address #{}", index);
            println!("{}", addresses[0].address);
        }

        None => {
            println!("Wallet balance across {} addresses", addresses.len());
        }
    }

    println!();
    println!("LNGX: {}", format_lngx(token_raw));
    println!("Raw fractions: {}", token_raw);

    if !items.is_empty() {
        println!();
        println!("Items:");

        for (genesis_hash, (amount, metadata)) in items {
            println!("{}", genesis_hash);
            println!("  Amount: {}", amount);

            if let Some(metadata) = metadata {
                println!("  Metadata: {}", metadata);
            }
        }
    }

    println!();

    Ok(())
}

/// Parse the current /v1/balances/query response.
///
/// Current shape is approximately:
///
/// {
///   "balance": {
///     ...tracked UTXO data...
///   }
/// }
///
/// We deliberately walk the balance object recursively and collect
/// ApiAsset objects based on their `kind` field. This avoids depending
/// on private/internal field names inside TrackedUtxoBalance.
fn extract_balance(response: &Value) -> (u64, BTreeMap<String, (u64, Option<String>)>) {
    let mut token_raw = 0u64;
    let mut items = BTreeMap::new();

    let total = response
        .get("balance")
        .and_then(|v| v.get("total"))
        .unwrap_or(&Value::Null);

    token_raw = total.get("tokens").and_then(Value::as_u64).unwrap_or(0);

    // The total.items object only contains:
    //
    // genesis_hash -> amount
    //
    // so the metadata has to be recovered from address_list UTXOs.
    if let Some(address_list) = response
        .get("balance")
        .and_then(|v| v.get("address_list"))
        .and_then(Value::as_object)
    {
        for utxos in address_list.values() {
            let Some(utxos) = utxos.as_array() else {
                continue;
            };

            for utxo in utxos {
                let Some(item) = utxo
                    .get("value")
                    .and_then(|v| v.get("Item"))
                    .and_then(Value::as_object)
                else {
                    continue;
                };

                let Some(genesis_hash) = item.get("genesis_hash").and_then(Value::as_str) else {
                    continue;
                };

                let amount = item.get("amount").and_then(Value::as_u64).unwrap_or(0);

                let metadata = item
                    .get("metadata")
                    .and_then(Value::as_str)
                    .map(String::from);

                items
                    .entry(genesis_hash.to_string())
                    .and_modify(|entry: &mut (u64, Option<String>)| {
                        entry.0 += amount;

                        if entry.1.is_none() && metadata.is_some() {
                            entry.1 = metadata.clone();
                        }
                    })
                    .or_insert((amount, metadata));
            }
        }
    }

    (token_raw, items)
}

fn format_lngx(raw: u64) -> String {
    let denominator = TOKEN_FRACTION as u128;

    let whole = (raw as u128) / denominator;
    let remainder = (raw as u128) % denominator;

    // Nine decimal places, rounded using integer arithmetic.
    let mut decimal = (remainder * 1_000_000_000u128 + denominator / 2) / denominator;

    let mut whole = whole;

    if decimal >= 1_000_000_000 {
        decimal = 0;
        whole += 1;
    }

    format!("{}.{:09}", whole, decimal)
}

// -----------------------------------------------------------------------------
// Lineage API
// -----------------------------------------------------------------------------

fn mempool_url(base: &str) -> String {
    base.trim_end_matches('/').to_string()
}

async fn query_balances(client: &Client, mempool: &str, addresses: &[String]) -> Result<Value> {
    let url = format!("{}/v1/balances/query", mempool_url(mempool));

    let body = json!({
        "addresses": addresses
    });

    let response = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("failed to query {}", url))?;

    let status = response.status();

    let text = response
        .text()
        .await
        .context("failed to read balance response")?;

    if !status.is_success() {
        bail!("balance query failed with HTTP {}: {}", status, text);
    }

    serde_json::from_str(&text).context("invalid JSON returned by balance API")
}

async fn address_has_utxos(client: &Client, mempool: &str, address: &str) -> Result<bool> {
    let response = query_balances(client, mempool, &[address.to_string()]).await?;

    /*
     * The balance endpoint's current representation is intentionally
     * treated generically here. If the returned balance contains any
     * asset output, the address is considered active.
     */
    let balance = response.get("balance").unwrap_or(&response);

    Ok(contains_asset(balance))
}

fn contains_asset(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            if map.get("kind").and_then(Value::as_str).is_some()
                && map.get("amount").and_then(Value::as_u64).is_some()
            {
                return true;
            }

            map.values().any(contains_asset)
        }

        Value::Array(array) => array.iter().any(contains_asset),

        _ => false,
    }
}

// -----------------------------------------------------------------------------
// Mint item
// -----------------------------------------------------------------------------

async fn mint_item(
    wallet_path: &Path,
    address_index: Option<u32>,
    metadata: &str,
    mempool: &str,
    json_output: bool,
) -> Result<()> {
    if metadata.as_bytes().len() > ITEM_METADATA_MAX_BYTES {
        bail!(
            "metadata is {} bytes; maximum is {} bytes",
            metadata.as_bytes().len(),
            ITEM_METADATA_MAX_BYTES
        );
    }

    let wallet = load_wallet(wallet_path)?;

    let index = match address_index {
        Some(index) => index,

        None => wallet
            .addresses
            .iter()
            .map(|a| a.index)
            .max()
            .context("wallet contains no addresses")?,
    };

    let registered = wallet
        .addresses
        .iter()
        .find(|a| a.index == index)
        .with_context(|| format!("address index {} is not registered", index))?;

    let derived = derive_key(&wallet.seed_phrase, &wallet.bip39_passphrase, index)?;

    if derived.address != registered.address {
        bail!(
            "derived address does not match wallet registry for index {}",
            index
        );
    }

    if !json_output {
        println!("Minting item to address #{}:", index);
        println!("{}", derived.address);
    }

    let amount = ITEM_DEFAULT;

    // Lineage item signing:
    //
    // SHA3-256("Item:<amount>")
    //
    // Then Ed25519-sign the hexadecimal representation
    // of that SHA3-256 hash.
    let signable_asset = format!("Item:{}", amount);

    let mut hasher = Sha3_256::new();
    hasher.update(signable_asset.as_bytes());

    let hash = hasher.finalize();
    let hash_hex = hex_encode(&hash);

    let signature = derived.signing_key.sign(hash_hex.as_bytes());

    let public_key = derived.signing_key.verifying_key().to_bytes();

    let body = json!({
        "item_amount": amount,
        "genesis_hash_spec": "Create",
        "metadata": metadata,
        "script_public_key": derived.address,
        "public_key": hex_encode(&public_key),
        "signature": hex_encode(&signature.to_bytes())
    });

    let url = format!("{}/v1/items", mempool_url(mempool));

    let client = Client::new();

    let response = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("failed to submit item to {}", url))?;

    let status = response.status();

    let text = response
        .text()
        .await
        .context("failed to read mint response")?;

    if !status.is_success() {
        bail!("item mint failed with HTTP {}: {}", status, text);
    }

    let response_value = serde_json::from_str::<Value>(&text).ok();

    if json_output {
        use sha2::{Digest, Sha256};
        let metadata_sha256 = format!("{:x}", Sha256::digest(metadata.as_bytes()));
        let genesis_hash = response_value.as_ref().and_then(find_genesis_hash);
        let receipt = json!({
            "status": "submitted",
            "network": "lineage-testnet",
            "mempool_url": url,
            "address_index": index,
            "address": derived.address,
            "item_amount": amount,
            "metadata_bytes": metadata.as_bytes().len(),
            "metadata_sha256": metadata_sha256,
            "genesis_hash": genesis_hash,
            "response_is_json": response_value.is_some(),
            "submission_response": response_value.clone(),
            "submission_response_raw": if response_value.is_none() { Some(text.as_str()) } else { None }
        });
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        println!();
        println!("Item created successfully.");
        println!();
        match response_value {
            Some(value) => println!("{}", serde_json::to_string_pretty(&value)?),
            None => println!("{}", text),
        }
    }

    Ok(())
}

/// Extract only explicitly named genesis-hash fields from a nested response.
/// Generic `hash` fields are deliberately ignored to avoid misidentifying a tx hash.
fn find_genesis_hash(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            for key in [
                "genesis_hash",
                "genesisHash",
                "item_genesis_hash",
                "itemGenesisHash",
            ] {
                if let Some(Value::String(hash)) = map.get(key) {
                    if !hash.trim().is_empty() {
                        return Some(hash.clone());
                    }
                }
            }
            map.values().find_map(find_genesis_hash)
        }
        Value::Array(values) => values.iter().find_map(find_genesis_hash),
        _ => None,
    }
}

#[cfg(test)]
mod publication_receipt_tests {
    use super::find_genesis_hash;
    use serde_json::json;

    #[test]
    fn extracts_explicit_genesis_hash_from_nested_response() {
        let value = json!({"data": {"item": {"genesis_hash": "abc123"}}});
        assert_eq!(find_genesis_hash(&value).as_deref(), Some("abc123"));
    }

    #[test]
    fn does_not_mistake_transaction_hash_for_genesis_hash() {
        let value = json!({"hash": "tx123", "status": "accepted"});
        assert_eq!(find_genesis_hash(&value), None);
    }
}

#[cfg(test)]
mod metadata_file_cli_tests {
    use super::Cli;
    use clap::Parser;

    #[test]
    fn mint_item_accepts_metadata_file_without_positional_metadata() {
        let parsed = Cli::try_parse_from([
            "lineage-wallet",
            "mint-item",
            "--metadata-file",
            "prepared/artwork-item.json",
            "--address-index",
            "0",
        ]);
        assert!(parsed.is_ok(), "metadata-file form should parse");
    }

    #[test]
    fn mint_item_rejects_both_metadata_sources() {
        let parsed = Cli::try_parse_from([
            "lineage-wallet",
            "mint-item",
            "{\"schema\":\"test\"}",
            "--metadata-file",
            "prepared/artwork-item.json",
        ]);
        assert!(parsed.is_err());
    }
}
