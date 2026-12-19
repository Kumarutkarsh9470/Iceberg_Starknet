//! Gas for `attestMint` and `settle` paid by an account whose key stays in the iceberg engine
//! (`iceberg_engine/cloud_signer.py`): the minter sends each unsigned transaction to the engine's loopback signer
//! with the ticket the engine gave its device process, and gets the signature back. The engine decodes and checks
//! what it signs. Used when `SIGNER_URL` / `SIGNER_TOKEN` / `SENDER_ADDRESS` are set instead of `SENDER_KEY`.

// --- TUNABLE PARAMETERS ---
/// How long one signature from the engine may take.
const SIGN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// Largest answer read from the signer (a few hundred bytes are expected).
const MAX_REPLY_BYTES: usize = 16 * 1024;

use std::net::SocketAddr;

use alloy::consensus::SignableTransaction;
use alloy::network::TxSigner;
use alloy::primitives::{Address, Signature, U256};
use anyhow::{anyhow, bail, ensure, Context, Result};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// Signs as `address` through the engine. The token is the device process's ticket, never a key.
pub struct EngineSigner {
    addr: SocketAddr,
    token: Zeroizing<String>,
    account: String,
    address: Address,
}

impl std::fmt::Debug for EngineSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineSigner").field("addr", &self.addr).field("account", &self.account).field("address", &self.address).finish()
    }
}

impl EngineSigner {
    /// `url` must be `http://127.0.0.1:<port>` (the engine listens on loopback only).
    pub fn new(url: &str, token: String, account: &str, address: Address) -> Result<Self> {
        let rest = url.trim().strip_prefix("http://127.0.0.1:").ok_or_else(|| anyhow!("SIGNER_URL must be http://127.0.0.1:<port>"))?;
        let port: u16 = rest.trim_end_matches('/').parse().context("SIGNER_URL port")?;
        ensure!(token.len() == 43 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "SIGNER_TOKEN is not a ticket");
        ensure!(account == "gas" || account == "relay", "SIGNER_ACCOUNT must be gas or relay");
        Ok(EngineSigner { addr: SocketAddr::from(([127, 0, 0, 1], port)), token: Zeroizing::new(token), account: account.to_owned(), address })
    }

    /// One POST /sign; returns the reply's JSON.
    async fn post(&self, unsigned: &[u8]) -> Result<serde_json::Value> {
        let body = serde_json::json!({ "account": self.account, "tx": format!("0x{}", hex::encode(unsigned)) }).to_string();
        let head = format!(
            "POST /sign HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            self.token.as_str(),
            body.len()
        );
        let exchange = async {
            let mut stream = TcpStream::connect(self.addr).await.context("connecting to the engine's signer")?;
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(body.as_bytes()).await?;
            let mut reply = Vec::new();
            (&mut stream).take(MAX_REPLY_BYTES as u64 + 1).read_to_end(&mut reply).await?;
            ensure!(reply.len() <= MAX_REPLY_BYTES, "the engine's answer is too long");
            Ok::<_, anyhow::Error>(reply)
        };
        let reply = tokio::time::timeout(SIGN_TIMEOUT, exchange).await.map_err(|_| anyhow!("the engine did not answer in time"))??;
        parse_reply(&reply)
    }
}

/// Status and JSON body of an HTTP/1.1 answer.
fn parse_reply(reply: &[u8]) -> Result<serde_json::Value> {
    let text = std::str::from_utf8(reply).context("the engine's answer is not text")?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| anyhow!("the engine's answer has no body"))?;
    let status: u16 = head.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| anyhow!("the engine's answer has no status"))?;
    let json: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
    let why = json.get("error").and_then(|e| e.as_str()).unwrap_or("").to_owned();
    match status {
        200 => Ok(json),
        401 => bail!("the engine's signer ticket ended ({why})"),
        _ => bail!("the engine refused to sign: {why} (HTTP {status})"),
    }
}

/// The 32-byte big-endian number in a `0x` hex field of the answer.
fn word(json: &serde_json::Value, name: &str) -> Result<U256> {
    let hex = json.get(name).and_then(|v| v.as_str()).and_then(|s| s.strip_prefix("0x")).ok_or_else(|| anyhow!("no {name} in the engine's answer"))?;
    U256::from_str_radix(hex, 16).map_err(|_| anyhow!("bad {name} in the engine's answer"))
}

#[async_trait]
impl TxSigner<Signature> for EngineSigner {
    fn address(&self) -> Address {
        self.address
    }

    async fn sign_transaction(&self, tx: &mut dyn SignableTransaction<Signature>) -> alloy::signers::Result<Signature> {
        let result: Result<Signature> = async {
            let mut unsigned = Vec::new();
            tx.encode_for_signing(&mut unsigned);
            let reply = self.post(&unsigned).await?;
            let y_parity = match reply.get("y_parity").and_then(|v| v.as_u64()) {
                Some(0) => false,
                Some(1) => true,
                _ => bail!("bad y_parity in the engine's answer"),
            };
            let sig = Signature::new(word(&reply, "r")?, word(&reply, "s")?, y_parity);
            let signer = sig.recover_address_from_prehash(&tx.signature_hash()).map_err(|_| anyhow!("the engine's signature does not recover"))?;
            ensure!(signer == self.address, "the engine signed as {signer}, not {}", self.address);
            Ok(sig)
        }
        .await;
        result.map_err(|e| alloy::signers::Error::other(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::consensus::TxEip1559;
    use alloy::primitives::{address, Bytes, TxKind};
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use tokio::net::TcpListener;

    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

    /// A stand-in engine that signs what it is sent with `key` (or answers `status` with an error).
    async fn fake_engine(key: PrivateKeySigner, status: u16) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = Vec::new();
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                    if body.len() >= len {
                        assert!(head.contains(&format!("Authorization: Bearer {TOKEN}")));
                        let json: serde_json::Value = serde_json::from_str(&body[..len]).unwrap();
                        assert_eq!(json["account"], "gas");
                        let unsigned = hex::decode(json["tx"].as_str().unwrap().trim_start_matches("0x")).unwrap();
                        let sig = key.sign_hash_sync(&alloy::primitives::keccak256(&unsigned)).unwrap();
                        let reply = if status == 200 {
                            serde_json::json!({"r": format!("0x{:064x}", sig.r()), "s": format!("0x{:064x}", sig.s()), "y_parity": u8::from(sig.v())})
                        } else {
                            serde_json::json!({"error": "chain 1 is not one this app uses"})
                        }
                        .to_string();
                        let out = format!("HTTP/1.0 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}", reply.len());
                        stream.write_all(out.as_bytes()).await.unwrap();
                        return;
                    }
                }
            }
        });
        port
    }

    fn tx() -> TxEip1559 {
        TxEip1559 {
            chain_id: 31337,
            nonce: 7,
            gas_limit: 90_000,
            max_fee_per_gas: 3_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(address!("abababababababababababababababababababab")),
            value: U256::ZERO,
            access_list: Default::default(),
            input: Bytes::from_static(&[0x12, 0x34]),
        }
    }

    #[tokio::test]
    async fn the_engine_signature_matches_a_local_one() {
        let key = PrivateKeySigner::random();
        let port = fake_engine(key.clone(), 200).await;
        let signer = EngineSigner::new(&format!("http://127.0.0.1:{port}"), TOKEN.into(), "gas", key.address()).unwrap();
        let mut remote = tx();
        let sig = signer.sign_transaction(&mut remote).await.unwrap();
        let mut local = tx();
        assert_eq!(sig, key.sign_transaction(&mut local).await.unwrap());
    }

    #[tokio::test]
    async fn another_key_or_a_refusal_is_an_error() {
        let key = PrivateKeySigner::random();
        let port = fake_engine(key, 200).await;
        let signer = EngineSigner::new(&format!("http://127.0.0.1:{port}"), TOKEN.into(), "gas", Address::repeat_byte(0x11)).unwrap();
        assert!(signer.sign_transaction(&mut tx()).await.unwrap_err().to_string().contains("the engine signed as"));
        let key = PrivateKeySigner::random();
        let port = fake_engine(key.clone(), 403).await;
        let signer = EngineSigner::new(&format!("http://127.0.0.1:{port}"), TOKEN.into(), "gas", key.address()).unwrap();
        assert!(signer.sign_transaction(&mut tx()).await.unwrap_err().to_string().contains("refused to sign: chain 1"));
    }

    #[test]
    fn only_a_loopback_url_and_a_ticket() {
        let a = Address::ZERO;
        assert!(EngineSigner::new("http://example.com:80", TOKEN.into(), "gas", a).is_err());
        assert!(EngineSigner::new("http://127.0.0.1:x", TOKEN.into(), "gas", a).is_err());
        assert!(EngineSigner::new("http://127.0.0.1:5000", "short".into(), "gas", a).is_err());
        assert!(EngineSigner::new("http://127.0.0.1:5000", TOKEN.into(), "owner", a).is_err());
        assert!(!format!("{:?}", EngineSigner::new("http://127.0.0.1:5000", TOKEN.into(), "gas", a).unwrap()).contains(TOKEN));
    }
}
