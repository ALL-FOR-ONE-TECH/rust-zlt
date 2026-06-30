#![allow(dead_code, unused_imports, unused_variables, unused_comparisons)]
//! # Tunnel Manager — Ngrok-only
//!
//! Single-provider tunnel management via ngrok.
//! All external-binary providers (cloudflared, localtunnel, serveo/ssh) have
//! been removed — spawning child processes triggers EDR process-creation events.
//!
//! ## Production note: hide console window
//!
//! When spawning any child process on Windows, always add the flag below to
//! suppress the console window (currently commented for debug visibility):
//!
//! ```rust
//! // On Windows: hide the console window completely
//! // DEV MODE: commented out to show ngrok/tunnel output in terminal
//! // #[cfg(target_os = "windows")]
//! // {
//! //     use std::os::windows::process::CommandExt;
//! //     cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
//! // }
//! ```

use async_trait::async_trait;
use log::{info, warn, error};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Result type for tunnel operations.
pub type TunnelResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

// ═══════════════════════════════════════════════════════════════════
// PROVIDER TRAIT
// ═══════════════════════════════════════════════════════════════════

/// Trait for tunnel provider implementations.
#[async_trait]
pub trait TunnelProvider: Send + Sync {
    /// Create a tunnel to the specified local port.
    async fn create_tunnel(&self, local_port: u16) -> TunnelResult<String>;

    /// Check if the tunnel is still alive.
    async fn is_alive(&self) -> bool;

    /// Get the provider name.
    fn get_name(&self) -> &str;

    /// Cleanup/stop the tunnel.
    async fn cleanup(&self) -> TunnelResult<()> {
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════════
// NGROK PROVIDER
// ═══════════════════════════════════════════════════════════════════

/// Ngrok tunnel provider — sole provider.
pub struct NgrokProvider {
    api_endpoint: String,
}

impl NgrokProvider {
    pub fn new() -> Self {
        Self {
            api_endpoint: "http://127.0.0.1:4040/api/tunnels".to_string(),
        }
    }
}

impl Default for NgrokProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TunnelProvider for NgrokProvider {
    async fn create_tunnel(&self, local_port: u16) -> TunnelResult<String> {
        info!("Creating ngrok tunnel for port {}", local_port);

        use crate::network::ngrok::setup_ngrok_tunnel;
        let url = setup_ngrok_tunnel(local_port).await;

        if url.is_empty() {
            return Err("Ngrok tunnel creation failed — is ngrok running?".into());
        }

        Ok(url)
    }

    async fn is_alive(&self) -> bool {
        match reqwest::get(&self.api_endpoint).await {
            Ok(response) => response.status().is_success(),
            Err(_) => false,
        }
    }

    fn get_name(&self) -> &str {
        "ngrok"
    }
}

// ═══════════════════════════════════════════════════════════════════
// TUNNEL MANAGER
// ═══════════════════════════════════════════════════════════════════

/// Tunnel manager — single provider (ngrok).
///
/// Previously supported cloudflared/localtunnel/serveo failover. Those were
/// removed because spawning `cloudflared.exe`, `lt.exe`, and `ssh.exe` child
/// processes triggers ETW process-creation events visible to every EDR.
pub struct TunnelManager {
    providers:               Vec<Box<dyn TunnelProvider>>,
    current_provider_index:  Arc<RwLock<usize>>,
    current_url:             Arc<RwLock<String>>,
}

impl TunnelManager {
    /// Create tunnel manager with ngrok as the sole provider.
    pub fn new() -> Self {
        Self {
            providers: vec![
                Box::new(NgrokProvider::new()),
            ],
            current_provider_index: Arc::new(RwLock::new(0)),
            current_url:            Arc::new(RwLock::new(String::new())),
        }
    }

    /// Try all providers until one succeeds.
    /// With a single provider this is a direct call — the loop handles future
    /// provider additions without changing call sites.
    pub async fn create_tunnel_resilient(&self, local_port: u16) -> TunnelResult<String> {
        let mut last_error = None;

        for (index, provider) in self.providers.iter().enumerate() {
            info!("Attempting tunnel via {}", provider.get_name());

            match provider.create_tunnel(local_port).await {
                Ok(url) => {
                    *self.current_provider_index.write().await = index;
                    *self.current_url.write().await = url.clone();
                    info!("✓ Tunnel established via {}: {}", provider.get_name(), url);
                    return Ok(url);
                }
                Err(e) => {
                    warn!("✗ {} failed: {}", provider.get_name(), e);
                    last_error = Some(e);
                    continue;
                }
            }
        }

        error!("All tunnel providers failed");
        Err(last_error.unwrap_or_else(|| "All tunnel providers failed".into()))
    }

    /// Get the current tunnel URL.
    pub async fn get_current_url(&self) -> String {
        self.current_url.read().await.clone()
    }

    /// Get the current provider name.
    pub async fn get_current_provider(&self) -> String {
        let index = *self.current_provider_index.read().await;
        self.providers
            .get(index)
            .map(|p| p.get_name().to_string())
            .unwrap_or_else(|| "none".to_string())
    }

    /// Check if current tunnel is alive.
    pub async fn is_tunnel_alive(&self) -> bool {
        let index = *self.current_provider_index.read().await;
        if let Some(provider) = self.providers.get(index) {
            provider.is_alive().await
        } else {
            false
        }
    }

    /// Cleanup current tunnel and reset ngrok session.
    pub async fn cleanup(&self) -> TunnelResult<()> {
        let index = *self.current_provider_index.read().await;
        if let Some(provider) = self.providers.get(index) {
            provider.cleanup().await?;
        }
        // Reset ngrok session — dead TLS connections must not persist
        crate::network::ngrok::reset_session().await;
        Ok(())
    }
}

impl Default for TunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

// ═══════════════════════════════════════════════════════════════════
// HELPERS
// ═══════════════════════════════════════════════════════════════════

/// Extract the first `https://` URL from a line of text.
fn extract_url_from_line(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let url_part = &line[start..];
    let end = url_part
        .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .unwrap_or(url_part.len());
    Some(url_part[..end].to_string())
}

// ═══════════════════════════════════════════════════════════════════
// TESTS
// ═══════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_url() {
        let line = "Your tunnel is at https://abc123.trycloudflare.com";
        let url = extract_url_from_line(line);
        assert_eq!(url, Some("https://abc123.trycloudflare.com".to_string()));
    }

    #[test]
    fn test_extract_url_with_trailing_space() {
        let line = "URL: https://xyz.ngrok.io some extra text";
        let url = extract_url_from_line(line);
        assert_eq!(url, Some("https://xyz.ngrok.io".to_string()));
    }

    #[tokio::test]
    async fn test_tunnel_manager_ngrok_only() {
        let manager = TunnelManager::new();
        // Must have exactly one provider
        assert_eq!(manager.providers.len(), 1);
        assert_eq!(manager.providers[0].get_name(), "ngrok");
    }

    #[tokio::test]
    async fn test_get_current_provider_default() {
        let manager = TunnelManager::new();
        // Before any tunnel is created, index 0 = ngrok
        assert_eq!(manager.get_current_provider().await, "ngrok");
    }
}
