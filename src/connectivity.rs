//! ZTL's Network Watchdog - Always Keeping You Connected!
//! 
//! Think of this module as your personal network guardian angel. It's constantly checking
//! if you're still connected to the internet, and if something goes wrong, it jumps into
//! action to get you back online. No more wondering "Why did my tunnel stop working?"
//! 
//! ## Why Do We Need This?
//! 
//! The internet can be unreliable. WiFi drops out, ISPs have hiccups, your laptop goes
//! to sleep and wakes up on a different network. When that happens, your ngrok tunnel
//! usually breaks and you lose access to your ZTL server. That's where this module
//! comes to the rescue!
//! 
//! ## How We Monitor Your Connection
//! 
//! We use a multi-layered detective approach:
//! * **DNS Checks**: Can we still resolve domain names? (Tests Cloudflare, Google, OpenDNS)
//! * **Endpoint Tests**: Can we actually reach websites like Google and GitHub?
//! * **Tunnel Health**: Is your ngrok tunnel still responding to requests?
//! * **Smart Recovery**: When something breaks, we automatically fix it!
//! 
//! ## The Smart Reconnection System
//! 
//! When we detect a problem, we don't panic. Instead, we:
//! 1. Wait a moment to see if it's just a temporary glitch
//! 2. Try to reconnect with exponential backoff (start fast, slow down if it keeps failing)
//! 3. Send you a Telegram notification when we're back online
//! 4. Rate-limit notifications so we don't spam you (max 1 every 5 minutes)
//! 
//! It's like having a really smart friend who fixes your internet connection while you sleep!

use std::time::Duration;
use tokio::time::sleep;
use log::{info, error, warn};
use reqwest::Client;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpStream;
use futures::future::join_all;
use crate::notification::{NotificationSystem, TelegramNotifier};
use crate::ngrok::setup_ngrok_tunnel;

/// Default interval between connectivity checks (in seconds)
const CHECK_INTERVAL: u64 = 30;

/// Timeout for connectivity tests (in seconds)
const CONNECTIVITY_TEST_TIMEOUT: u64 = 2;

/// Maximum number of reconnection attempts
const MAX_RETRIES: u32 = 5;

/// Manages network connectivity monitoring and tunnel maintenance
pub struct ConnectivityMonitor {
    port: u16,
    client: Client,
    current_url: Option<String>,
    is_monitoring: Arc<AtomicBool>,
}

impl ConnectivityMonitor {
    /// Creates a new ConnectivityMonitor instance
    /// 
    /// # Arguments
    /// 
    /// * `port` - The port number to monitor and tunnel
    pub fn new(port: u16) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(CONNECTIVITY_TEST_TIMEOUT))
            .pool_idle_timeout(Some(Duration::from_secs(60)))
            .pool_max_idle_per_host(1)
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            port,
            client,
            current_url: None,
            is_monitoring: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Performs a quick DNS connectivity check
    /// 
    /// Tests connectivity to multiple DNS servers:
    /// * Cloudflare (1.1.1.1)
    /// * Google (8.8.8.8)
    /// * OpenDNS (208.67.222.222)
    async fn check_dns_connectivity() -> bool {
        let dns_servers = [
            ("1.1.1.1", 53),  // Cloudflare
            ("8.8.8.8", 53),  // Google
            ("208.67.222.222", 53),  // OpenDNS
        ];

        for (host, port) in dns_servers.iter() {
            if TcpStream::connect((*host, *port)).await.is_ok() {
                return true;
            }
        }
        false
    }

    /// Checks if a specific endpoint is reachable
    /// 
    /// # Arguments
    /// 
    /// * `client` - The HTTP client to use
    /// * `url` - The URL to check
    async fn check_endpoint(client: &Client, url: &str) -> bool {
        match client.get(url).timeout(Duration::from_secs(1)).send().await {
            Ok(response) => response.status().is_success(),
            Err(_) => false,
        }
    }

    /// Checks internet connectivity using multiple methods
    /// 
    /// 1. DNS connectivity check
    /// 2. Multiple endpoint checks in parallel
    /// 
    /// # Returns
    /// 
    /// Returns true if any connectivity check succeeds
    async fn check_internet_connection(&self) -> bool {
        // First try quick DNS check
        if !Self::check_dns_connectivity().await {
            return false;
        }

        // If DNS is available, check multiple endpoints concurrently
        let test_endpoints = vec![
            "https://1.1.1.1",
            "https://8.8.8.8",
            "https://www.google.com",
            "https://api.github.com",
        ];

        let client = &self.client;
        let checks: Vec<_> = test_endpoints
            .iter()
            .map(|url| Self::check_endpoint(client, url))
            .collect();

        // Run all checks concurrently and return true if any succeed
        let results = join_all(checks).await;
        results.into_iter().any(|result| result)
    }

    /// Attempts to reconnect the ngrok tunnel with exponential backoff
    /// 
    /// # Returns
    /// 
    /// Returns Ok with the new URL on success, or Err with an error message
    async fn reconnect_ngrok(&mut self) -> Result<String, String> {
        info!("Attempting to reconnect ngrok tunnel...");
        
        for retry in 1..=MAX_RETRIES {
            if !self.is_monitoring.load(Ordering::Relaxed) {
                return Err("Monitoring stopped".to_string());
            }

            match setup_ngrok_tunnel(self.port).await {
                url if !url.is_empty() => {
                    info!("Successfully reconnected ngrok tunnel on attempt {}", retry);
                    self.current_url = Some(url.clone());
                    return Ok(url);
                }
                _ => {
                    warn!("Reconnection attempt {} failed, retrying...", retry);
                    let backoff = std::cmp::min(30, retry as u64 * 5);
                    sleep(Duration::from_secs(backoff)).await;
                }
            }
        }
        
        Err("Failed to reconnect ngrok tunnel after maximum retries".to_string())
    }

    /// Sends a reconnection notification with rate limiting
    /// 
    /// Notifications are limited to one per 5 minutes to avoid spam.
    /// 
    /// # Arguments
    /// 
    /// * `new_url` - The new tunnel URL to include in the notification
    async fn send_reconnection_notification(&self, new_url: &str) {
        static LAST_NOTIFICATION: AtomicU64 = AtomicU64::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        
        let last = LAST_NOTIFICATION.load(Ordering::Relaxed);
        if now - last < 300 { // Rate limit: 1 notification per 5 minutes
            return;
        }
        
        let notifier = TelegramNotifier;
        let message = format!("🔄 Connection Restored\n🌐 New URL: {}", new_url);
        
        if let Err(e) = notifier.send_notification(&message).await {
            error!("Failed to send reconnection notification: {}", e);
        } else {
            LAST_NOTIFICATION.store(now, Ordering::Relaxed);
        }
    }

    /// Starts the connectivity monitoring loop
    /// 
    /// Continuously monitors internet connectivity and ngrok tunnel status.
    /// Automatically attempts reconnection when issues are detected.
    pub async fn start_monitoring(&mut self) {
        info!("Starting connectivity monitoring...");
        let mut was_disconnected = false;
        let monitoring = self.is_monitoring.clone();

        while monitoring.load(Ordering::Relaxed) {
            let is_connected = self.check_internet_connection().await;

            match (is_connected, was_disconnected) {
                (true, true) => {
                    info!("Internet connection restored, attempting to reconnect ngrok...");
                    match self.reconnect_ngrok().await {
                        Ok(new_url) => {
                            self.send_reconnection_notification(&new_url).await;
                            was_disconnected = false;
                        }
                        Err(e) => {
                            error!("Failed to reconnect: {}", e);
                        }
                    }
                }
                (false, false) => {
                    warn!("Internet connection lost, waiting for restoration...");
                    was_disconnected = true;
                }
                (true, false) => {
                    if let Some(url) = &self.current_url {
                        if let Err(_) = self.client.get(url).send().await {
                            warn!("Ngrok tunnel appears to be down, attempting to reconnect...");
                            if let Ok(new_url) = self.reconnect_ngrok().await {
                                self.send_reconnection_notification(&new_url).await;
                            }
                        }
                    }
                }
                (false, true) => {
                    warn!("Internet connection still unavailable...");
                }
            }

            sleep(Duration::from_secs(CHECK_INTERVAL)).await;
        }
    }

    /// Stops the connectivity monitoring
    #[allow(dead_code)]
    pub fn stop_monitoring(&self) {
        self.is_monitoring.store(false, Ordering::Relaxed);
    }
} 