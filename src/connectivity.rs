use std::time::Duration;
use tokio::time::sleep;
use log::{info, error, warn};
use reqwest::Client;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use crate::notification::{NotificationSystem, TelegramNotifier};
use crate::ngrok::setup_ngrok_tunnel;

const CHECK_INTERVAL: u64 = 30; // Increased check interval to 30 seconds
const CONNECTIVITY_TEST_TIMEOUT: u64 = 5; // 5 seconds timeout for connectivity test
const MAX_RETRIES: u32 = 5; // Reduced maximum retries

pub struct ConnectivityMonitor {
    port: u16,
    client: Client,
    current_url: Option<String>,
    is_monitoring: Arc<AtomicBool>,
}

impl ConnectivityMonitor {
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

    /// Check if internet connection is available
    async fn check_internet_connection(&self) -> bool {
        let test_urls = [
            "https://1.1.1.1",
            "https://8.8.8.8",
        ];

        for url in test_urls.iter() {
            match self.client.get(*url).send().await {
                Ok(response) => {
                    if response.status().is_success() {
                        return true;
                    }
                }
                Err(_) => continue,
            }
        }
        false
    }

    /// Attempt to reconnect ngrok tunnel with exponential backoff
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

    /// Send reconnection notification with rate limiting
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

    /// Start monitoring connectivity and handle reconnection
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

    pub fn stop_monitoring(&self) {
        self.is_monitoring.store(false, Ordering::Relaxed);
    }
} 