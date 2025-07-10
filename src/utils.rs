//! Utility Module
//! 
//! This module provides various utility functions used throughout the application.
//! Currently, it focuses on network-related utilities, particularly port management
//! and availability checking.
//! 
//! # Features
//! 
//! * Dynamic port allocation
//! * Port availability checking
//! * Random port generation
//! * Error handling for network operations
//! 
//! # Usage
//! 
//! The module is primarily used during application startup to:
//! 1. Find available ports for the HTTP server
//! 2. Handle port conflicts gracefully
//! 3. Generate random ports when needed
//! 4. Provide detailed error information

use std::net::{TcpListener, SocketAddr, IpAddr, Ipv4Addr};
use log::{info, warn};
use thiserror::Error;
use rand::Rng;

/// Errors that can occur in utility operations
#[derive(Error, Debug)]
pub enum UtilsError {
    /// Network-related errors (port binding, connection, etc.)
    #[error("Network error: {0}")]
    NetworkError(String),
}

/// Find an available port, starting from the preferred port and incrementing if not available
/// 
/// This function will:
/// 1. Try the preferred port first
/// 2. If busy, increment and try next port
/// 3. After max attempts, try a random high port
/// 4. Log port changes and failures
/// 
/// # Arguments
/// 
/// * `preferred_port` - The initial port to try
/// * `max_attempts` - Maximum number of ports to try after the preferred port
/// 
/// # Returns
/// 
/// * `Result<u16, UtilsError>` - The available port or an error
/// 
/// # Example
/// 
/// ```
/// let port = find_available_port(8080, Some(10))?;
/// println!("Found available port: {}", port);
/// ```
pub fn find_available_port(preferred_port: u16, max_attempts: Option<u16>) -> Result<u16, UtilsError> {
    let mut port = preferred_port;
    let max_attempts = max_attempts.unwrap_or(100);
    
    for attempt in 0..max_attempts {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), port);
        match TcpListener::bind(addr) {
            Ok(_) => {
                if attempt > 0 {
                    info!("Port {} was busy, using port {} instead", preferred_port, port);
                }
                return Ok(port);
            },
            Err(e) => {
                warn!("Port {} is not available: {}", port, e);
                port = port.wrapping_add(1);
            }
        }
    }
    
    // If all attempts failed, try a random high port
    let random_port = generate_random_port(49152, 65535)?;
    info!("Could not find available port after {} attempts, using random port {}", max_attempts, random_port);
    Ok(random_port)
}

/// Generate a random port within a specified range
/// 
/// This function will:
/// 1. Generate a random port in the given range
/// 2. Verify the port is available
/// 3. Return the port or an error
/// 
/// # Arguments
/// 
/// * `min` - Minimum port number (inclusive)
/// * `max` - Maximum port number (inclusive)
/// 
/// # Returns
/// 
/// * `Result<u16, UtilsError>` - A random available port or an error
/// 
/// # Example
/// 
/// ```
/// let port = generate_random_port(49152, 65535)?;
/// println!("Generated random port: {}", port);
/// ```
pub fn generate_random_port(min: u16, max: u16) -> Result<u16, UtilsError> {
    if min >= max {
        return Err(UtilsError::NetworkError("Invalid port range".to_string()));
    }
    
    let mut rng = rand::thread_rng();
    let port = rng.gen_range(min..=max);
    
    // Verify the port is available
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), port);
    match TcpListener::bind(addr) {
        Ok(_) => Ok(port),
        Err(e) => Err(UtilsError::NetworkError(format!("Random port {} is not available: {}", port, e))),
    }
}

/// Unit tests for utility functions
#[cfg(test)]
mod tests {
    use super::*;

    /// Test that find_available_port returns a valid port
    #[test]
    fn test_find_available_port() {
        let port = find_available_port(8080, Some(10)).unwrap();
        assert!(port >= 8080 && port < 8090);
    }
}
