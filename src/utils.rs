use std::net::{TcpListener, SocketAddr, IpAddr, Ipv4Addr};
use log::{info, warn};
use thiserror::Error;
use rand::Rng;

#[derive(Error, Debug)]
pub enum UtilsError {
    #[error("Network error: {0}")]
    NetworkError(String),
}

/// Find an available port, starting from the preferred port and incrementing if not available
/// 
/// # Arguments
/// * `preferred_port` - The initial port to try
/// * `max_attempts` - Maximum number of ports to try after the preferred port
/// 
/// # Returns
/// * `Result<u16, UtilsError>` - The available port or an error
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
/// # Arguments
/// * `min` - Minimum port number (inclusive)
/// * `max` - Maximum port number (inclusive)
/// 
/// # Returns
/// * `Result<u16, UtilsError>` - A random port or an error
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



#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_available_port() {
        let port = find_available_port(8080, Some(10)).unwrap();
        assert!(port >= 8080 && port < 8090);
    }
}
