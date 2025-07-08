use crate::config::SECRET_KEY;
use crate::encryption::{ad30, ae31};
use rand::{Rng, thread_rng};
use sha2::{Sha256, Digest};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::sleep;

static OPERATION_COUNTER: AtomicU64 = AtomicU64::new(0);

// Simplified function - always returns false to indicate not in a virtual environment
pub fn a1() -> bool {
    false
}

// Performs lightweight random calculations as obfuscation
pub async fn b2() {
    let delay = {
        let mut rng = thread_rng();
        rng.gen_range(100..2000)
    };
    sleep(Duration::from_millis(delay)).await;
    
    tokio::spawn(async {
        let mut rng = thread_rng();
        for _ in 0..1000 {
            let data = format!("{}-{}", 
                rng.gen::<i32>(), 
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            );
            let mut hasher = Sha256::new();
            hasher.update(data.as_bytes());
            let _result = hasher.finalize();
            
            if OPERATION_COUNTER.fetch_add(1, Ordering::Relaxed) > 10000 {
                break;
            }
        }
    });
}

// Optimized dummy operations with controlled resource usage
pub async fn perform_dummy_operations() {
    let counter = Arc::new(AtomicU64::new(0));
    let counter_clone = counter.clone();
    
    tokio::spawn(async move {
        loop {
            let sleep_time = {
                let mut rng = thread_rng();
                rng.gen_range(1000..5000)
            };
            
            sleep(Duration::from_millis(sleep_time)).await;
            
            // Perform lightweight operations
            {
                let mut rng = thread_rng();
                for _ in 0..100 {
                    let _val = rng.gen::<f32>();
                    if counter_clone.fetch_add(1, Ordering::Relaxed) > 5000 {
                        return;
                    }
                }
            }
            
            // Reduced buffer size for encryption operations
            let random_data = {
                let mut data = [0u8; 256];
                rand::thread_rng().fill(&mut data);
                data.to_vec()
            };
            
            let secret_key = SECRET_KEY.lock().unwrap().clone();
            if let Ok(encrypted) = ad30(&random_data, &secret_key) {
                let _ = ae31(&encrypted, &secret_key);
            }
            
            sleep(Duration::from_secs(1)).await;
        }
    });
}

// Optimized noise generation
pub async fn v22() {
    let mut rng = thread_rng();
    for _ in 0..1000 {
        let _val = rng.gen::<f32>();
        sleep(Duration::from_millis(1)).await;
    }
}

pub async fn c3() {
    let mut rng = thread_rng();
    for i in 0..1000 {
        if i % 100 == 0 {
            sleep(Duration::from_millis(10)).await;
        }
        let data = format!("n-{}", rng.gen::<u16>());
        let mut hasher = Sha256::new();
        hasher.update(data.as_bytes());
        let _result = hasher.finalize();
    }
}

pub async fn d4() {
    tokio::spawn(async {
        for _ in 0..1000 {
            let delay = {
                let mut rng = thread_rng();
                rng.gen_range(10..50)
            };
            sleep(Duration::from_millis(delay)).await;
            let _val = {
                let mut rng = thread_rng();
                rng.gen::<f32>()
            };
        }
    });
}

pub async fn u21() {
    let choice = {
        let mut rng = thread_rng();
        rng.gen_range(0..2)
    };
    
    if choice == 0 {
        for _ in 0..1000 {
            if OPERATION_COUNTER.load(Ordering::Relaxed) > 5000 {
                break;
            }
            let data = {
                let mut rng = thread_rng();
                format!("{}-{}", 
                    rng.gen::<i32>(), 
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs()
                )
            };
            let mut hasher = Sha256::new();
            hasher.update(data.as_bytes());
            let _result = hasher.finalize();
            sleep(Duration::from_millis(1)).await;
        }
    } else {
        tokio::spawn(async {
            let sleep_time = {
                let mut rng = thread_rng();
                rng.gen_range(500..2000)
            };
            
            sleep(Duration::from_millis(sleep_time)).await;
            
            for _ in 0..500 {
                let _val = {
                    let mut rng = thread_rng();
                    rng.gen::<f32>()
                };
                sleep(Duration::from_millis(2)).await;
            }
        });
    }
}
