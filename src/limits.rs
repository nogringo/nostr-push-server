use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Past this many tracked networks, those with nothing to remember are forgotten.
const MAX_TRACKED: usize = 10_000;

/// Lets `capacity` through at once, then one every `refill`.
#[derive(Debug, Clone, Copy)]
pub struct Rate {
    pub capacity: u32,
    pub refill: Duration,
}

impl Rate {
    pub fn per_minute(count: u32) -> Self {
        Self {
            capacity: count,
            refill: Duration::from_secs(60) / count.max(1),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    pub fn full(rate: Rate, now: Instant) -> Self {
        Self {
            tokens: rate.capacity.into(),
            at: now,
        }
    }

    fn level(&self, rate: Rate, now: Instant) -> f64 {
        let refilled =
            now.saturating_duration_since(self.at).as_secs_f64() / rate.refill.as_secs_f64();
        (self.tokens + refilled).min(rate.capacity.into())
    }

    pub fn take(&mut self, rate: Rate, now: Instant) -> bool {
        self.tokens = self.level(rate, now);
        self.at = now;
        let allowed = self.tokens >= 1.0;
        if allowed {
            self.tokens -= 1.0;
        }
        allowed
    }

    /// A full bucket is the same as a new one.
    pub fn is_full(&self, rate: Rate, now: Instant) -> bool {
        self.level(rate, now) >= rate.capacity.into()
    }
}

/// Counts per address, or per /64 network in IPv6, where one client has them all. In memory only.
pub struct AddressLimiter {
    rate: Rate,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl AddressLimiter {
    pub fn new(rate: Rate) -> Self {
        Self {
            rate,
            buckets: Mutex::default(),
        }
    }

    pub fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap();
        if buckets.len() >= MAX_TRACKED {
            buckets.retain(|_, bucket| !bucket.is_full(self.rate, now));
        }
        buckets
            .entry(network_of(ip))
            .or_insert_with(|| Bucket::full(self.rate, now))
            .take(self.rate, now)
    }
}

/// One client has all the addresses of an IPv6 /64 network.
pub fn network_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((ip.to_bits() >> 64 << 64).into()),
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_a_burst_then_refills() {
        let rate = Rate {
            capacity: 20,
            refill: Duration::from_secs(15),
        };
        let start = Instant::now();
        let mut bucket = Bucket::full(rate, start);
        // 1000 events in a minute
        let allowed = (0..1000)
            .filter(|i| bucket.take(rate, start + Duration::from_millis(i * 60)))
            .count();
        assert_eq!(allowed, 23);
        assert!(!bucket.is_full(rate, start + Duration::from_secs(60)));
        assert!(bucket.is_full(rate, start + Duration::from_secs(400)));
    }

    #[test]
    fn counts_an_ipv6_network_as_one() {
        let limiter = AddressLimiter::new(Rate::per_minute(1));
        let now = Instant::now();
        assert!(limiter.allow("2001:db8:0:1::1".parse().unwrap(), now));
        assert!(!limiter.allow("2001:db8:0:1:ffff::2".parse().unwrap(), now));
        assert!(limiter.allow("2001:db8:0:2::1".parse().unwrap(), now));
        assert!(limiter.allow("192.0.2.1".parse().unwrap(), now));
        assert!(!limiter.allow("::ffff:192.0.2.1".parse().unwrap(), now));
    }
}
