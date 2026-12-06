use std::{num::NonZeroU64, time::Duration};

const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;

/// Tam sayı kredisi, sık aralıklı denemelerde kesirli baytları korur.
#[derive(Debug)]
pub struct TokenBucket {
    rate: NonZeroU64,
    capacity: u128,
    credit: u128,
    updated_at: Duration,
}

impl TokenBucket {
    pub fn new(rate: NonZeroU64, burst_bytes: NonZeroU64, now: Duration) -> Self {
        let capacity = u128::from(burst_bytes.get()) * NANOSECONDS_PER_SECOND;
        Self {
            rate,
            capacity,
            credit: capacity,
            updated_at: now,
        }
    }

    pub fn try_consume(&mut self, bytes: u64, now: Duration) -> bool {
        if let Some(elapsed) = now.checked_sub(self.updated_at) {
            let refill = elapsed.as_nanos().saturating_mul(self.rate.get().into());
            self.credit = self.capacity.min(self.credit.saturating_add(refill));
            self.updated_at = now;
        }
        let cost = u128::from(bytes) * NANOSECONDS_PER_SECOND;
        if let Some(left) = self.credit.checked_sub(cost) {
            self.credit = left;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bucket(rate: u64, burst: u64) -> TokenBucket {
        TokenBucket::new(
            rate.try_into().unwrap(),
            burst.try_into().unwrap(),
            Duration::ZERO,
        )
    }

    #[test]
    fn burst_and_fractional_refill() {
        let mut bucket = bucket(2, 3);
        assert!(bucket.try_consume(3, Duration::ZERO));
        assert!(!bucket.try_consume(1, Duration::from_millis(250)));
        assert!(bucket.try_consume(1, Duration::from_millis(500)));
        assert!(!bucket.try_consume(1, Duration::from_millis(500)));
    }

    #[test]
    fn refill_is_capped_and_failed_consumption_preserves_credit() {
        let mut bucket = bucket(10, 10);
        assert!(bucket.try_consume(10, Duration::ZERO));
        assert!(!bucket.try_consume(11, Duration::MAX));
        assert!(bucket.try_consume(10, Duration::MAX));
    }

    #[test]
    fn backward_time_does_not_refill_twice() {
        let mut bucket = bucket(5, 5);
        assert!(bucket.try_consume(5, Duration::from_secs(2)));
        assert!(!bucket.try_consume(1, Duration::from_secs(1)));
        assert!(!bucket.try_consume(1, Duration::from_secs(2)));
    }
}
