use crate::primitives::Heartbeat;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OutstandingEcho {
    nonce: u64,
    sent_at: Instant,
    deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoStatus {
    Accepted { nonce: u64, rtt: Duration },
    Expired { nonce: u64, elapsed: Duration },
    Failed,
}

impl EchoStatus {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Accepted { .. } => "succeeded",
            Self::Expired { .. } => "expired",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegisterEchoError {
    #[error("max outstanding echoes reached: {0}")]
    CapacityExceeded(usize),
    #[error("echo deadline overflowed Instant")]
    DeadlineOverflow,
}

#[derive(Debug)]
pub struct EchoTracker {
    next_nonce: u64,
    outstanding: Vec<OutstandingEcho>,
    max_outstanding: usize,
}

impl EchoTracker {
    pub fn new(max_outstanding: usize) -> Self {
        let capacity = max_outstanding.max(1);
        Self {
            next_nonce: 1,
            outstanding: Vec::with_capacity(capacity),
            max_outstanding: capacity,
        }
    }

    pub fn register_echo(
        &mut self,
        sent_at: Instant,
        timeout: Duration,
    ) -> Result<Heartbeat, RegisterEchoError> {
        if self.outstanding.len() >= self.max_outstanding {
            return Err(RegisterEchoError::CapacityExceeded(self.max_outstanding));
        }
        let deadline = sent_at
            .checked_add(timeout)
            .ok_or(RegisterEchoError::DeadlineOverflow)?;
        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.wrapping_add(1);
        self.outstanding.push(OutstandingEcho {
            nonce,
            sent_at,
            deadline,
        });
        Ok(Heartbeat { nonce })
    }

    pub fn receive_ack(&mut self, ack: Heartbeat, now: Instant) -> EchoStatus {
        let Some(index) = self.outstanding.iter().position(|e| e.nonce == ack.nonce) else {
            return EchoStatus::Failed;
        };
        let echo = self.outstanding[index];
        let elapsed = now.saturating_duration_since(echo.sent_at);
        if now > echo.deadline {
            EchoStatus::Expired {
                nonce: echo.nonce,
                elapsed,
            }
        } else {
            self.outstanding.swap_remove(index);
            EchoStatus::Accepted {
                nonce: echo.nonce,
                rtt: elapsed,
            }
        }
    }

    #[must_use]
    pub fn purge_expired(&mut self, now: Instant) -> Vec<EchoStatus> {
        let mut expired = Vec::new();
        self.outstanding.retain(|echo| {
            if now > echo.deadline {
                expired.push(EchoStatus::Expired {
                    nonce: echo.nonce,
                    elapsed: now.saturating_duration_since(echo.sent_at),
                });
                false
            } else {
                true
            }
        });
        expired
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use crate::network::echo_tracker::{EchoStatus, EchoTracker, RegisterEchoError};
    use crate::primitives::Heartbeat;
    use std::time::Duration;
    use tokio::time::Instant;

    const TIMEOUT: Duration = Duration::from_secs(1);
    const TICK: Duration = Duration::from_nanos(1);

    #[test]
    fn receive_ack__should_show_accepted_till_deadline() {
        // Given
        let mut tracker = EchoTracker::new(1);
        let sent_at = Instant::now();
        let nonce = tracker.register_echo(sent_at, TIMEOUT).unwrap().nonce;

        // When
        let first = tracker.receive_ack(Heartbeat { nonce }, sent_at + TIMEOUT);
        let second = tracker.receive_ack(Heartbeat { nonce }, sent_at + TIMEOUT);

        // Then
        assert_eq!(
            first,
            EchoStatus::Accepted {
                nonce,
                rtt: TIMEOUT
            }
        );
        assert_eq!(second, EchoStatus::Failed);
    }

    #[test]
    fn receive_ack__should_show_expired_after_deadline() {
        // Given
        let mut tracker = EchoTracker::new(1);
        let sent_at = Instant::now();
        let nonce = tracker.register_echo(sent_at, TIMEOUT).unwrap().nonce;

        // When
        let status = tracker.receive_ack(Heartbeat { nonce }, sent_at + TIMEOUT + TICK);

        // Then
        assert_eq!(
            status,
            EchoStatus::Expired {
                nonce,
                elapsed: TIMEOUT + TICK
            }
        );
    }

    #[test]
    fn purge_expired__should_only_purge_expired_echoes() {
        // Given
        let mut tracker = EchoTracker::new(2);
        let start = Instant::now();
        let stale = tracker.register_echo(start, TIMEOUT).unwrap().nonce;
        tracker.register_echo(start + TIMEOUT, TIMEOUT).unwrap();
        let full = tracker.register_echo(start + TIMEOUT, TIMEOUT).err();

        // When
        let expired = tracker.purge_expired(start + TIMEOUT + TICK);

        // Then
        assert_eq!(full, Some(RegisterEchoError::CapacityExceeded(2)));
        assert_eq!(
            expired,
            vec![EchoStatus::Expired {
                nonce: stale,
                elapsed: TIMEOUT + TICK
            }]
        );
        // When
        tracker.register_echo(start + TIMEOUT, TIMEOUT).unwrap();
        // Then
        assert_eq!(
            tracker.register_echo(start + TIMEOUT, TIMEOUT).err(),
            Some(RegisterEchoError::CapacityExceeded(2))
        );
    }

    #[test]
    fn receive_ack__should_leave_expired_echo_for_purge() {
        // Given
        let mut tracker = EchoTracker::new(1);
        let sent_at = Instant::now();
        let nonce = tracker.register_echo(sent_at, TIMEOUT).unwrap().nonce;
        let expired_at = sent_at + TIMEOUT + TICK;

        // When
        let ack_status = tracker.receive_ack(Heartbeat { nonce }, expired_at);
        let purged = tracker.purge_expired(expired_at);

        // Then
        assert_eq!(
            ack_status,
            EchoStatus::Expired {
                nonce,
                elapsed: TIMEOUT + TICK,
            }
        );
        assert_eq!(
            purged,
            vec![EchoStatus::Expired {
                nonce,
                elapsed: TIMEOUT + TICK,
            }]
        );
    }
}
