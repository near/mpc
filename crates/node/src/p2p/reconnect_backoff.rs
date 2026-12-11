use backon::{BackoffBuilder, ExponentialBackoff, ExponentialBuilder};
use std::time::Duration;

pub(super) const MIN_RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// Jitter can stretch a delay up to twice this. Kept short because a recovered peer stays
/// unreachable for outgoing messages until the next dial.
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(10);

/// Delays between outbound dials to one peer, so an offline peer is not dialed every second.
pub(super) struct ReconnectBackoff {
    builder: ExponentialBuilder,
    delays: ExponentialBackoff,
}

impl ReconnectBackoff {
    pub(super) fn new() -> Self {
        Self::from_builder(Self::builder().with_jitter())
    }

    fn builder() -> ExponentialBuilder {
        ExponentialBuilder::default()
            .with_min_delay(MIN_RECONNECT_DELAY)
            .with_max_delay(MAX_RECONNECT_DELAY)
            .without_max_times()
    }

    fn from_builder(builder: ExponentialBuilder) -> Self {
        Self {
            builder,
            delays: builder.build(),
        }
    }

    pub(super) fn next_delay(&mut self) -> Duration {
        // `without_max_times` makes the iterator endless, so the fallback is never used.
        self.delays.next().unwrap_or(MAX_RECONNECT_DELAY)
    }

    pub(super) fn reset(&mut self) {
        self.delays = self.builder.build();
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{MAX_RECONNECT_DELAY, MIN_RECONNECT_DELAY, ReconnectBackoff};
    use std::time::Duration;

    fn backoff_without_jitter() -> ReconnectBackoff {
        ReconnectBackoff::from_builder(ReconnectBackoff::builder())
    }

    fn take_delays(backoff: &mut ReconnectBackoff, count: usize) -> Vec<Duration> {
        (0..count).map(|_| backoff.next_delay()).collect()
    }

    #[test]
    fn reconnect_backoff__should_double_delay_up_to_max() {
        // Given
        let mut backoff = backoff_without_jitter();

        // When
        let delays = take_delays(&mut backoff, 7);

        // Then
        let expected: Vec<Duration> = [1, 2, 4, 8, 10, 10, 10]
            .into_iter()
            .map(Duration::from_secs)
            .collect();
        assert_eq!(delays, expected);
    }

    #[test]
    fn reconnect_backoff__should_restart_from_min_delay_after_reset() {
        // Given
        let mut backoff = backoff_without_jitter();
        take_delays(&mut backoff, 5);

        // When
        backoff.reset();

        // Then
        assert_eq!(backoff.next_delay(), MIN_RECONNECT_DELAY);
    }

    #[test]
    fn reconnect_backoff__should_keep_jittered_delays_within_twice_the_bounds() {
        // Given
        let mut backoff = ReconnectBackoff::new();

        // When
        let delays = take_delays(&mut backoff, 50);

        // Then
        let out_of_bounds: Vec<Duration> = delays
            .into_iter()
            .filter(|delay| *delay < MIN_RECONNECT_DELAY || *delay >= 2 * MAX_RECONNECT_DELAY)
            .collect();
        assert_eq!(out_of_bounds, Vec::<Duration>::new());
    }
}
