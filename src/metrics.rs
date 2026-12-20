use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Counts for the whole server: nothing here tells one device from another.
#[derive(Default)]
pub struct Metrics {
    pub subscriptions: Counter,
    pub events: Counter,
    pub duplicates: Counter,
    pub held_back: Counter,
    pub sent: Counter,
    pub gone: Counter,
    pub retried: Counter,
    pub refused: Counter,
    pub given_up: Counter,
    pub overloaded: Counter,
}

#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn add(&self) {
        self.0.fetch_add(1, Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

impl Metrics {
    pub fn render(&self, pending: usize) -> String {
        let counters = [
            (
                "subscriptions_total",
                "Subscriptions asked by apps.",
                &self.subscriptions,
            ),
            ("events_total", "Events announced by relays.", &self.events),
            (
                "duplicates_total",
                "Events already announced for the same device.",
                &self.duplicates,
            ),
            (
                "held_back_total",
                "Events over the rate of their device.",
                &self.held_back,
            ),
            ("sent_total", "Messages push services accepted.", &self.sent),
            (
                "gone_total",
                "Messages for a device its push service no longer knows.",
                &self.gone,
            ),
            (
                "retried_total",
                "Attempts push services did not answer, or asked to repeat.",
                &self.retried,
            ),
            (
                "refused_total",
                "Messages push services refused.",
                &self.refused,
            ),
            (
                "given_up_total",
                "Messages lost after the last attempt.",
                &self.given_up,
            ),
            (
                "overloaded_total",
                "Messages dropped because too many were waiting.",
                &self.overloaded,
            ),
        ];
        let mut text = String::new();
        for (name, help, counter) in counters {
            let _ = writeln!(
                text,
                "# HELP push_server_{name} {help}\n# TYPE push_server_{name} counter"
            );
            let _ = writeln!(text, "push_server_{name} {}", counter.get());
        }
        let _ = writeln!(
            text,
            "# HELP push_server_pending Messages being sent or waiting for another attempt."
        );
        let _ = writeln!(
            text,
            "# TYPE push_server_pending gauge\npush_server_pending {pending}"
        );
        text
    }
}
