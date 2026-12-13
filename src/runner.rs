//! The collector thread (§10.1): samples on its own thread and sends
//! snapshots over a channel, so the UI never blocks on the platform.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender};

use crate::collector::Collector;
use crate::snapshot::{Capabilities, Snapshot};

pub enum Event {
    Sample(Box<Snapshot>),
    Error(String),
}

pub struct Runner {
    pub rx: Receiver<Event>,
    pub caps: Capabilities,
    pub describe: String,
    paused: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    interval_ms: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl Runner {
    pub fn start(mut collector: Box<dyn Collector>, interval_ms: u64) -> Self {
        let (tx, rx): (Sender<Event>, Receiver<Event>) = crossbeam_channel::bounded(4);
        let paused = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let interval = Arc::new(AtomicU64::new(interval_ms));
        let caps = collector.capabilities();
        let describe = collector.describe();
        let (p, s, iv) = (paused.clone(), stop.clone(), interval.clone());
        let handle = std::thread::Builder::new()
            .name("collector".into())
            .spawn(move || {
                let paced = collector.paced();
                while !s.load(Ordering::Relaxed) {
                    let started = Instant::now();
                    let ev = match collector.sample() {
                        Ok(snap) => Event::Sample(Box::new(snap)),
                        Err(e) => Event::Error(format!("{e:#}")),
                    };
                    let fatal = matches!(&ev, Event::Error(e) if e.contains("fixture exhausted"));
                    // While paused (`p`), keep sampling (so counters stay a
                    // baseline) but do not deliver.
                    if !p.load(Ordering::Relaxed) && tx.send(ev).is_err() {
                        return;
                    }
                    if fatal {
                        return;
                    }
                    if !paced {
                        let target = Duration::from_millis(iv.load(Ordering::Relaxed));
                        let mut left = target.saturating_sub(started.elapsed());
                        while left > Duration::ZERO && !s.load(Ordering::Relaxed) {
                            let step = left.min(Duration::from_millis(100));
                            std::thread::sleep(step);
                            left = left.saturating_sub(step);
                        }
                    }
                }
            })
            .ok();
        Runner { rx, caps, describe, paused, stop, interval_ms: interval, handle }
    }

    pub fn set_paused(&self, on: bool) {
        self.paused.store(on, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn set_interval(&self, ms: u64) {
        self.interval_ms.store(ms, Ordering::Relaxed);
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Unblock a pending send, then wait briefly for the thread.
        while self.rx.try_recv().is_ok() {}
        if let Some(h) = self.handle.take() {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !h.is_finished() && Instant::now() < deadline {
                while self.rx.try_recv().is_ok() {}
                std::thread::sleep(Duration::from_millis(10));
            }
            if h.is_finished() {
                let _ = h.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::FixtureCollector;

    #[test]
    fn delivers_and_stops() {
        let frames = (0..3).map(|i| Snapshot { at: 1000 * i, ..Default::default() }).collect();
        let r = Runner::start(Box::new(FixtureCollector::new(frames)), 1);
        let mut got = 0;
        while let Ok(Event::Sample(_)) = r.rx.recv_timeout(Duration::from_secs(2)) {
            got += 1;
        }
        assert_eq!(got, 3);
    }
}
