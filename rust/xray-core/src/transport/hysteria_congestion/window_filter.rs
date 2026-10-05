// Native port of Xray-core revision b032f4c645a97f3b0fd02d5946cddbe99e65cab3.
// SPDX-License-Identifier: MPL-2.0
// Original source paths and hashes are recorded in SOURCE-PROVENANCE.json.
//! Kathleen Nichols three-estimate filter from pinned bbr/windowed_filter.go.
use std::cmp::Ordering;
#[derive(Clone, Copy, Debug, Default)]
struct Entry<V: Copy + Default> {
    sample: V,
    time: u64,
}
#[derive(Clone, Debug)]
pub struct WindowFilter<V: Copy + Default> {
    window: u64,
    estimates: [Entry<V>; 3],
    compare: fn(V, V) -> Ordering,
}
impl<V: Copy + Default> WindowFilter<V> {
    pub fn new(window: u64, compare: fn(V, V) -> Ordering) -> Self {
        Self {
            window,
            estimates: [Entry::default(); 3],
            compare,
        }
    }
    pub fn best(&self) -> V {
        self.estimates[0].sample
    }
    pub fn second(&self) -> V {
        self.estimates[1].sample
    }
    pub fn third(&self) -> V {
        self.estimates[2].sample
    }
    pub fn window(&mut self, window: u64) {
        self.window = window;
    }
    pub fn clear(&mut self) {
        self.estimates = [Entry::default(); 3];
    }
    pub fn reset(&mut self, sample: V, time: u64) {
        self.estimates = [Entry { sample, time }; 3];
    }
    pub fn update(&mut self, sample: V, time: u64) {
        let cmp = self.compare;
        if cmp(self.estimates[0].sample, V::default()).is_eq()
            || !cmp(sample, self.estimates[0].sample).is_lt()
            || time.wrapping_sub(self.estimates[2].time) > self.window
        {
            self.reset(sample, time);
            return;
        }
        if !cmp(sample, self.estimates[1].sample).is_lt() {
            self.estimates[1] = Entry { sample, time };
            self.estimates[2] = self.estimates[1];
        } else if !cmp(sample, self.estimates[2].sample).is_lt() {
            self.estimates[2] = Entry { sample, time };
        }
        if time.wrapping_sub(self.estimates[0].time) > self.window {
            self.estimates[0] = self.estimates[1];
            self.estimates[1] = self.estimates[2];
            self.estimates[2] = Entry { sample, time };
            if time.wrapping_sub(self.estimates[0].time) > self.window {
                self.estimates[0] = self.estimates[1];
                self.estimates[1] = self.estimates[2];
            }
            return;
        }
        if cmp(self.estimates[1].sample, self.estimates[0].sample).is_eq()
            && time.wrapping_sub(self.estimates[1].time) > self.window / 4
        {
            self.estimates[1] = Entry { sample, time };
            self.estimates[2] = self.estimates[1];
            return;
        }
        if cmp(self.estimates[2].sample, self.estimates[1].sample).is_eq()
            && time.wrapping_sub(self.estimates[2].time) > self.window / 2
        {
            self.estimates[2] = Entry { sample, time };
        }
    }
}
