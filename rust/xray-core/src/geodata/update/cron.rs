//! robfig/cron ParseStandard's five fields and named schedules.
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Datelike, Local, LocalResult, NaiveDateTime, TimeZone, Timelike, Utc};

#[derive(Clone, Debug)]
pub enum Zone {
    Local,
    Named(chrono_tz::Tz),
}
impl Zone {
    fn date(&self, time: DateTime<Utc>) -> chrono::NaiveDate {
        match self {
            Self::Local => time.with_timezone(&Local).date_naive(),
            Self::Named(zone) => time.with_timezone(zone).date_naive(),
        }
    }
    fn resolve(&self, time: NaiveDateTime) -> Vec<DateTime<Utc>> {
        fn convert<T: TimeZone>(result: LocalResult<DateTime<T>>) -> Vec<DateTime<Utc>> {
            match result {
                LocalResult::None => Vec::new(),
                LocalResult::Single(time) => vec![time.with_timezone(&Utc)],
                LocalResult::Ambiguous(a, b) => vec![a.with_timezone(&Utc), b.with_timezone(&Utc)],
            }
        }
        match self {
            Self::Local => convert(Local.from_local_datetime(&time)),
            Self::Named(zone) => convert(zone.from_local_datetime(&time)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Field {
    bits: u64,
    star: bool,
}
impl Field {
    fn contains(self, value: u32) -> bool {
        self.bits & (1u64 << value) != 0
    }
    fn parse(text: &str, min: u32, max: u32, names: &[&str]) -> Result<Self> {
        let number = |text: &str| -> Result<u32> {
            if let Some(index) = names
                .iter()
                .position(|name| name.eq_ignore_ascii_case(text))
            {
                return Ok(min + u32::try_from(index)?);
            }
            text.parse()
                .with_context(|| format!("invalid cron field {text:?}"))
        };
        let mut field = Self {
            bits: 0,
            star: false,
        };
        for part in text.split(',') {
            let segments = part.split('/').collect::<Vec<_>>();
            ensure!(segments.len() <= 2, "too many slashes in cron field");
            let range = segments[0].split('-').collect::<Vec<_>>();
            let wildcard = matches!(range[0], "*" | "?");
            let start = if wildcard { min } else { number(range[0])? };
            let mut end = if wildcard {
                max
            } else {
                match range.as_slice() {
                    [_] => start,
                    [_, high] => number(high)?,
                    _ => bail!("too many hyphens in cron field"),
                }
            };
            let step = if segments.len() == 2 {
                // Go parses steps as a signed int64; a step larger than the
                // field range is valid and selects only its first value.
                let step = segments[1].parse::<i64>().context("invalid cron step")?;
                ensure!(step > 0, "cron step must be positive");
                if range.len() == 1 {
                    end = max;
                }
                step
            } else {
                1
            };
            ensure!(
                start >= min && end <= max && start <= end && step != 0,
                "cron range outside field bounds"
            );
            if wildcard && step == 1 {
                field.star = true;
            }
            let step = u32::try_from(step).unwrap_or(u32::MAX);
            for value in (start..=end).step_by(usize::try_from(step)?) {
                field.bits |= 1u64 << value;
            }
        }
        Ok(field)
    }
}

#[derive(Clone, Debug)]
pub enum Schedule {
    Every(u64),
    Standard {
        minute: Field,
        hour: Field,
        day: Field,
        month: Field,
        weekday: Field,
        zone: Zone,
    },
}
impl Schedule {
    /// Source cron keeps @every cadence anchored to the previous scheduled
    /// time while SkipIfStillRunning discards intervening occurrences.
    pub fn after_tick(&self, due: DateTime<Utc>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self {
            Self::Every(seconds) => {
                let interval = i64::try_from(*seconds).ok()?;
                let elapsed = (now - due).num_seconds().max(0);
                let steps = elapsed.checked_div(interval)?.checked_add(1)?;
                due.checked_add_signed(chrono::Duration::seconds(interval.checked_mul(steps)?))
            }
            Self::Standard { .. } => self.next_after(now.max(due)),
        }
    }
    pub fn parse(input: &str) -> Result<Self> {
        ensure!(!input.is_empty(), "empty cron specification");
        let (zone, input) = if input.starts_with("TZ=") || input.starts_with("CRON_TZ=") {
            let (prefix, spec) = input
                .split_once(' ')
                .context("cron timezone has no specification")?;
            let name = prefix.split_once('=').unwrap().1;
            let zone = if name == "Local" {
                Zone::Local
            } else {
                Zone::Named(name.parse().context("invalid cron timezone")?)
            };
            (zone, spec.trim())
        } else {
            (Zone::Local, input)
        };
        if let Some(delay) = input.strip_prefix("@every ") {
            let ns = crate::router::balancer::parse_duration(delay)?;
            return Ok(Self::Every(u64::try_from((ns / 1_000_000_000).max(1))?));
        }
        let spec = match input {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            other => other,
        };
        let fields = spec.split_whitespace().collect::<Vec<_>>();
        ensure!(fields.len() == 5, "cron requires five fields");
        Ok(Self::Standard {
            minute: Field::parse(fields[0], 0, 59, &[])?,
            hour: Field::parse(fields[1], 0, 23, &[])?,
            day: Field::parse(fields[2], 1, 31, &[])?,
            month: Field::parse(
                fields[3],
                1,
                12,
                &[
                    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov",
                    "dec",
                ],
            )?,
            weekday: Field::parse(
                fields[4],
                0,
                6,
                &["sun", "mon", "tue", "wed", "thu", "fri", "sat"],
            )?,
            zone,
        })
    }
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self {
            Self::Every(seconds) => Some(
                after.with_nanosecond(0)?
                    + chrono::Duration::seconds(i64::try_from(*seconds).ok()?),
            ),
            Self::Standard {
                minute,
                hour,
                day,
                month,
                weekday,
                zone,
            } => {
                let mut date = zone.date(after);
                let limit = date.year().checked_add(5)?;
                while date.year() <= limit {
                    let dom = day.contains(date.day());
                    let dow = weekday.contains(date.weekday().num_days_from_sunday());
                    let matches_day = if day.star || weekday.star {
                        dom && dow
                    } else {
                        dom || dow
                    };
                    if month.contains(date.month()) && matches_day {
                        let mut best = None;
                        for h in 0..24 {
                            if !hour.contains(h) {
                                continue;
                            }
                            for m in 0..60 {
                                if !minute.contains(m) {
                                    continue;
                                }
                                for time in zone.resolve(date.and_hms_opt(h, m, 0)?) {
                                    if time > after && best.is_none_or(|best| time < best) {
                                        best = Some(time);
                                    }
                                }
                            }
                        }
                        if best.is_some() {
                            return best;
                        }
                    }
                    date = date.succ_opt()?;
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn descriptors_fields_timezone_and_source_day_or_semantics() {
        let after = Utc.with_ymd_and_hms(2026, 9, 29, 12, 0, 0).unwrap();
        for invalid in [
            "",
            "* * * *",
            "60 * * * *",
            "0 24 * * *",
            "0 0 * * 7",
            "0 0 * * */0",
            "@unknown",
            "TZ=missing 0 0 * * *",
        ] {
            assert!(Schedule::parse(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            Schedule::parse("@every 1.9s")
                .unwrap()
                .next_after(after)
                .unwrap(),
            after + chrono::Duration::seconds(1)
        );
        assert_eq!(
            Schedule::parse("@every -1s")
                .unwrap()
                .next_after(after)
                .unwrap(),
            after + chrono::Duration::seconds(1)
        );
        let next = Schedule::parse("CRON_TZ=UTC 0 0 1 * MON")
            .unwrap()
            .next_after(after)
            .unwrap();
        assert_eq!(next, Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).unwrap());
        assert_eq!(
            Schedule::parse("TZ=Europe/London 0 9 * * *")
                .unwrap()
                .next_after(after)
                .unwrap(),
            Utc.with_ymd_and_hms(2026, 9, 30, 8, 0, 0).unwrap()
        );
        assert!(
            Schedule::parse("TZ=UTC 0 0 31 FEB *")
                .unwrap()
                .next_after(after)
                .is_none()
        );
    }

    #[test]
    fn missed_ticks_keep_every_cadence_and_large_steps_match_source() {
        let due = Utc.with_ymd_and_hms(2026, 9, 29, 12, 0, 0).unwrap();
        let schedule = Schedule::parse("@every 10s").unwrap();
        assert_eq!(
            schedule.after_tick(due, due + chrono::Duration::seconds(24)),
            Some(due + chrono::Duration::seconds(30))
        );
        assert_eq!(
            schedule.after_tick(due, due + chrono::Duration::seconds(30)),
            Some(due + chrono::Duration::seconds(40))
        );
        let schedule = Schedule::parse("CRON_TZ=UTC */9223372036854775807 * * * *").unwrap();
        assert_eq!(
            schedule.next_after(due),
            Some(due + chrono::Duration::hours(1))
        );
        assert!(Schedule::parse("*/9223372036854775808 * * * *").is_err());
    }
}
