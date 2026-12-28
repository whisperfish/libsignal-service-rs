//! Remembers refused pre-key requests. The server rate limits them per target, and a group member
//! whose account is gone has no session to keep, so every group send would ask again.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use libsignal_core::DeviceId;
use libsignal_protocol::ServiceId;

use crate::push_service::ServiceError;

/// How long an account, or a single device, is taken to stay unknown.
const ACCOUNT_UNKNOWN: Duration = Duration::from_secs(60 * 60);
const DEVICE_UNKNOWN: Duration = Duration::from_secs(10 * 60);
/// The wait after a rate limit that does not say how long it lasts.
const RATE_LIMITED: Duration = Duration::from_secs(10 * 60);

/// What was asked for: one device of an account, or all of them.
pub(crate) type Target = (ServiceId, Option<DeviceId>);

struct Refusal {
    not_found: bool,
    until: Instant,
}

#[derive(Default)]
pub(crate) struct PreKeyRefusals(HashMap<Target, Refusal>);

impl PreKeyRefusals {
    /// The error to return without asking the server, while an earlier refusal stands.
    pub(crate) fn standing(
        &self,
        target: &Target,
        now: Instant,
    ) -> Option<ServiceError> {
        let refusal = self.0.get(target)?;
        let left = refusal.until.saturating_duration_since(now);
        if left.is_zero() {
            return None;
        }
        Some(if refusal.not_found {
            ServiceError::NotFoundError
        } else {
            ServiceError::RateLimitExceeded {
                retry_after: chrono::Duration::from_std(left).ok(),
            }
        })
    }

    /// Notes what the server answered.
    pub(crate) fn record<T>(
        &mut self,
        target: Target,
        now: Instant,
        answer: &Result<T, ServiceError>,
    ) {
        let refusal = match answer {
            Ok(_) => {
                self.0.remove(&target);
                return;
            },
            Err(ServiceError::NotFoundError) => Refusal {
                not_found: true,
                until: now
                    + match target.1 {
                        Some(_) => DEVICE_UNKNOWN,
                        None => ACCOUNT_UNKNOWN,
                    },
            },
            Err(ServiceError::RateLimitExceeded { retry_after }) => Refusal {
                // A rate limit must not turn an unknown target into a limited one.
                not_found: self.0.get(&target).is_some_and(|r| r.not_found),
                until: now
                    + retry_after
                        .and_then(|wait| wait.to_std().ok())
                        .unwrap_or(RATE_LIMITED),
            },
            Err(_) => return,
        };
        // Unknown targets stay after their time, for the rule above.
        self.0.retain(|_, r| r.not_found || r.until > now);
        self.0.insert(target, refusal);
    }
}

#[cfg(test)]
mod tests {
    use libsignal_protocol::Aci;
    use uuid::Uuid;

    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn account(id: u128) -> Target {
        (Aci::from(Uuid::from_u128(id)).into(), None)
    }

    fn not_found() -> Result<(), ServiceError> {
        Err(ServiceError::NotFoundError)
    }

    fn limited(seconds: Option<i64>) -> Result<(), ServiceError> {
        Err(ServiceError::RateLimitExceeded {
            retry_after: seconds.and_then(chrono::Duration::try_seconds),
        })
    }

    fn wait(error: Option<ServiceError>) -> Option<i64> {
        match error? {
            ServiceError::RateLimitExceeded { retry_after } => {
                retry_after.map(|wait| wait.num_seconds())
            },
            other => panic!("not a rate limit: {other}"),
        }
    }

    /// A group member without an account, in a group that gets a message every 10 seconds.
    #[test]
    fn an_unknown_account_is_asked_for_once_an_hour() {
        let start = Instant::now();
        let mut refusals = PreKeyRefusals::default();
        let mut asked = 0;
        for message in 0..720 {
            let now = start + message * Duration::from_secs(10);
            match refusals.standing(&account(1), now) {
                Some(error) => {
                    assert!(matches!(error, ServiceError::NotFoundError));
                },
                None => {
                    asked += 1;
                    refusals.record(account(1), now, &not_found());
                },
            }
        }
        assert_eq!(asked, 2);
    }

    #[test]
    fn a_rate_limit_is_waited_out() {
        let start = Instant::now();
        let mut refusals = PreKeyRefusals::default();
        refusals.record(account(1), start, &limited(Some(600)));
        refusals.record(account(2), start, &limited(None));

        assert_eq!(
            wait(refusals.standing(&account(1), start + MINUTE)),
            Some(540)
        );
        assert_eq!(wait(refusals.standing(&account(2), start)), Some(600));
        assert!(refusals
            .standing(&account(1), start + 10 * MINUTE)
            .is_none());
        assert!(refusals.standing(&account(3), start).is_none());
    }

    #[test]
    fn an_unknown_account_stays_unknown_when_rate_limited() {
        let start = Instant::now();
        let later = start + ACCOUNT_UNKNOWN;
        let mut refusals = PreKeyRefusals::default();
        refusals.record(account(1), start, &not_found());
        // Another target's answer must not drop it.
        refusals.record(account(2), later, &limited(None));
        refusals.record(account(1), later, &limited(None));

        assert!(matches!(
            refusals.standing(&account(1), later),
            Some(ServiceError::NotFoundError)
        ));
    }

    #[test]
    fn keys_end_a_refusal_and_other_errors_change_nothing() {
        let start = Instant::now();
        let mut refusals = PreKeyRefusals::default();
        refusals.record(account(1), start, &not_found());
        refusals.record::<()>(
            account(1),
            start,
            &Err(ServiceError::Unauthorized),
        );
        assert!(refusals.standing(&account(1), start).is_some());
        refusals.record(account(1), start, &Ok(()));
        assert!(refusals.standing(&account(1), start).is_none());
    }

    #[test]
    fn a_device_and_its_account_are_separate_targets() {
        let start = Instant::now();
        let mut refusals = PreKeyRefusals::default();
        let device = (account(1).0, DeviceId::new(2).ok());
        refusals.record(device, start, &not_found());

        assert!(refusals.standing(&account(1), start).is_none());
        assert!(refusals.standing(&device, start + 9 * MINUTE).is_some());
        assert!(refusals.standing(&device, start + 10 * MINUTE).is_none());
    }
}
