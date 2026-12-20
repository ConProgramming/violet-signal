// SPDX-License-Identifier: AGPL-3.0-only
//! Application-side state for Violet's optional ephemeral background lease.
//! Unknown and older runtime answers fail closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Unsupported,
    Inactive,
    Pending,
    Approved,
    Denied,
    Busy,
    Active,
    ActiveLocked,
}

impl Status {
    pub fn parse(answer: &str) -> Self {
        match answer.trim() {
            "inactive" => Self::Inactive,
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            "busy" => Self::Busy,
            "active" => Self::Active,
            "active-locked" => Self::ActiveLocked,
            _ => Self::Unsupported,
        }
    }

    pub fn available(self) -> bool {
        self != Self::Unsupported
    }

    /// Never keep an account key for an unanswered, denied or missing lease.
    pub fn permits_background(self) -> bool {
        matches!(self, Self::Active | Self::ActiveLocked)
    }

    pub fn notice(self) -> Option<&'static str> {
        match self {
            Self::Active => Some("Background sync stays active while awake and unlocked."),
            Self::ActiveLocked => Some("Background sync stays active through lock until revoked."),
            Self::Denied => Some("Background sync was not approved."),
            Self::Busy => Some("A background session is already in use."),
            Self::Unsupported => Some("Background sync is unavailable on this Violet version."),
            _ => None,
        }
    }
}

pub fn status() -> Status {
    if !crate::EXPERIMENTAL {
        return Status::Unsupported;
    }
    Status::parse(&violet::sys("background-session status"))
}
pub fn request() -> Status {
    if !crate::EXPERIMENTAL {
        return Status::Unsupported;
    }
    // The locked scope has its own trusted prompt. Older runtimes can only
    // grant the original awake/unlocked scope and must say so explicitly.
    let locked_available =
        Status::parse(&violet::sys("background-session status-locked")).available();
    let command = if locked_available {
        "background-session request-locked"
    } else {
        "background-session request"
    };
    Status::parse(&violet::sys(command))
}
pub fn renew() -> Status {
    Status::parse(&violet::sys("background-session renew"))
}
pub fn stop() -> Status {
    Status::parse(&violet::sys("background-session stop"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_explicit_active_ack_retains_credentials() {
        for value in [
            "",
            "error",
            "unknown command",
            "inactive",
            "pending",
            "approved",
            "busy",
            "denied",
            "active extra",
        ] {
            assert!(!Status::parse(value).permits_background(), "{value}");
        }
        assert!(Status::parse("active\n").permits_background());
        assert!(Status::parse("active-locked\n").permits_background());
        assert!(!Status::parse("active-locked extra").permits_background());
    }

    #[test]
    fn old_runtime_does_not_offer_an_unusable_control() {
        assert!(!Status::parse("error unknown command").available());
        assert!(Status::parse("inactive").available());
    }

    #[cfg(not(feature = "experimental"))]
    #[test]
    fn direct_text_release_cannot_request_background_credentials() {
        assert_eq!(status(), Status::Unsupported);
        assert_eq!(request(), Status::Unsupported);
    }
}
