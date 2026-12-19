// SPDX-License-Identifier: MIT
// Adapted from OpenCode (Copyright (c) 2025 opencode),
// packages/desktop/crates/session-view/src/follow.rs, blob 4d69185a144b6e2e467ec6fb0ad23f6ccd072aff.
// See OPENCode-LICENSE. This mobile chat has no expandable disclosures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Follow {
    #[default]
    Following,
    Detached {
        far: bool,
    },
}
#[derive(Clone, Copy, Debug)]
pub enum Event {
    AtEnd(bool),
    Far(bool),
}
impl Follow {
    pub fn following(self) -> bool {
        matches!(self, Self::Following)
    }
    pub fn far(self) -> bool {
        matches!(self, Self::Detached { far: true })
    }
}
pub fn step(state: Follow, event: Event) -> Follow {
    match (state, event) {
        (_, Event::AtEnd(true)) => Follow::Following,
        (Follow::Following, Event::AtEnd(false)) => Follow::Detached { far: false },
        (state, Event::AtEnd(false)) => state,
        (Follow::Following, Event::Far(false)) => Follow::Following,
        (Follow::Following, Event::Far(true)) => Follow::Detached { far: true },
        (Follow::Detached { .. }, Event::Far(far)) => Follow::Detached { far },
    }
}
