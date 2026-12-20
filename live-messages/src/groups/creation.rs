//! Explicit full-member GroupV2 creation. The master key, exact selected
//! roster and mutation marker reside in the existing encrypted journal.
use super::*;

pub const MAX_CREATE_MEMBERS: usize = 16;
pub const MAX_CREATE_TITLE_BYTES: usize = 64;
const CREATE: &str = "signal-group-create-v1";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Pending,
    Attempted,
    VerifyLater,
}

#[derive(Serialize, Deserialize)]
struct Creation {
    key: [u8; 32],
    id: GroupId,
    title: String,
    members: Vec<String>,
    phase: Phase,
    timestamp: u64,
}
impl Drop for Creation {
    fn drop(&mut self) {
        self.key.zeroize();
        self.title.zeroize();
        self.members.iter_mut().for_each(Zeroize::zeroize);
    }
}

pub struct GroupCreationProfile {
    pub service_id: ServiceId,
    pub profile_key: Zeroizing<[u8; 32]>,
}

pub struct GroupCreationJob {
    pub id: GroupId,
    pub master_key: Zeroizing<[u8; 32]>,
    pub title: Zeroizing<String>,
    /// Present only before the first possible mutation. A recovered attempt
    /// never recomputes credentials or repeats its PUT.
    pub profiles: Option<Vec<GroupCreationProfile>>,
}

fn current(s: &Journal) -> Result<Option<(usize, Creation)>> {
    s.deferred
        .iter()
        .enumerate()
        .find(|(_, item)| item._source == CREATE)
        .map(|(i, item)| Ok((i, decode(item)?)))
        .transpose()
}

fn direct_profiles(s: &Journal) -> BTreeMap<&str, Option<Zeroizing<[u8; 32]>>> {
    // Direct incoming raw content is preserved in the same authenticated
    // journal transaction as its ratchet. Imported history and unresolved
    // group envelopes do not provide this authority.
    let mut latest = BTreeMap::new();
    for row in s
        .messages
        .iter()
        .rev()
        .filter(|row| !row.outgoing && !row.deleted && row.peer == row.sender)
    {
        let name = row.sender.as_str();
        if latest
            .get(name)
            .is_some_and(|(stamp, _)| *stamp >= row.timestamp)
        {
            continue;
        }
        let Some(raw) = s.raw_content.get(&row.id) else {
            continue;
        };
        let Ok(content) = wire::Content::decode(raw.0.as_slice()) else {
            continue;
        };
        let Some(mut data) = content.data else {
            continue;
        };
        data.body.zeroize();
        if data.group.is_some() || data.timestamp.is_some_and(|stamp| stamp != row.timestamp) {
            continue;
        }
        if let Some(key) = data.profile_key.take() {
            let key = Zeroizing::new(key);
            let valid = <[u8; 32]>::try_from(key.as_slice())
                .ok()
                .filter(|bytes| bytes.iter().any(|byte| *byte != 0))
                .map(Zeroizing::new);
            // Do not fall back to an older credential after a malformed offer.
            latest.insert(name, (row.timestamp, valid));
        }
    }
    latest
        .into_iter()
        .map(|(name, (_, key))| (name, key))
        .collect()
}

impl MessageStore {
    /// UI receives only local opaque IDs, never the discovered profile keys.
    pub fn group_creation_info(&self) -> Result<(Vec<u64>, bool)> {
        let (_, s) = self.load()?;
        self.group_creation_info_in(&s)
    }

    pub(super) fn group_creation_info_in(&self, s: &Journal) -> Result<(Vec<u64>, bool)> {
        let pending = current(s)?.is_some();
        let contacts = if pending {
            Vec::new()
        } else {
            let keys = direct_profiles(s);
            s.contacts
                .values()
                .filter_map(|contact| {
                    let target = contact
                        .service_id
                        .as_deref()
                        .and_then(|name| service(name).ok())?;
                    (target.kind() == ServiceIdKind::Aci
                        && target != self.account.aci
                        && keys
                            .get(target.service_id_string().as_str())
                            .is_some_and(Option::is_some))
                    .then_some(contact.id)
                })
                .collect()
        };
        Ok((contacts, pending))
    }

    pub fn queue_group_creation(
        &mut self,
        title: &str,
        contacts: &[u64],
        requested: Timestamp,
    ) -> Result<GroupId> {
        let title = title.trim();
        if title.is_empty()
            || title.len() > MAX_CREATE_TITLE_BYTES
            || title.chars().any(char::is_control)
            || !(1..MAX_CREATE_MEMBERS).contains(&contacts.len())
        {
            return Err(Error::Invalid);
        }
        let (seq, mut s) = self.load()?;
        if current(&s)?.is_some() {
            return Err(Error::State);
        }
        if s.deferred
            .iter()
            .filter(|entry| entry._source == STATE)
            .count()
            >= MAX_GROUPS
        {
            return Err(Error::Capacity);
        }
        let keys = direct_profiles(&s);
        let mut selected = BTreeSet::new();
        selected.insert(self.account.aci.service_id_string());
        for id in contacts {
            let contact = s
                .contacts
                .values()
                .find(|entry| entry.id == *id)
                .ok_or(Error::Invalid)?;
            let target = service(contact.service_id.as_deref().ok_or(Error::Invalid)?)?;
            if target.kind() != ServiceIdKind::Aci
                || target.raw_uuid().is_nil()
                || !selected.insert(target.service_id_string())
                || !keys
                    .get(target.service_id_string().as_str())
                    .is_some_and(Option::is_some)
            {
                return Err(Error::Invalid);
            }
        }
        let mut key = Zeroizing::new([0u8; 32]);
        rng()?.fill_bytes(key.as_mut());
        let id = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*key))
            .get_group_identifier();
        if find(&s, &id)?.is_some() {
            return Err(Error::State);
        }
        let timestamp = s.timestamp(requested)?;
        add(
            &mut s,
            CREATE,
            &Creation {
                key: *key,
                id,
                title: title.to_owned(),
                members: selected.into_iter().collect(),
                phase: Phase::Pending,
                timestamp,
            },
        )?;
        self.commit(seq, &s)?;
        Ok(id)
    }

    pub fn next_group_creation(&self) -> Result<Option<GroupCreationJob>> {
        let (_, s) = self.load()?;
        let Some((_, intent)) = current(&s)? else {
            return Ok(None);
        };
        if intent.phase == Phase::VerifyLater {
            return Ok(None);
        }
        let profiles = if intent.phase == Phase::Pending {
            let mut keys = direct_profiles(&s);
            let mut profiles = Vec::with_capacity(intent.members.len());
            for name in &intent.members {
                let target = service(name)?;
                let key = if target == self.account.aci {
                    Some(Zeroizing::new(*self.account.profile))
                } else {
                    keys.remove(name.as_str()).flatten()
                };
                let Some(profile_key) = key else {
                    return Err(Error::Invalid);
                };
                profiles.push(GroupCreationProfile {
                    service_id: target,
                    profile_key,
                });
            }
            Some(profiles)
        } else {
            None
        };
        Ok(Some(GroupCreationJob {
            id: intent.id,
            master_key: Zeroizing::new(intent.key),
            title: Zeroizing::new(intent.title.clone()),
            profiles,
        }))
    }

    pub fn mark_group_creation_attempted(&mut self, id: GroupId) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let (index, mut intent) = current(&s)?.ok_or(Error::State)?;
        if intent.id != id || intent.phase != Phase::Pending {
            return Err(Error::State);
        }
        intent.phase = Phase::Attempted;
        s.deferred[index]._content = encode(&intent)?;
        self.commit(seq, &s)
    }

    /// The server mutation may have completed. Keep the single key and its
    /// intent until an explicit refresh can verify it, never issue another PUT.
    pub fn defer_group_creation_verification(&mut self, id: GroupId) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let (index, mut intent) = current(&s)?.ok_or(Error::State)?;
        if intent.id != id || intent.phase != Phase::Attempted {
            return Err(Error::State);
        }
        intent.phase = Phase::VerifyLater;
        s.deferred[index]._content = encode(&intent)?;
        self.commit(seq, &s)
    }

    pub fn retry_group_creation_verification(&mut self) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let Some((index, mut intent)) = current(&s)? else {
            return Ok(());
        };
        if intent.phase == Phase::VerifyLater {
            intent.phase = Phase::Attempted;
            s.deferred[index]._content = encode(&intent)?;
            self.commit(seq, &s)?;
        }
        Ok(())
    }

    /// Safe only while no mutating request could have happened. A definitive
    /// profile credential rejection can return to the form without duplicates.
    pub fn discard_unattempted_group_creation(&mut self) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let (index, intent) = current(&s)?.ok_or(Error::State)?;
        if intent.phase != Phase::Pending {
            return Err(Error::State);
        }
        s.deferred.remove(index);
        self.commit(seq, &s)
    }

    /// Require exact initial state from authenticated GET. Store the verified
    /// group and queue one control update per member atomically. It has a
    /// GroupContextV2 and profile key but no invented chat body.
    pub fn finish_group_creation(&mut self, id: GroupId, state: GroupState) -> Result<u64> {
        let (seq, mut s) = self.load()?;
        let (index, intent) = current(&s)?.ok_or(Error::State)?;
        let own = self.account.aci.service_id_string();
        let wanted = intent.members.iter().cloned().collect::<BTreeSet<_>>();
        let actual = state
            .members
            .iter()
            .map(|member| member.service_id.service_id_string())
            .collect::<BTreeSet<_>>();
        if intent.id != id
            || intent.phase != Phase::Attempted
            || state.group_id != id
            || state.title != intent.title
            || state.revision != 0
            || state.terminated
            || state.announcements_only
            || state.disappearing_seconds != 0
            || state.members.len() != wanted.len()
            || actual != wanted
            || state.members.iter().any(|member| {
                member.joined_revision != 0
                    || member.administrator != (member.service_id == self.account.aci)
            })
            || !wanted.contains(&own)
        {
            return Err(Error::Invalid);
        }
        // A same-account transcript might have arrived before the PUT response.
        // An independently verified matching local record is safe to reuse.
        let group = GroupRecord {
            key: intent.key,
            group_id: id,
            title: intent.title.clone(),
            revision: Some(0),
            members: state
                .members
                .iter()
                .map(|member| StoredMember {
                    name: member.service_id.service_id_string(),
                    administrator: member.administrator,
                    joined_revision: 0,
                })
                .collect(),
            announcements_only: false,
            terminated: false,
            disappearing_seconds: 0,
        };
        s.deferred.remove(index);
        let conversation = if let Some((at, previous)) = find(&s, &id)? {
            if previous.key != group.key || previous.revision.is_some_and(|rev| rev > 0) {
                return Err(Error::Invalid);
            }
            s.deferred[at]._content = encode(&group)?;
            s.deferred[at]._id
        } else {
            add(&mut s, STATE, &group)?
        };
        let mut data = payload(
            &group,
            "",
            intent.timestamp,
            self.account.profile.as_slice(),
        );
        data.body = None;
        for member in &group.members {
            if member.name == own {
                continue;
            }
            s.add_queue(
                service(&member.name)?,
                intent.timestamp,
                QueueKind::GroupText,
                wire::Content {
                    data: Some(data.clone()),
                    ..Default::default()
                },
                None,
            )?;
        }
        self.commit(seq, &s)?;
        Ok(conversation)
    }
}
