//! The only place that reads a takedown payload, through the `sbtp-l2` API (TAKEDOWN.md §1, §2):
//! the follower never parses the grammar itself.

/// What one valid takedown block decides, its targets resolved to identifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// `sbtp.erase_request`: the retracted targets (E1).
    Erase(Vec<[u8; 32]>),
    /// `sbtp.notice`.
    Notice(Notice),
}

/// An `sbtp.notice` body and targets (N2 to N4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// `action`: `true` for `deny`, `false` for `undeny`.
    pub deny: bool,
    /// `category`, an `[a-z][a-z0-9_]*` label.
    pub category: String,
    /// `ref`, an opaque case reference.
    pub reference: Option<String>,
    /// Block targets (N2), parents from 1 and `block` edges.
    pub blocks: Vec<[u8; 32]>,
    /// Key targets (N3).
    pub keys: Vec<[u8; 32]>,
}

/// Reads a block's payload against its header parents: `None` when it is not a valid takedown
/// block (`GRAMMAR.md` §6 with `TAKEDOWN.md` §3).
pub type Decode = fn(&[[u8; 32]], &[u8]) -> Option<Decision>;

/// The [`Decode`] of the binary, on the `sbtp-l2` takedown API.
#[cfg(feature = "l2-takedown")]
#[must_use]
pub fn decode(parents: &[[u8; 32]], payload: &[u8]) -> Option<Decision> {
    use sbtp_l2::{Action, BlockTarget};
    let envelope = sbtp_l2::validate(parents, payload).ok()?;
    let parent = |i: u8| parents.get(usize::from(i)).copied();
    if let Some(targets) = envelope.erase_targets() {
        return Some(Decision::Erase(
            targets.into_iter().filter_map(parent).collect(),
        ));
    }
    let notice = envelope.notice()?;
    let blocks = notice.block_targets().filter_map(|t| match t {
        BlockTarget::Parent(i) => parent(i),
        BlockTarget::Block(id) => Some(id),
    });
    Some(Decision::Notice(Notice {
        deny: matches!(notice.action, Action::Deny),
        category: notice.category.into(),
        reference: notice.reference.map(Into::into),
        blocks: blocks.collect(),
        keys: notice.keys().collect(),
    }))
}
