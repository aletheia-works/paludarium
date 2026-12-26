//! The names of a path that a walk has still to look up.
use std::borrow::Cow;
use std::collections::VecDeque;

/// The names left of a path, and before them those of the links met on the
/// way. The path's own are borrowed: each step of a walk over mounts walks the
/// file systems below again, so a copy of every name each time adds up.
pub(crate) struct Pending<'a> {
    /// Of links' texts, which are gone through first.
    linked: VecDeque<Vec<u8>>,
    /// Of the path, from the start of a name or empty.
    rest: &'a [u8],
}
impl<'a> Pending<'a> {
    pub(crate) fn new(path: &'a [u8]) -> Self {
        Self {
            linked: VecDeque::new(),
            rest: from_name(path),
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.linked.is_empty() && self.rest.is_empty()
    }
    pub(crate) fn pop_front(&mut self) -> Option<Cow<'a, [u8]>> {
        if let Some(name) = self.linked.pop_front() {
            return Some(Cow::Owned(name));
        }
        if self.rest.is_empty() {
            return None;
        }
        let end = self.rest.iter().position(|b| *b == b'/');
        let (name, rest) = self.rest.split_at(end.unwrap_or(self.rest.len()));
        self.rest = from_name(rest);
        Some(Cow::Borrowed(name))
    }
    /// Puts a name of a link's text before all others.
    pub(crate) fn push_front(&mut self, name: Vec<u8>) {
        self.linked.push_front(name);
    }
}
/// `path` without the slashes it starts with.
fn from_name(path: &[u8]) -> &[u8] {
    let start = path.iter().position(|b| *b != b'/');
    &path[start.unwrap_or(path.len())..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_a_path_come_in_order_without_its_slashes() {
        for path in ["", "/", "///", "/a", "a/b", "//a///bc/./..//", "/a/"] {
            let mut pending = Pending::new(path.as_bytes());
            let mut names: VecDeque<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            loop {
                assert_eq!(pending.is_empty(), names.is_empty(), "{path}");
                let name = names.pop_front();
                assert_eq!(pending.pop_front().as_deref(), name.map(str::as_bytes));
                if name.is_none() {
                    break;
                }
            }
        }
    }
    #[test]
    fn the_names_of_a_link_come_before_those_left_of_the_path() {
        let mut pending = Pending::new(b"/link/last");
        assert_eq!(pending.pop_front().as_deref(), Some(&b"link"[..]));
        for name in [b"two", b"one"] {
            pending.push_front(name.to_vec());
        }
        for name in ["one", "two", "last"] {
            assert!(!pending.is_empty());
            assert_eq!(pending.pop_front().as_deref(), Some(name.as_bytes()));
        }
        assert!(pending.is_empty());
    }
}
