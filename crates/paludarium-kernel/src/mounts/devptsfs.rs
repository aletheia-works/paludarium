//! A remount of the devpts file system: the options it takes, and what it
//! leaves those it does not name at.
use super::{Logged, Refused, Tmpfs, Value};
use crate::pty::{MAX_TERMINALS, MountOptions};
use crate::syscalls::Context;
use crate::users::Ids;

/// Its type's name, as mountinfo shows it.
pub(super) const KIND: &str = "devpts";

/// What a remount asks of it.
#[derive(Clone, Debug, Default)]
pub(super) struct Devpts {
    /// Every option, as each starts at its default, not at what the file
    /// system had.
    pub(super) options: MountOptions,
    /// It named a source, which may be named once; `common` keeps the name,
    /// which the mount of a context shows.
    source: bool,
}
impl Devpts {
    /// The options of a call that named a source itself, with `source`
    /// (`mount`'s first argument): one more in its options is a second.
    pub(super) fn sourced(source: bool) -> Self {
        Self {
            source,
            ..Self::default()
        }
    }
    /// One parameter: a common superblock flag, which `common` keeps, one of
    /// devpts's own, or the source; any other, or a value of the wrong kind,
    /// is refused with the message Linux logs.
    pub(super) fn parse(
        &mut self,
        c: &Context<'_>,
        common: &mut Tmpfs,
        key: &[u8],
        value: Value<'_>,
    ) -> Result<(), Refused> {
        if common.parse_common(key) {
            return Ok(());
        }
        let name = String::from_utf8_lossy(key);
        let refused = |message: String| Err(Refused::plain(format!("devpts: {message}")));
        let bad = || refused(format!("Bad value for '{name}'"));
        let text = match value {
            Value::String(text) => text,
            _ => b"",
        };
        match key {
            b"uid" | b"gid" => {
                // Both the check of a number and that of an ID tell of it.
                let Ok(id) = crate::kstrto::uint(text, 0) else {
                    return Err(Refused {
                        logged: Logged::OwnTwice,
                        ..Refused::plain(format!("Bad value for '{name}'"))
                    });
                };
                let (ids, of) = if key == b"uid" {
                    (Ids::User, &mut self.options.uid)
                } else {
                    (Ids::Group, &mut self.options.gid)
                };
                let Some(id) = c.process.credentials.user.kernel_of(ids, id) else {
                    let text = String::from_utf8_lossy(text);
                    return refused(format!("Invalid {name} '{text}'"));
                };
                *of = Some(id);
            }
            b"mode" | b"ptmxmode" => {
                let Ok(mode) = crate::kstrto::uint(text, 8) else {
                    return bad();
                };
                let of = if key == b"mode" {
                    &mut self.options.mode
                } else {
                    &mut self.options.ptmx_mode
                };
                *of = mode & 0o7777;
            }
            b"max" => {
                let Ok(max) = crate::kstrto::int(text, 0) else {
                    return bad();
                };
                self.options.max = match u32::try_from(max) {
                    Ok(0) => {
                        return Err(Refused::plain("max must be greater than 0".into()));
                    }
                    Ok(max) if max <= MAX_TERMINALS => max,
                    _ => return Err(Refused::plain("max out of range".into())),
                };
            }
            // Every devpts is an instance of its own already.
            b"newinstance" => {
                if !matches!(value, Value::Flag) {
                    return refused(format!("Unexpected value for '{name}'"));
                }
            }
            b"source" => {
                if !matches!(value, Value::String(_)) {
                    return Err(Refused::plain("Non-string source".into()));
                }
                if std::mem::replace(&mut self.source, true) {
                    return Err(Refused::plain("Multiple sources".into()));
                }
                common.source = Some(text.to_vec());
            }
            _ => return refused(format!("Unknown parameter '{name}'")),
        }
        Ok(())
    }
}
