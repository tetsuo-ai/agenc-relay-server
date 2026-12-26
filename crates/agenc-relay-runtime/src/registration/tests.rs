//! Tests of the router with the parts of the relay that it needs.
#![forbid(unsafe_code)]

mod account_sessions;
mod account_settings;
mod actions;
mod channel_lists;
mod close;
mod conversations;
mod core_lines;
mod edge_chats;
mod edge_completions;
mod explicit_names;
mod full_database;
mod held_refusals;
mod hooks;
mod interrupted_history;
mod invitations;
mod late_keys;
mod logins;
mod lost_sessions;
mod nicknames;
mod queries;
mod spelling;
mod support;
mod timers;
mod unreadable_lines;
mod waiting_logins;
mod welcome;

use super::*;
