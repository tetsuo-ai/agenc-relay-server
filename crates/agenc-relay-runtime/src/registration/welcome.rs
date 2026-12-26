//! What a client reads first once it is registered.

use agenc_relay_client_wire::{
    FramedLine, WireMessage, isupport_messages, numeric_reply, parse_message,
};

use super::{ConnectionState, RegistrationRouter};
use crate::RuntimeError;
use crate::connection::ConnectionGeneration;
use crate::query_render::{LusersForm, render_lusers, render_motd, send_or_keep};
use crate::state_core::StateCoreContext;

/// The welcome of one client while it is written.
struct Welcome<'a> {
    prefix: &'a str,
    target: &'a str,
    lines: Vec<WireMessage>,
}

impl Welcome<'_> {
    fn say(&mut self, code: u16, middle: &[&str], text: Option<&str>) -> Result<(), RuntimeError> {
        let line = numeric_reply(self.prefix, code, self.target, middle, text)
            .map_err(|_| RuntimeError::InvalidValue)?;
        self.lines.push(line);
        Ok(())
    }
}

impl RegistrationRouter {
    /// Welcomes a client that is registered. With a long message of the day this takes as long as
    /// the answer to a `MOTD` of the client, whose next line waits for the end.
    pub(super) fn welcome(
        &self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &ConnectionState,
    ) -> Result<(), RuntimeError> {
        let lines = self.welcome_frames(context, state)?;
        let line = FramedLine::new("MOTD").map_err(|_| RuntimeError::InvalidValue)?;
        let motd = parse_message(line).map_err(|_| RuntimeError::MemoryExhausted)?;
        let motd = motd.ok_or(RuntimeError::InvalidValue)?;
        send_or_keep(context, generation, &motd, lines)?;
        context.attach_local_join_request(generation, motd);
        Ok(())
    }

    /// The parts always come in this order. Anything that cannot be said ends the connection
    /// instead of being left out.
    fn welcome_frames(
        &self,
        context: &StateCoreContext,
        state: &ConnectionState,
    ) -> Result<Vec<WireMessage>, RuntimeError> {
        let prefix = &self.config.server_prefix;
        let mut welcome = Welcome {
            prefix,
            target: self.target(context, state),
            lines: Vec::new(),
        };
        let greeting = format!("Welcome to {}", self.config.display_name);
        welcome.say(1, &[], Some(&greeting))?;
        welcome.say(2, &[], Some(&format!("Your host is {prefix}")))?;
        let started = "The start time is not published by this server";
        welcome.say(3, &[], Some(started))?;
        welcome.say(4, &[prefix, "arcd", "i", "Iabehiklmnopqstv"], None)?;
        self.describe_node(state, &mut welcome)?;
        let form = match self.edge {
            Some(_) => LusersForm::Static,
            None => LusersForm::Counted,
        };
        let users = render_lusers(context, welcome.target, form)?;
        welcome.lines.extend(users);
        let motd = render_motd(context, welcome.target)?;
        welcome.lines.extend(motd);
        if state.login.is_some() {
            welcome.lines.push(self.account_of(context, state)?);
        }
        Ok(welcome.lines)
    }

    /// The names and limits of the network (`005`).
    fn describe_node(
        &self,
        state: &ConnectionState,
        welcome: &mut Welcome<'_>,
    ) -> Result<(), RuntimeError> {
        let lines = isupport_messages(
            welcome.prefix,
            welcome.target,
            &self.config.display_name,
            &self.config.network_id,
        )
        .map_err(|_| RuntimeError::InvalidValue)?;
        welcome.lines.extend(lines);
        if state.advertised.contains("draft/chathistory") {
            let tokens = ["CHATHISTORY=100", "MSGREFTYPES=msgid,timestamp"];
            welcome.say(5, &tokens, Some("are supported by this server"))?;
        }
        Ok(())
    }

    /// The account that the client is logged in to (`900`). An edge has the session from its
    /// coordinator before the registration ends.
    fn account_of(
        &self,
        context: &StateCoreContext,
        state: &ConnectionState,
    ) -> Result<WireMessage, RuntimeError> {
        let user = state.bound.ok_or(RuntimeError::InvalidValue)?.user_id;
        let logged_in = match self.edge.as_ref() {
            Some(edge) => edge.logged_in(user)?,
            None => crate::mutation_render::logged_in(context.domain(), user)?,
        };
        logged_in.numeric(&self.config.server_prefix, self.target(context, state))
    }
}
