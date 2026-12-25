//! `arcd print-onboarding`: what a client has to know to connect.

use agenc_relay_runtime::offline::render_onboarding;

use crate::failure::{Failure, print};
use crate::options::{Command, Options, Spec};

const CONFIG: &str = "--config";

pub(crate) const COMMAND: Command = Command {
    name: "print-onboarding",
    summary: "print what a client has to know to connect",
    usage: "usage: arcd print-onboarding --config <file>",
    options: &[Spec::Value(CONFIG)],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    print(&render_onboarding(&options.required_path(CONFIG)?)?)
}
