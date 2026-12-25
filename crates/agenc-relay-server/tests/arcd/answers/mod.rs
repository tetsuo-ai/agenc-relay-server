//! Every line of a registered client gets one whole answer, on a node and on an edge alike, also
//! when many are sent at once, when the client sends nothing more, or when the coordinator is lost
//! meanwhile.

mod commands;
mod crowd;
mod labels;
mod leaving;
mod lost_link;
