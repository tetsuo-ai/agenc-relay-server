//! The connections of the clients: one task for each, which reads its lines and writes those that
//! wait for it, and the way on which StateCore reaches it.

pub(crate) mod objects;
pub(crate) mod queue;
pub(crate) mod reader;
pub(crate) mod sink;
pub(crate) mod supervisor;
pub(crate) mod writer;

pub use objects::{ClientRequest, Joined, Joining, ServiceObject, ServiceRequest};
pub use queue::QueueLimits;
pub use reader::ReaderLimits;
pub(crate) use sink::MAX_DEMAND_FRAMES;
pub use sink::{
    ClientQueueDemand, ClientQueueReservation, ClientQueueSnapshot, ClientSink,
    ConnectionGeneration, QueueAllocationError, QueueReservationLedger, SharedClientFrame,
    SinkReserveError, TentativeClientQueueReservation,
};
pub use supervisor::{AdmittedConnection, ConnectionExit, ConnectionLimits, ConnectionResources};
pub(crate) use supervisor::{ConnectionPolicy, run_connection};
