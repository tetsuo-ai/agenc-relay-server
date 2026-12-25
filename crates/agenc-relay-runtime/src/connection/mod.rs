//! Connection owners: the client sink contract, the owner-side writer queue,
//! the reader and writer tasks, the objects that they carry beside the lines of
//! the chat, and the per-connection supervisor.

pub(crate) mod objects;
pub mod queue;
pub mod reader;
pub mod sink;
pub mod supervisor;
pub mod writer;

pub use objects::{ClientRequest, Joined, Joining, ServiceObject, ServiceRequest};
pub use queue::{
    CONTROL_ITEM_SLOTS, DEFAULT_CONTROL_OUTPUT_BYTES, DEFAULT_OUTPUT_BYTES, DEFAULT_QUEUE_ITEMS,
    MAX_CONTROL_OUTPUT_BYTES, MAX_OUTPUT_BYTES, MAX_QUEUE_ITEMS, QueueLimits, QueuePop,
    WriterQueue,
};
pub use reader::{
    DEFAULT_PARSED_ARENA_BYTES, DEFAULT_REQUESTS_PER_CONNECTION, READ_CHUNK_BYTES,
    READ_STALL_BUDGET, ReaderLimits, run_reader,
};
pub use sink::{
    BoundedSharedClientFrames, ClientQueueDemand, ClientQueueReservation, ClientQueueSnapshot,
    ClientSink, ConnectionGeneration, FlushAcknowledgement, MAX_DEMAND_BYTES, MAX_DEMAND_FRAMES,
    QueueAllocationError, QueueReservationLedger, QueueTransfer, ReservationToken,
    SinkReserveError, TentativeClientQueueReservation,
};
pub use supervisor::{AdmittedConnection, ConnectionExit, ConnectionLimits, ConnectionResources};
pub(crate) use supervisor::{ConnectionPolicy, run_connection};
pub use writer::run_writer;
