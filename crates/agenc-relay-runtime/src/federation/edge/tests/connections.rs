#![forbid(unsafe_code)]

//! What an edge keeps about a connection goes with the connection.

use agenc_relay_domain::federation::SessionHideKind;
use agenc_relay_storage::TableId;

use super::ordinary_batch::event_object;
use super::request_refusals::{command_of, login};
use super::*;

/// An active edge, its storage and the coordinator's end of its link.
struct Scene {
    core: StateCoreFixture,
    edge: EdgeFederation,
    queue: LinkQueue,
    next_event: u64,
}

/// How far a client has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Connected,
    /// The coordinator knows the connection.
    Declared,
    LoggingIn,
    OpeningSession,
    /// The session is here, and the result that names it is not.
    Visible,
    Registered,
    /// A command is with the coordinator.
    Talking,
    /// The session and the result are here, and nothing of them is stored.
    Answered,
}

const STAGES: [Stage; 8] = [
    Stage::Connected,
    Stage::Declared,
    Stage::LoggingIn,
    Stage::OpeningSession,
    Stage::Visible,
    Stage::Registered,
    Stage::Talking,
    Stage::Answered,
];

const fn connection(client: u8) -> ConnectionGeneration {
    ConnectionGeneration::new(client as u64)
}

fn session(client: u8) -> TestResult<SessionRecord> {
    session_record(
        SessionId::from_bytes([client; 16]),
        UserId::from_bytes([client + 100; 16]),
        &format!("client{client}"),
        10,
        1,
    )
}

impl Scene {
    fn new() -> TestResult<Self> {
        let mut core = StateCoreFixture::new(varied_entropy())?;
        core.context_mut()?.use_system_entropy_for_test();
        let (edge, queue) = synchronized_edge();
        Ok(Self {
            core,
            edge,
            queue,
            next_event: 0,
        })
    }

    /// The sizes of all that can grow with the clients.
    fn kept(&mut self) -> TestResult<Vec<(&'static str, usize)>> {
        let rows = self.core.context_mut()?.index();
        let edge = &self.edge;
        Ok(vec![
            ("connections", edge.origins.len()),
            ("requests", edge.pending.len()),
            ("arrivals", edge.arrivals.iter().count()),
            ("replica", edge.replica.entry_count()),
            ("rows of the replica", rows.rows_of(TableId::EdgeProjection)),
            ("rows", rows.len()),
        ])
    }

    fn connect(&mut self, client: u8) -> TestResult {
        self.edge
            .connection_opened(self.core.context_mut()?, connection(client));
        Ok(())
    }

    fn close(&mut self, client: u8) -> TestResult {
        self.edge
            .connection_closed(self.core.context_mut()?, connection(client), "bye");
        Ok(())
    }

    async fn settle(&mut self) -> TestResult<Vec<FederationFrame>> {
        let context = self.core.context_mut()?;
        settle_declarations(&mut self.edge, context, &mut self.queue).await
    }

    /// The one unanswered request of a client.
    fn request(&self, client: u8) -> TestResult<RequestHeader> {
        let mut requests = self.edge.pending.with(connection(client));
        let (_, request) = requests.next().ok_or("the client has no request")?;
        Ok(request.header)
    }

    fn receive(&mut self, result: ReceivedResult) -> TestResult<Vec<EdgeCompletion>> {
        let context = self.core.context_mut()?;
        arrivals::receive_result(&mut self.edge, context, result)
            .map_err(|error| format!("the result was refused: {error:?}").into())
    }

    fn event(&mut self, event: &ProjectedEvent) -> TestResult {
        let (descriptor, object) = event_object(self.next_event, 10, event)?;
        self.next_event += 1;
        events::receive(&mut self.edge, descriptor, &object, None)
            .map_err(|error| format!("the event was refused: {error:?}").into())
    }

    /// The coordinator has opened the session of a client.
    fn open_session(&mut self, client: u8) -> TestResult {
        let session = session(client)?;
        self.event(&ProjectedEvent::SessionVisible(SessionEventView {
            source: session.source_view(),
            home_projection: Some(session),
            channels: Vec::new(),
        }))
    }

    /// The result of the request for a session.
    fn session_result(&self, client: u8) -> TestResult<ReceivedResult> {
        let session = session(client)?;
        let registered = ResultArm::SessionRegistered(SessionRegistered {
            session_id: session.session_id,
            user_id: session.user_id,
            account: None,
        });
        result_of(&self.edge, self.request(client)?.request_id, &registered)
    }

    /// The request that closes the session of a client that has left.
    fn closing(&self, client: u8) -> Option<RequestHeader> {
        let mut requests = self.edge.pending.with(connection(client));
        requests
            .find(|(_, request)| matches!(request.kind, request::PendingKind::SessionClose))
            .map(|(_, request)| request.header)
    }

    /// The coordinator has closed the session of a client that has left.
    fn close_session(&mut self, client: u8, request: RequestHeader) -> TestResult<ReceivedResult> {
        self.end_session(client)?;
        result_of(&self.edge, request.request_id, &ResultArm::Answered)
    }

    /// The coordinator has ended the session of a client.
    fn end_session(&mut self, client: u8) -> TestResult {
        let hidden = ProjectedEvent::SessionHidden {
            source: session(client)?.source_view(),
            last_revision: Revision::new(10)?,
            kind: SessionHideKind::ClientQuit,
            channels: Vec::new(),
            reason: "Client Quit".to_owned(),
        };
        self.event(&hidden)
    }

    async fn store(&mut self) -> TestResult<Vec<EdgeCompletion>> {
        commit_edge_batches(&mut self.edge, &mut self.core).await
    }

    /// Brings a client to a stage. Returns what the coordinator still has to say about it.
    async fn bring(&mut self, client: u8, stage: Stage) -> TestResult<Vec<ReceivedResult>> {
        self.connect(client)?;
        if stage == Stage::Connected {
            return Ok(Vec::new());
        }
        self.settle().await?;
        let context = self.core.context_mut()?;
        let connection = connection(client);
        match stage {
            Stage::Connected | Stage::Declared => return Ok(Vec::new()),
            Stage::LoggingIn => {
                request::send_login(&mut self.edge, context, connection, 1, login())
                    .map_err(|error| format!("{error:?}"))?;
                let request = self.request(client)?;
                return Ok(vec![refused(&self.edge, request.request_id)?]);
            }
            _ => {}
        }
        let nickname = format!("client{client}");
        request::send_session_open(
            &mut self.edge,
            context,
            connection,
            1,
            &nickname,
            "Real Name",
            false,
        )
        .map_err(|error| format!("{error:?}"))?;
        let result = self.session_result(client)?;
        if stage == Stage::OpeningSession {
            return Ok(vec![result]);
        }
        self.open_session(client)?;
        if stage == Stage::Answered {
            assert!(self.receive(result)?.is_empty());
            return Ok(Vec::new());
        }
        assert!(self.store().await?.is_empty());
        if stage == Stage::Visible {
            return Ok(vec![result]);
        }
        assert!(matches!(
            self.receive(result)?.as_slice(),
            [
                EdgeCompletion::SessionRegistered { .. },
                EdgeCompletion::Ready { .. }
            ]
        ));
        self.edge.session_bound(connection);
        if stage == Stage::Registered {
            return Ok(Vec::new());
        }
        self.settle().await?;
        let context = self.core.context_mut()?;
        assert_eq!(
            command_of(&mut self.edge, context, connection, "WHO #room")?,
            Ok(())
        );
        let request = self.request(client)?;
        Ok(vec![refused(&self.edge, request.request_id)?])
    }
}

#[tokio::test]
async fn a_client_that_leaves_takes_everything_about_it_along() -> TestResult {
    let mut scene = Scene::new()?;
    // The row about the coordinator comes with the first event.
    scene.end_session(99)?;
    scene.store().await?;
    let start = scene.kept()?;
    for round in 0..3 {
        let clients: Vec<(u8, Stage)> = (1..).zip(STAGES).collect();
        let mut late = Vec::new();
        let mut unopened = Vec::new();
        for (client, stage) in &clients {
            late.extend(scene.bring(*client, *stage).await?);
            if *stage == Stage::OpeningSession {
                unopened.push(*client);
            }
        }
        for ((name, now), (_, before)) in scene.kept()?.iter().zip(&start) {
            assert!(now > before, "{name}");
        }
        for (client, _) in &clients {
            scene.close(*client)?;
        }
        for client in unopened {
            scene.open_session(client)?;
        }
        for (client, stage) in &clients {
            let closing = scene.closing(*client);
            let has_session = matches!(stage, Stage::Registered | Stage::Talking);
            assert_eq!(closing.is_some(), has_session, "{stage:?}");
            match closing {
                Some(request) => late.push(scene.close_session(*client, request)?),
                None => scene.end_session(*client)?,
            }
        }
        assert!(scene.store().await?.is_empty());
        for result in late {
            assert!(scene.receive(result)?.iter().all(is_ready));
        }
        scene.settle().await?;
        assert_eq!(scene.kept()?, start, "after round {round}");
        assert_eq!(scene.edge.counters.violations, 0);
    }
    Ok(())
}

/// The coordinator has given up on the edge. It has ended the connections that it knew.
#[tokio::test]
async fn a_snapshot_ends_the_connections_that_were_declared() -> TestResult {
    let mut scene = Scene::new()?;
    scene.connect(1)?;
    let link = scene.edge.link().ok_or("link")?;
    scene.edge.link_closed(link);
    scene.connect(2)?;

    scene.queue = resync_snapshot_link(&mut scene.edge);
    let identity = empty_snapshot(2)?;
    let mut frame = |frame| {
        let context = scene.core.context_mut()?;
        scene
            .edge
            .handle_frame(context, frame)
            .map_err(|error| -> Box<dyn Error> { format!("{error:?}").into() })
    };
    frame(FederationFrame::SnapshotBegin {
        edge_server_id: EDGE,
        identity,
        entry_count: 0,
    })?;
    let ended = frame(FederationFrame::SnapshotEnd {
        edge_server_id: EDGE,
        snapshot_token: identity.snapshot_token,
    })?;
    assert!(matches!(
        ended.as_slice(),
        [EdgeCompletion::Resync { generation }] if *generation == connection(1)
    ));
    assert_eq!(scene.edge.origins.len(), 1);

    scene.store().await?;
    sync::snapshot_active(&mut scene.edge, scene.core.context_mut()?, identity)
        .map_err(|error| format!("{error:?}"))?;
    scene.store().await?;
    let kept = scene.edge.origins.get(&connection(2)).ok_or("origin")?;
    let kept = kept.id();
    let frames = queued(&mut scene.queue).await?;
    assert!(matches!(
        frames.as_slice(),
        [
            FederationFrame::SnapshotReady { .. },
            FederationFrame::OriginReset { .. },
            FederationFrame::OriginAdd { descriptor, .. },
            FederationFrame::OriginEnd { .. },
        ] if descriptor.origin_id == kept
    ));
    Ok(())
}

#[tokio::test]
async fn a_new_link_repeats_the_requests_of_the_clients_that_are_still_here() -> TestResult {
    let mut scene = Scene::new()?;
    for client in 1..=2 {
        scene.bring(client, Stage::Talking).await?;
    }
    let staying = scene.request(2)?;
    let link = scene.edge.link().ok_or("link")?;
    scene.edge.link_closed(link);
    scene.close(1)?;

    scene.queue = resync_snapshot_link(&mut scene.edge);
    sync::begin(&mut scene.edge);
    sync::resume_ok(&mut scene.edge, 1, scene.next_event).map_err(|error| format!("{error:?}"))?;
    let frames = scene.settle().await?;
    assert!(matches!(
        frames.as_slice(),
        [
            FederationFrame::Resume { .. },
            FederationFrame::OriginReset { .. },
            FederationFrame::OriginEnd { .. },
        ]
    ));
    sync::origin_ready(&mut scene.edge, EDGE_INCARNATION).map_err(|error| format!("{error:?}"))?;
    let frames = queued(&mut scene.queue).await?;
    assert!(matches!(
        frames.as_slice(),
        [FederationFrame::Request { descriptor, .. }]
            if descriptor.request_id == staying.request_id
    ));
    Ok(())
}

#[tokio::test]
async fn a_new_link_repeats_the_end_of_a_session_that_was_on_its_way() -> TestResult {
    let mut scene = Scene::new()?;
    scene.bring(1, Stage::Registered).await?;
    scene.settle().await?;
    scene.close(1)?;
    let closing = scene.closing(1).ok_or("the session is closed")?;
    let link = scene.edge.link().ok_or("link")?;
    scene.edge.link_closed(link);
    assert_eq!(scene.edge.origins.len(), 1);

    scene.queue = resync_snapshot_link(&mut scene.edge);
    sync::begin(&mut scene.edge);
    sync::resume_ok(&mut scene.edge, 1, scene.next_event).map_err(|error| format!("{error:?}"))?;
    scene.settle().await?;
    sync::origin_ready(&mut scene.edge, EDGE_INCARNATION).map_err(|error| format!("{error:?}"))?;
    let frames = queued(&mut scene.queue).await?;
    assert!(matches!(
        frames.as_slice(),
        [FederationFrame::Request { descriptor, .. }]
            if descriptor.request_id == closing.request_id
    ));
    let result = scene.close_session(1, closing)?;
    assert!(scene.receive(result)?.is_empty(), "its events come first");
    scene.store().await?;
    assert_eq!((scene.edge.origins.len(), scene.edge.pending.len()), (0, 0));
    Ok(())
}
