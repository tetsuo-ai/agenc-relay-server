//! A coordinator serves its own clients and its edges from the first moment on.

use super::*;
use crate::federation::edge::start_node;
use crate::federation::edge::talk::Others;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edge_gets_its_link_although_other_clients_came_first() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_federation_coordinator(
        varied_entropy(),
        vec![peer_identity(peer, "edge.example")],
    )?;
    fixture.context_mut()?.use_system_entropy_for_test();
    let (node, run) = start_node(&mut fixture)?;
    let task = tokio::spawn(run);
    let _others = Others::new(&node.relay.inbox).await?;
    let mut edge = Edge::new(node.federation.clone(), 50);
    edge.establish().await?;
    synchronize_ok(&mut edge, &mut [&mut Origin::new(70)]).await?;
    let _stopped = node.lifecycle.request(LifecyclePhase::Stop).await;
    let exit = task.await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(())
}
