#![forbid(unsafe_code)]

//! Commands about one channel come from two relays at the same time. The coordinator judges each on
//! the channel as it is then, so nobody is told to try again.

use super::*;
use crate::test_support::generous_rates;

const ROUNDS: usize = 4;

/// What the operator called `who` does with the channel, and what everybody in it or the operator
/// hears of it.
fn deeds(who: &str, victim: &str, round: usize) -> [(String, String); 4] {
    let limit = 100 + round + who.len() * 100;
    [
        (
            format!("TOPIC #both :{who} {round}"),
            format!(" TOPIC #both :{who} {round}"),
        ),
        (
            format!("MODE #both +l {limit}"),
            format!(" MODE #both +l {limit}"),
        ),
        (
            format!("KICK #both {victim}{round} :out"),
            format!(" KICK #both {victim}{round} "),
        ),
        (
            format!("INVITE {victim}{round} #both"),
            format!(" 341 {who} {victim}{round} #both"),
        ),
    ]
}

/// Somebody who comes to be kicked.
async fn victim(relay: &Relay, number: usize, nickname: &str) -> TestResult<Client> {
    let mut client = Client::open(relay.inbox.clone(), u64::try_from(number)?).await?;
    register(&mut client, nickname).await?;
    client.line("JOIN #both").await?;
    client.wait_for(&format!(" 366 {nickname} #both ")).await?;
    Ok(client)
}

async fn does(operator: &mut Client, deeds: &[(String, String); 4]) -> TestResult {
    for (line, _) in deeds {
        operator.line(line).await?;
    }
    Ok(())
}

#[tokio::test]
async fn what_two_operators_do_at_the_same_time_from_two_relays_is_all_done() -> TestResult {
    let prepare = |fixture: &mut StateCoreFixture| {
        let buckets = fixture.context_mut()?.buckets_mut();
        buckets.reload(generous_rates());
        Ok(())
    };
    run_network(prepare, async move |hub: Relay, edge: Relay| {
        let mut ann = register_when_available(&edge.inbox, 1, "ann", None).await?;
        ann.line("JOIN #both").await?;
        ann.wait_for(" 366 ann #both ").await?;
        let mut bruce = Client::open(hub.inbox.clone(), 1).await?;
        register(&mut bruce, "bruce").await?;
        bruce.line("JOIN #both").await?;
        bruce.wait_for(" 366 bruce #both ").await?;
        ann.line("MODE #both +o bruce").await?;
        bruce.wait_for(" MODE #both +o bruce").await?;
        let mut victims = Vec::new();
        for round in 0..ROUNDS {
            victims.push(victim(&hub, 100 + round, &format!("vic{round}")).await?);
            victims.push(victim(&edge, 1_000 + round, &format!("val{round}")).await?);
        }
        for round in 0..ROUNDS {
            let of_ann = deeds("ann", "vic", round);
            let of_bruce = deeds("bruce", "val", round);
            tokio::try_join!(does(&mut ann, &of_ann), does(&mut bruce, &of_bruce))?;
            for (operator, deeds) in [(&ann, of_ann), (&bruce, of_bruce)] {
                for (_, heard) in deeds {
                    operator.wait_for(&heard).await?;
                }
            }
        }
        Ok(())
    })
    .await
}
