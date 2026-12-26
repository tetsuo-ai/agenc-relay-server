//! The listener for browsers, whose pages speak the same protocol inside a WebSocket.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;

use crate::support::{
    ACCOUNT_CAPS, AdminClient, ArcClient, Frames, NodeFixture, TestDevice, TestResult,
    connect_https, protected_path_text, reserve_loopback_address, start_node,
};

/// Adds a listener for the pages of one site.
fn serve_pages(node: &NodeFixture) -> TestResult<SocketAddr> {
    let address = reserve_loopback_address()?;
    let key = node.config_path_value("tls_private_key_file")?;
    node.replace_in_config(
        "\n[federation]\n",
        &format!(
            "\n[[listeners.endpoint]]\nname = \"browsers\"\nenabled = true\n\
             purpose = \"client_wss\"\nbind = \"{address}\"\nmax_connections = 8\n\
             tls_private_key_file = \"{}\"\nallowed_origins = [\"https://chat.example\"]\n\
             \n[federation]\n",
            protected_path_text(&key)?
        ),
    )?;
    Ok(address)
}

#[test]
fn pages_and_programs_meet_in_one_channel() -> TestResult {
    let node = NodeFixture::standalone()?;
    let address = serve_pages(&node)?;
    let mut daemon = start_node(&node)?;
    let mut people = Vec::new();
    for (nickname, mut client) in [
        ("program", ArcClient::connect(&node)?),
        (
            "page",
            ArcClient::connect_page(&node, address, Frames::Text)?,
        ),
        (
            "other",
            ArcClient::connect_page(&node, address, Frames::Binary)?,
        ),
    ] {
        let device = TestDevice::with_account(&node, nickname)?;
        client.capabilities()?;
        client.request_capabilities(ACCOUNT_CAPS)?;
        device.prove(&node, &mut client)?;
        client.complete_registration(nickname)?;
        client.join("#room")?;
        people.push(client);
    }
    let texts = ["Hello", "\u{4f60}\u{597d} \u{1f600}", &"x".repeat(400)];
    for (speaker, text) in texts.into_iter().enumerate() {
        let line = format!("PRIVMSG #room :{text}");
        people[speaker].send(&line)?;
        for reader in &mut people {
            reader.read_until(|read| read.ends_with(&line))?;
        }
    }
    while let Some(mut client) = people.pop() {
        client.send("QUIT :bye")?;
        assert_eq!(client.shutdown_lines()?, [":node.test ERROR :bye"]);
        for reader in &mut people {
            reader.read_until(|line| line.ends_with(" QUIT :bye"))?;
        }
    }
    daemon.shut_down(&node, "tested")
}

/// How the relay answers a page of `origin`, or a program that names none.
fn ask_to_enter(
    node: &NodeFixture,
    address: SocketAddr,
    origin: Option<&str>,
) -> TestResult<String> {
    let mut stream = connect_https(node, address)?;
    let host = format!("Host: {}", node.dns_name);
    let origin = origin.map(|origin| format!("Origin: {origin}"));
    let mut request = vec![
        "GET /arc HTTP/1.1",
        &host,
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Protocol: binary.ircv3.net",
    ];
    request.extend(origin.as_deref());
    request.push("\r\n");
    stream.write_all(request.join("\r\n").as_bytes())?;
    stream.flush()?;
    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status)?;
    Ok(status.trim_end().to_owned())
}

/// Pages that are connected already stay.
#[test]
fn an_operator_replaces_the_site_whose_pages_may_connect() -> TestResult {
    let node = NodeFixture::standalone()?;
    let address = serve_pages(&node)?;
    let mut daemon = start_node(&node)?;
    let mut page = ArcClient::connect_page(&node, address, Frames::Text)?;
    let (old, new) = ("https://chat.example", "https://new.example");
    assert!(ask_to_enter(&node, address, Some(new))?.contains(" 403 "));
    node.replace_in_config(old, new)?;
    AdminClient::connect(&node)?.run("REHASH :another site")?;
    assert!(ask_to_enter(&node, address, Some(old))?.contains(" 403 "));
    assert!(ask_to_enter(&node, address, Some(new))?.contains(" 101 "));
    page.complete_registration("page")?;
    daemon.shut_down(&node, "tested")
}

/// Every browser names the page. What names none is another program.
#[test]
fn a_program_that_names_no_page_needs_the_permission_of_the_operator() -> TestResult {
    let node = NodeFixture::standalone()?;
    let address = serve_pages(&node)?;
    let mut daemon = start_node(&node)?;
    assert!(ask_to_enter(&node, address, None)?.contains(" 403 "));
    let pages = "allowed_origins = [\"https://chat.example\"]";
    node.replace_in_config(pages, "allow_missing_origin = true")?;
    AdminClient::connect(&node)?.run("REHASH :programs only")?;
    assert!(ask_to_enter(&node, address, None)?.contains(" 101 "));
    let page = Some("https://chat.example");
    assert!(ask_to_enter(&node, address, page)?.contains(" 403 "));
    daemon.shut_down(&node, "tested")
}
