use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::proxy_gateway::slot_table::SlotTable;
use crate::secret::SecretString;
use crate::urnetwork::tunnel::open_upstream_connect_tunnel;

pub async fn handle_socks5(
    mut client: TcpStream,
    slot: usize,
    slot_table: SlotTable,
    auth: Option<(String, SecretString)>,
    upstream_timeout: Duration,
) -> std::io::Result<()> {
    // 1. Greeting: [VER=0x05, NMETHODS, METHODS...]
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Ok(());
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    if let Some((expected_user, expected_pass)) = &auth {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;

        // RFC 1929 username/password subnegotiation
        let mut ver_ulen = [0u8; 2];
        client.read_exact(&mut ver_ulen).await?;
        if ver_ulen[0] != 0x01 {
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
        let mut user = vec![0u8; ver_ulen[1] as usize];
        client.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        client.read_exact(&mut pass).await?;

        let ok = user == expected_user.as_bytes() && pass == expected_pass.expose().as_bytes();
        if !ok {
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
        client.write_all(&[0x01, 0x00]).await?;
    } else {
        if !methods.contains(&0x00) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x00]).await?;
    }

    // 2. Request: [VER=0x05, CMD, RSV=0x00, ATYP, DST.ADDR, DST.PORT]
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Ok(());
    }
    if req[1] != 0x01 {
        // Only CONNECT is supported
        send_reply(&mut client, 0x07).await?;
        return Ok(());
    }

    let target_host = match req[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr).await?;
            Ipv4Addr::from(addr).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).into_owned()
        }
        0x04 => {
            let mut addr = [0u8; 16];
            client.read_exact(&mut addr).await?;
            Ipv6Addr::from(addr).to_string()
        }
        _ => {
            send_reply(&mut client, 0x08).await?;
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    // 3. Look up slot upstream; NEVER fall back to direct host network if slot is empty!
    let Some(entry) = slot_table.get(slot) else {
        send_reply(&mut client, 0x04).await?; // Host unreachable
        return Ok(());
    };

    match open_upstream_connect_tunnel(&entry.upstream, &target_host, target_port, upstream_timeout)
        .await
    {
        Ok(mut upstream) => {
            send_reply(&mut client, 0x00).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(e) => {
            tracing::debug!(slot, target = %target_host, error = %e, "socks5 upstream tunnel failed");
            send_reply(&mut client, 0x05).await?; // Connection refused
        }
    }
    Ok(())
}

async fn send_reply(stream: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    stream
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}
