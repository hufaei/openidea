//! Loopback MySQL wire-protocol tests for `DbManager::table_details_on`: verifies that
//! foreign keys come from `SHOW CREATE TABLE`, `check_constraints` is gated by `CHECK (...)`,
//! views skip catalog fallback, and failed/empty/truncated DDL falls back cleanly.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

#[derive(Clone, Copy)]
enum DdlReply {
    Table(&'static str),
    View(&'static str),
    Empty,
    Denied,
}

async fn send_packet(s: &mut TcpStream, seq: u8, body: &[u8]) -> bool {
    let len = body.len();
    s.write_all(&[len as u8, (len >> 8) as u8, (len >> 16) as u8, seq]).await.is_ok() && s.write_all(body).await.is_ok()
}

async fn read_packet(s: &mut TcpStream) -> Option<Vec<u8>> {
    let len = s.read_u32_le().await.ok()? & 0xffffff;
    let mut body = vec![0; len as usize];
    s.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn send_result(s: &mut TcpStream, cols: usize, rows: &[&[Option<&str>]]) -> bool {
    let eof = &[0xfe, 0, 0, 2, 0];
    let col_def = b"\x03def\0\0\0\x01v\0\x0c\x21\0\x10\0\0\0\xfd\0\0\0\0\0";
    let mut seq = 1u8;
    if !send_packet(s, seq, &[cols as u8]).await {
        return false;
    }
    for _ in 0..cols {
        seq = seq.wrapping_add(1);
        if !send_packet(s, seq, col_def).await {
            return false;
        }
    }
    seq = seq.wrapping_add(1);
    if !send_packet(s, seq, eof).await {
        return false;
    }
    for row in rows {
        let mut buf = Vec::new();
        for cell in *row {
            match cell {
                None => buf.push(0xfb),
                Some(v) => {
                    let b = v.as_bytes();
                    if b.len() < 251 {
                        buf.push(b.len() as u8);
                    } else {
                        buf.push(0xfc);
                        buf.extend_from_slice(&(b.len() as u16).to_le_bytes());
                    }
                    buf.extend_from_slice(b);
                }
            }
        }
        seq = seq.wrapping_add(1);
        if !send_packet(s, seq, &buf).await {
            return false;
        }
    }
    seq = seq.wrapping_add(1);
    send_packet(s, seq, eof).await
}

async fn run_case(reply: DdlReply, server_version: &'static str) -> IdeResult<(TableDetails, Vec<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let queries = Arc::new(Mutex::new(Vec::new()));
    let unexpected = Arc::new(Mutex::new(Vec::new()));
    let (log, bad) = (queries.clone(), unexpected.clone());
    let server = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut s, _)) = listener.accept().await {
            let (log, bad) = (log.clone(), bad.clone());
            conns.spawn(async move {
                let _ = s.set_nodelay(true);
                if !send_packet(
                    &mut s,
                    0,
                    b"\x0a8.0.33\0\x01\0\0\x0012345678\0\xff\xf7\x21\x02\0\x0f\0\x15\0\0\0\0\0\0\0\0\0\0abcdefghijkl\0mysql_native_password\0",
                )
                .await
                {
                    return;
                }
                if read_packet(&mut s).await.is_none() {
                    return;
                }
                let ok = &[0, 0, 0, 2, 0, 0, 0];
                if !send_packet(&mut s, 2, ok).await {
                    return;
                }
                while let Some(cmd) = read_packet(&mut s).await {
                    let ok_sent = match cmd.first().copied() {
                        Some(1) => break,
                        Some(14) => send_packet(&mut s, 1, ok).await,
                        Some(3) => {
                            let q = String::from_utf8_lossy(&cmd[1..]).into_owned();
                            if q.starts_with("SET ") {
                                send_packet(&mut s, 1, ok).await
                            } else if q == "SELECT DATABASE()" {
                                send_result(&mut s, 1, &[&[Some("shop")]]).await
                            } else {
                                log.lock().push(q.clone());
                                if q.contains("information_schema.columns") {
                                    send_result(
                                        &mut s,
                                        6,
                                        &[&[Some("id"), Some("int"), Some("NO"), None, Some("1"), Some("")]],
                                    )
                                    .await
                                } else if q.starts_with("SHOW CREATE TABLE") {
                                    match reply {
                                        DdlReply::Table(text) => {
                                            send_result(&mut s, 2, &[&[Some("orders"), Some(text)]]).await
                                        }
                                        DdlReply::View(text) => {
                                            send_result(
                                                &mut s,
                                                4,
                                                &[&[
                                                    Some("orders"),
                                                    Some(text),
                                                    Some("utf8mb4"),
                                                    Some("utf8mb4_0900_ai_ci"),
                                                ]],
                                            )
                                            .await
                                        }
                                        DdlReply::Empty => send_result(&mut s, 2, &[]).await,
                                        DdlReply::Denied => send_packet(&mut s, 1, b"\xff\x76\x04#42000denied").await,
                                    }
                                } else if q.contains("information_schema.key_column_usage") {
                                    send_result(
                                        &mut s,
                                        9,
                                        &[&[
                                            Some("shop"),
                                            Some("orders"),
                                            Some("fallback_fk"),
                                            Some("customer_id"),
                                            Some("shop"),
                                            Some("customers"),
                                            Some("id"),
                                            Some("CASCADE"),
                                            Some("RESTRICT"),
                                        ]],
                                    )
                                    .await
                                } else if q.contains("information_schema.check_constraints") {
                                    send_result(&mut s, 2, &[&[Some("orders_qty_check"), Some("(`qty` > 0)")]]).await
                                } else if q.contains("information_schema.tables") {
                                    match reply {
                                        DdlReply::View(_) => send_result(&mut s, 7, &[]).await,
                                        _ => {
                                            send_result(
                                                &mut s,
                                                7,
                                                &[&[
                                                    Some("InnoDB"),
                                                    Some("InnoDB,MyISAM"),
                                                    Some("Dynamic"),
                                                    Some(""),
                                                    Some("1"),
                                                    Some("Orders"),
                                                    Some(server_version),
                                                ]],
                                            )
                                            .await
                                        }
                                    }
                                } else if q.contains("information_schema.statistics")
                                    || q.contains("information_schema.triggers")
                                {
                                    send_result(&mut s, 1, &[]).await
                                } else {
                                    bad.lock().push(q);
                                    send_packet(&mut s, 1, b"\xff\x76\x04#42000unexpected").await
                                }
                            }
                        }
                        _ => break,
                    };
                    if !ok_sent {
                        break;
                    }
                }
            });
        }
    });
    let source = DataSource {
        driver: DbDriver::Mysql,
        host: "127.0.0.1".into(),
        port: Some(port),
        ssl: DbSslMode::Disable,
        ..Default::default()
    };
    let result = match Pool::connect(&source, None, None).await {
        Ok(pool) => {
            let details = DbManager::table_details_on(&pool, None, "shop", "orders").await;
            pool.close().await;
            details
        }
        Err(e) => Err(e),
    };
    server.abort();
    let _ = server.await;
    assert!(unexpected.lock().is_empty(), "unexpected MySQL introspection queries: {:?}", *unexpected.lock());
    let recorded = queries.lock().clone();
    Ok((result?, recorded))
}

#[tokio::test]
async fn mysql_table_details_uses_ddl_for_foreign_keys_gates_checks_and_falls_back() -> IdeResult<()> {
    // 1. MySQL 5.x table without CHECK: parses FKs (omitted action -> Restrict), preserves
    // properties/partitioning from shared DDL, and never queries key_column_usage or check_constraints.
    let (details, queries) = run_case(
        DdlReply::Table(
            "CREATE TABLE `orders` (\n  `id` int NOT NULL,\n  `customer_id` int,\n  \
             CONSTRAINT `orders_customer_fk` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`id`) ON DELETE CASCADE\n\
             ) ENGINE=InnoDB\n/*!50100 PARTITION BY HASH (`id`)\nPARTITIONS 2 */",
        ),
        "5.7.44",
    )
    .await?;
    assert_eq!(details.foreign_keys.len(), 1);
    assert_eq!(details.foreign_keys[0].name.as_deref(), Some("orders_customer_fk"));
    assert_eq!(details.foreign_keys[0].on_delete, Some(DbReferentialAction::Cascade));
    assert_eq!(details.foreign_keys[0].on_update, Some(DbReferentialAction::Restrict));
    assert_eq!(details.access_method.as_deref(), Some("InnoDB"));
    assert_eq!(details.partitioning.as_deref(), Some("HASH (`id`)"));
    assert!(details.checks.is_empty());
    assert!(!queries.iter().any(|q| q.contains("key_column_usage")), "{queries:?}");
    assert!(!queries.iter().any(|q| q.contains("check_constraints")), "{queries:?}");

    // 2. MySQL 8.x table with CHECK: skips key_column_usage, runs check_constraints, omitted action -> NoAction.
    let (details, queries) = run_case(
        DdlReply::Table(
            "CREATE TABLE `orders` (\n  `id` int NOT NULL,\n  `qty` int,\n  \
             CONSTRAINT `orders_fk` FOREIGN KEY (`id`) REFERENCES `customers` (`id`),\n  \
             CONSTRAINT `orders_qty_check` CHECK ((`qty` > 0))\n) ENGINE=InnoDB",
        ),
        "8.0.33",
    )
    .await?;
    assert_eq!(details.foreign_keys.len(), 1);
    assert_eq!(details.foreign_keys[0].on_delete, Some(DbReferentialAction::NoAction));
    assert_eq!(details.checks.len(), 1);
    assert_eq!(details.checks[0].name, "orders_qty_check");
    assert!(!queries.iter().any(|q| q.contains("key_column_usage")), "{queries:?}");
    assert!(queries.iter().any(|q| q.contains("check_constraints")), "{queries:?}");

    // 3. View (4-column SHOW CREATE TABLE response): no FKs/checks and no catalog fallback.
    let (details, queries) = run_case(
        DdlReply::View("CREATE ALGORITHM=UNDEFINED DEFINER=`root`@`%` SQL SECURITY DEFINER VIEW `orders` AS select 1"),
        "8.0.33",
    )
    .await?;
    assert!(details.foreign_keys.is_empty() && details.checks.is_empty());
    assert!(!queries.iter().any(|q| q.contains("key_column_usage")), "{queries:?}");
    assert!(!queries.iter().any(|q| q.contains("check_constraints")), "{queries:?}");

    // 4. SHOW CREATE TABLE fails, returns empty, or is truncated: falls back to catalog FK + check queries.
    for fallback in [DdlReply::Denied, DdlReply::Empty, DdlReply::Table("CREATE TABLE `orders` (\n  `id` int")] {
        let (details, queries) = run_case(fallback, "8.0.33").await?;
        assert_eq!(details.foreign_keys.len(), 1);
        assert_eq!(details.foreign_keys[0].name.as_deref(), Some("fallback_fk"));
        assert_eq!(details.checks.len(), 1);
        assert!(
            queries.iter().any(|q| q.contains("key_column_usage") && q.contains("r.constraint_schema")),
            "{queries:?}"
        );
        assert!(queries.iter().any(|q| q.contains("check_constraints")), "{queries:?}");
    }
    Ok(())
}
