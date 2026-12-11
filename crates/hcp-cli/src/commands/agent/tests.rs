use super::*;
use std::net::Ipv4Addr;
use std::process::Command;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

const SERVER_NAME: &str = "hcp-agent-receiver.test";

fn openssl(dir: &Path, args: &[&str]) -> Result<()> {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "OpenSSL fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

pub(super) fn certificate(dir: &Path, name: &str) -> Result<TlsFiles> {
    let pem_key = format!("{name}.key");
    let csr = format!("{name}.csr");
    let der = format!("{name}.der");
    let der_key = format!("{name}-key.der");
    openssl(
        dir,
        &[
            "req",
            "-new",
            "-newkey",
            "ed25519",
            "-noenc",
            "-subj",
            &format!("/CN={name}"),
            "-addext",
            &format!("subjectAltName=DNS:{name}"),
            "-addext",
            "extendedKeyUsage=clientAuth,serverAuth",
            "-keyout",
            &pem_key,
            "-out",
            &csr,
        ],
    )?;
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-copy_extensions",
            "copy",
            "-days",
            "1",
            "-outform",
            "DER",
            "-out",
            &der,
        ],
    )?;
    openssl(
        dir,
        &[
            "pkcs8", "-topk8", "-nocrypt", "-in", &pem_key, "-outform", "DER", "-out", &der_key,
        ],
    )?;
    Ok(TlsFiles {
        ca: dir.join("ca.der"),
        cert: dir.join(der),
        key: dir.join(der_key),
    })
}

pub(super) fn test_ca(dir: &Path) -> Result<()> {
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ed25519",
            "-noenc",
            "-subj",
            "/CN=HCP temporary test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
            "-days",
            "1",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ],
    )?;
    openssl(
        dir,
        &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
    )
}

async fn close_receiver(
    endpoint: quinn::Endpoint,
    mut server: JoinHandle<Result<()>>,
) -> Result<()> {
    endpoint.close(0u32.into(), b"test finished");
    match timeout(Duration::from_secs(5), &mut server).await {
        Ok(shutdown) => shutdown?,
        Err(_) => {
            server.abort();
            anyhow::bail!("integrated QUIC server did not shut down");
        }
    }
}

#[tokio::test]
async fn revocation_fences_the_active_lease_and_same_quic_connection() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    test_ca(dir)?;
    let host = certificate(dir, SERVER_NAME)?;
    let caller = certificate(dir, "hcp-agent-caller.test")?;
    let path = dir.join("test.sqlite");
    let mut admin = Ledger::open(&path)?;
    let endpoint = transport::server_endpoint((Ipv4Addr::LOCALHOST, 0).into(), &host)?;
    let address = endpoint.local_addr()?;
    let server = tokio::spawn(transport::accept(
        endpoint.clone(),
        Arc::new(Mutex::new(Ledger::open(&path)?)),
    ));

    let result = async {
        let client = transport::Client::connect(address, SERVER_NAME, &caller).await?;
        let peer = read_peer_id(&caller.cert)?;
        let id = Uuid::new_v4();
        let submit = Request::Submit { id };
        let status = Request::Status { id };
        assert_eq!(client.request(&submit).await?, Reply::Denied);
        admin.enroll(&peer)?;
        assert_eq!(client.request(&submit).await?, Reply::Queued);
        assert_eq!(client.request(&submit).await?, Reply::Queued);
        let lease = admin
            .claim(unix_millis)?
            .context("expected a queued lease")?;
        assert_eq!(client.request(&status).await?, Reply::Running { epoch: 1 });
        admin.revoke(&peer)?;
        assert!(!admin.finish(&lease, unix_millis)?);
        assert_eq!(client.request(&status).await?, Reply::Denied);
        assert_eq!(client.request(&submit).await?, Reply::Denied);
        assert!(!Ledger::open(&path)?.trusted(&peer)?);
        Ok::<_, anyhow::Error>(())
    }
    .await;

    close_receiver(endpoint, server).await?;
    result
}

#[tokio::test]
async fn remote_worker_takeover_fences_the_old_lease_and_records_once() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    test_ca(dir)?;
    let receiver = certificate(dir, SERVER_NAME)?;
    let submitter = certificate(dir, "compute-submitter.test")?;
    let worker_a = certificate(dir, "compute-worker-a.test")?;
    let worker_b = certificate(dir, "compute-worker-b.test")?;
    let path = dir.join("takeover.sqlite");
    let mut admin = Ledger::open(&path)?;
    let peer = read_peer_id(&submitter.cert)?;
    admin.enroll_with_scope(&peer, true)?;
    admin.enroll_worker(&read_peer_id(&worker_a.cert)?)?;
    admin.enroll_worker(&read_peer_id(&worker_b.cert)?)?;
    let endpoint = transport::server_endpoint((Ipv4Addr::LOCALHOST, 0).into(), &receiver)?;
    let address = endpoint.local_addr()?;
    let server = tokio::spawn(transport::accept(
        endpoint.clone(),
        Arc::new(Mutex::new(Ledger::open(&path)?)),
    ));

    let result = async {
        let caller = transport::Client::connect(address, SERVER_NAME, &submitter).await?;
        let first = transport::Client::connect(address, SERVER_NAME, &worker_a).await?;
        let spare = transport::Client::connect(address, SERVER_NAME, &worker_b).await?;
        let id = Uuid::new_v4();
        let submit = Request::SubmitCompute { id };
        let claim_a = Uuid::new_v4();
        let claim_b = Uuid::new_v4();
        let request_a = Request::ClaimCompute { claim: claim_a };
        let request_b = Request::ClaimCompute { claim: claim_b };
        assert_eq!(first.request(&submit).await?, Reply::Denied);
        assert_eq!(caller.request(&request_a).await?, Reply::Denied);
        assert_eq!(caller.request(&submit).await?, Reply::Queued);
        let Reply::WorkerLease { lease: stale } = first.request(&request_a).await? else {
            anyhow::bail!("first worker received no lease");
        };
        assert_eq!(stale.id, id);
        assert_eq!(stale.epoch, 1);
        assert_eq!(spare.request(&request_b).await?, Reply::WorkerIdle);
        first.close().await;

        // Advance the authority's persisted clock without a wall-clock sleep.
        let expired = unix_millis()? + ledger::LEASE_MS;
        assert_eq!(admin.status(&peer, id, || Ok(expired))?, Reply::Queued);
        let Reply::WorkerLease { lease: active } = spare.request(&request_b).await? else {
            anyhow::bail!("spare worker received no replacement lease");
        };
        assert_eq!(active.id, id);
        assert_eq!(active.peer, peer);
        assert_eq!(active.epoch, stale.epoch + 1);
        let digest = compute::execute(&active, Duration::ZERO)?;
        let stale_finish = Request::FinishCompute {
            claim: claim_a,
            lease: stale,
            digest: digest.clone(),
        };
        let finish = Request::FinishCompute {
            claim: claim_b,
            lease: active,
            digest: digest.clone(),
        };
        let former = transport::Client::connect(address, SERVER_NAME, &worker_a).await?;
        assert_eq!(former.request(&stale_finish).await?, Reply::WorkerFenced);
        assert_eq!(former.request(&finish).await?, Reply::WorkerFenced);
        let receipt = spare.request(&finish).await?;
        assert_eq!(
            receipt,
            Reply::ComputeCompleted {
                epoch: 2,
                digest: digest.clone(),
                cpu_threads: compute::CPU_THREADS,
                memory_bytes: compute::MEMORY_BYTES,
            },
        );
        assert_eq!(spare.request(&finish).await?, receipt);
        assert_eq!(caller.request(&submit).await?, receipt);
        assert_eq!(former.request(&request_a).await?, Reply::WorkerFenced);

        let usage = serde_json::to_value(usage::read(&path)?)?;
        let entries = usage["entries"].as_array().context("missing usage list")?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["job_id"], id.to_string());
        assert_eq!(entries[0]["epoch"], 2);
        assert_eq!(entries[0]["digest"], digest);
        Ok::<_, anyhow::Error>(())
    }
    .await;

    close_receiver(endpoint, server).await?;
    result
}

#[tokio::test]
async fn reconnect_replays_compute_submit_after_a_lost_response() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    test_ca(dir)?;
    let receiver = certificate(dir, SERVER_NAME)?;
    let submitter = certificate(dir, "reconnect-submitter.test")?;
    let mut ledger = Ledger::open(&dir.join("reconnect.sqlite"))?;
    let peer = read_peer_id(&submitter.cert)?;
    ledger.enroll_with_scope(&peer, true)?;
    let endpoint = transport::server_endpoint((Ipv4Addr::LOCALHOST, 0).into(), &receiver)?;
    let address = endpoint.local_addr()?;
    let id = Uuid::new_v4();
    let listener = endpoint.clone();
    let server = tokio::spawn(async move {
        let connection = timeout(Duration::from_secs(10), async {
            listener
                .accept()
                .await
                .context("expected initial QUIC connection")?
                .await
                .context("initial QUIC handshake")
        })
        .await??;
        let (_send, mut receive) =
            timeout(Duration::from_secs(5), connection.accept_bi()).await??;
        let bytes = timeout(Duration::from_secs(5), receive.read_to_end(1024)).await??;
        assert!(matches!(
            serde_json::from_slice::<Request>(&bytes)?,
            Request::SubmitCompute { id: received } if received == id
        ));
        assert_eq!(
            ledger.submit_compute(&peer, id, unix_millis)?,
            Reply::Queued
        );
        connection.close(0u32.into(), b"test disconnect after commit");
        transport::accept(listener, Arc::new(Mutex::new(ledger))).await
    });

    let mut client = reconnect::ReconnectingClient::new(address, SERVER_NAME, &submitter)?;
    let result = async {
        let deadline = Instant::now() + Duration::from_secs(20);
        let reply = client
            .request(&Request::SubmitCompute { id }, deadline)
            .await?;
        assert_eq!(reply, Reply::Queued);
        assert_eq!(
            client.request(&Request::Status { id }, deadline).await?,
            Reply::Queued,
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    client.close().await;
    close_receiver(endpoint, server).await?;
    result
}
