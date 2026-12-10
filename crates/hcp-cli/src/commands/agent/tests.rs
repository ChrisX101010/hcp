use super::*;
use std::net::Ipv4Addr;
use std::process::Command;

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
    let mut server = tokio::spawn(transport::accept(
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

    endpoint.close(0u32.into(), b"test finished");
    match tokio::time::timeout(Duration::from_secs(5), &mut server).await {
        Ok(shutdown) => shutdown??,
        Err(_) => {
            server.abort();
            anyhow::bail!("integrated QUIC server did not shut down");
        }
    }
    result
}
