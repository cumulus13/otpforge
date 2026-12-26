//! PostgreSQL backend (TLS via rustls, optional mutual TLS).

use std::sync::Arc;
use std::time::Duration;

use postgres::config::SslMode as PgSslMode;
use postgres::{Client, Config, NoTls};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

use super::{schema_sql, split_table, PgConfig, Remote, RemoteBlob, SslMode, MAX_BLOB_BYTES};
use crate::error::{Error, Result};

pub(crate) struct PgRemote {
    cfg: PgConfig,
    password: Option<Zeroizing<String>>,
    client: Option<Client>,
}

impl PgRemote {
    pub(crate) fn new(cfg: PgConfig, password: Option<Zeroizing<String>>) -> Self {
        Self {
            cfg,
            password,
            client: None,
        }
    }

    fn table(&self) -> String {
        match split_table(&self.cfg.table) {
            Ok((Some(schema), name)) => format!("\"{schema}\".\"{name}\""),
            Ok((None, name)) => format!("\"{name}\""),
            // Unreachable for validated configs; keep the SQL inert if it ever happens.
            Err(_) => "\"invalid\"".to_owned(),
        }
    }

    fn client(&mut self) -> Result<&mut Client> {
        if self.client.is_none() {
            self.client = Some(connect(
                &self.cfg,
                self.password.as_ref().map(|p| p.as_str()),
            )?);
        }
        Ok(self.client.as_mut().expect("client was just created"))
    }
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut cur = e.source();
    while let Some(next) = cur {
        let part = next.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        cur = next.source();
    }
    text
}

fn db_err(e: postgres::Error, table: &str) -> Error {
    if let Some(db) = e.as_db_error() {
        let hint = match db.code().code() {
            "42P01" => format!(" -- create it with `otpforge remote init` (or `otpforge remote init --print-sql` for a DBA); table: {table}"),
            "42501" => format!(" -- the role needs SELECT, INSERT and UPDATE on {table}"),
            "28P01" | "28000" => " -- check the user, password or token".to_owned(),
            _ => String::new(),
        };
        return Error::Remote(format!("{}{hint}", db.message()));
    }
    Error::Remote(chain(&e))
}

fn connect(cfg: &PgConfig, password: Option<&str>) -> Result<Client> {
    let mut c = Config::new();
    c.host(&cfg.host)
        .port(cfg.port)
        .user(&cfg.user)
        .dbname(&cfg.dbname)
        .application_name("otpforge")
        .connect_timeout(Duration::from_secs(cfg.connect_timeout_secs))
        .keepalives(true)
        .keepalives_idle(Duration::from_secs(30));
    if let Some(pw) = password {
        c.password(pw);
    }
    let result = if cfg.sslmode == SslMode::Disable {
        c.ssl_mode(PgSslMode::Disable).connect(NoTls)
    } else {
        c.ssl_mode(PgSslMode::Require)
            .connect(MakeRustlsConnect::new(tls_config(cfg)?))
    };
    result.map_err(|e| {
        let detail = chain(&e);
        let mut msg = format!("cannot connect to {}:{}: {detail}", cfg.host, cfg.port);
        let lower = detail.to_lowercase();
        if ["no such host", "lookup address", "name or service not known", "nodename nor servname", "temporary failure in name resolution"]
            .iter()
            .any(|m| lower.contains(m))
        {
            msg.push_str(&format!(
                " -- the host name '{}' cannot be resolved: check the spelling and your DNS/VPN; --host takes only a name or IP (the port goes in --port or as host:port)",
                cfg.host
            ));
        } else if password.is_none() && e.as_db_error().is_none() {
            msg.push_str(
                " (no password was supplied: set OTPFORGE_REMOTE_PASSWORD, store it with `otpforge remote set --password`, or configure --password-cmd, if the server needs one)",
            );
        }
        Error::Remote(msg)
    })
}

#[derive(Debug)]
struct CaOnly {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for CaOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// `sslmode=require`: encrypt but accept any certificate (like libpq).
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_err<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> Error + '_ {
    move |e| Error::Remote(format!("TLS setup: {what}: {e}"))
}

fn tls_config(cfg: &PgConfig) -> Result<ClientConfig> {
    // rustls deprecated this constructor because the ring provider lacks post-quantum key
    // exchange; that is irrelevant for a database link and ring cross-compiles everywhere.
    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());

    let mut roots = RootCertStore::empty();
    match &cfg.sslrootcert {
        Some(path) => {
            for cert in CertificateDer::pem_file_iter(path).map_err(tls_err(&format!(
                "cannot read sslrootcert {}",
                path.display()
            )))? {
                let cert = cert.map_err(tls_err("invalid certificate in sslrootcert"))?;
                roots
                    .add(cert)
                    .map_err(tls_err("unusable certificate in sslrootcert"))?;
            }
            if roots.is_empty() {
                return Err(Error::Remote(format!(
                    "TLS setup: {} contains no certificates",
                    path.display()
                )));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }

    let base = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(tls_err("protocol versions"))?;
    let wants_client = match cfg.sslmode {
        SslMode::VerifyFull => base.with_root_certificates(roots),
        SslMode::VerifyCa => {
            let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(tls_err("certificate verifier"))?;
            base.dangerous()
                .with_custom_certificate_verifier(Arc::new(CaOnly { inner }))
        }
        SslMode::Require | SslMode::Disable => base
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider))),
    };

    match (&cfg.sslcert, &cfg.sslkey) {
        (Some(cert_path), Some(key_path)) => {
            let certs = CertificateDer::pem_file_iter(cert_path)
                .map_err(tls_err(&format!(
                    "cannot read sslcert {}",
                    cert_path.display()
                )))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(tls_err("invalid certificate in sslcert"))?;
            let key = PrivateKeyDer::from_pem_file(key_path).map_err(tls_err(&format!(
                "cannot read sslkey {}",
                key_path.display()
            )))?;
            wants_client
                .with_client_auth_cert(certs, key)
                .map_err(tls_err("client certificate"))
        }
        _ => Ok(wants_client.with_no_client_auth()),
    }
}

fn device() -> String {
    let host = ["HOSTNAME", "COMPUTERNAME"]
        .iter()
        .find_map(|v| std::env::var(v).ok())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".into());
    format!("otpforge/{} {host}", env!("CARGO_PKG_VERSION"))
}

impl Remote for PgRemote {
    fn describe(&self) -> String {
        format!(
            "postgres://{}@{}:{}/{} ({}, id {})",
            self.cfg.user,
            self.cfg.host,
            self.cfg.port,
            self.cfg.dbname,
            self.cfg.table,
            self.cfg.vault_id
        )
    }

    fn version(&mut self) -> Result<Option<String>> {
        let (sql, id, table) = (
            format!("SELECT revision::text FROM {} WHERE id = $1", self.table()),
            self.cfg.vault_id.clone(),
            self.cfg.table.clone(),
        );
        let row = self
            .client()?
            .query_opt(&sql, &[&id])
            .map_err(|e| db_err(e, &table))?;
        Ok(row.map(|r| r.get::<_, String>(0)))
    }

    fn load(&mut self) -> Result<Option<RemoteBlob>> {
        let (sql, id, table) = (
            format!(
                "SELECT revision::text, data FROM {} WHERE id = $1",
                self.table()
            ),
            self.cfg.vault_id.clone(),
            self.cfg.table.clone(),
        );
        let row = self
            .client()?
            .query_opt(&sql, &[&id])
            .map_err(|e| db_err(e, &table))?;
        match row {
            None => Ok(None),
            Some(r) => {
                let data: Vec<u8> = r.get(1);
                if data.len() > MAX_BLOB_BYTES {
                    return Err(Error::Remote(
                        "stored vault is unreasonably large; refusing to use it".into(),
                    ));
                }
                Ok(Some(RemoteBlob {
                    version: r.get(0),
                    data,
                }))
            }
        }
    }

    fn store(&mut self, data: &[u8], expected: Option<&str>) -> Result<String> {
        if data.len() > MAX_BLOB_BYTES {
            return Err(Error::Remote("vault is too large to sync".into()));
        }
        let table_sql = self.table();
        let id = self.cfg.vault_id.clone();
        let table = self.cfg.table.clone();
        let sha = data_encoding::HEXLOWER.encode(&Sha256::digest(data));
        let by = device();
        let data = data.to_vec();
        match expected {
            None => {
                let sql = format!(
                    "INSERT INTO {table_sql} (id, revision, data, sha256, updated_by) \
                     VALUES ($1, 1, $2, $3, $4) ON CONFLICT (id) DO NOTHING"
                );
                let n = self
                    .client()?
                    .execute(&sql, &[&id, &data, &sha, &by])
                    .map_err(|e| db_err(e, &table))?;
                if n == 0 {
                    Err(Error::Conflict)
                } else {
                    Ok("1".to_owned())
                }
            }
            Some(version) => {
                let revision: i64 = version
                    .parse()
                    .map_err(|_| Error::Remote(format!("invalid revision '{version}'")))?;
                let sql = format!(
                    "UPDATE {table_sql} SET data = $2, revision = revision + 1, sha256 = $3, \
                     updated_at = now(), updated_by = $5 WHERE id = $1 AND revision = $4 \
                     RETURNING revision::text"
                );
                let row = self
                    .client()?
                    .query_opt(&sql, &[&id, &data, &sha, &revision, &by])
                    .map_err(|e| db_err(e, &table))?;
                row.map(|r| r.get::<_, String>(0)).ok_or(Error::Conflict)
            }
        }
    }

    fn diagnose(&mut self) -> Result<Vec<String>> {
        let mut lines = Vec::new();
        let table = self.cfg.table.clone();
        let mode = self.cfg.sslmode;
        let client = self.client()?;
        let server: String = client
            .query_one("SELECT version()", &[])
            .map_err(|e| db_err(e, &table))?
            .get(0);
        lines.push(format!("server: {server}"));
        // Not every role may read pg_stat_ssl; TLS details are best effort.
        let tls = client
            .query_opt(
                "SELECT ssl, version, cipher FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                &[],
            )
            .ok()
            .flatten()
            .map(|r| {
                let on: bool = r.get(0);
                if on {
                    let v: Option<String> = r.get(1);
                    let c: Option<String> = r.get(2);
                    format!("yes ({} {})", v.unwrap_or_default(), c.unwrap_or_default())
                } else {
                    "no".to_owned()
                }
            })
            .unwrap_or_else(|| "unknown".to_owned());
        lines.push(format!("tls: {tls} (sslmode {mode})"));
        let sql = format!(
            "SELECT revision::text, length(data), updated_at::text, updated_by FROM {} WHERE id = $1",
            self.table()
        );
        let id = self.cfg.vault_id.clone();
        let row = self
            .client()?
            .query_opt(&sql, &[&id])
            .map_err(|e| db_err(e, &table))?;
        lines.push(match row {
            Some(r) => format!(
                "vault row '{id}': revision {}, {} bytes, updated {} by {}",
                r.get::<_, String>(0),
                r.get::<_, i32>(1),
                r.get::<_, String>(2),
                r.get::<_, String>(3)
            ),
            None => format!("vault row '{id}': not created yet (the first sync creates it)"),
        });
        Ok(lines)
    }

    fn init(&mut self) -> Result<()> {
        let sql = schema_sql(&self.cfg.table)?;
        let table = self.cfg.table.clone();
        self.client()?
            .batch_execute(&sql)
            .map_err(|e| db_err(e, &table))
    }
}
