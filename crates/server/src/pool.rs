//! The database pool, with SQLite's writers queued in front of it.
//!
//! SQLite lets one connection write at a time. A writer that has to wait inside SQLite
//! keeps its connection meanwhile, so while one large write is saved (a big vault
//! getting a new key takes minutes on a slow disk), a few refreshes or sign-ins would
//! use up the pool, and reading and `/health` would stop too. So every write waits for
//! its turn here, **before** it takes a connection: at most [`WRITE_WAIT`], then the
//! request is refused as busy (503, nothing written). PostgreSQL needs none of this.
//!
//! - [`Db::begin`] and statements run on `&Db` that aren't a `SELECT` take the turn by
//!   themselves; [`Db::writer`] is a connection with the turn.
//! - [`Db::snapshot`] and [`Db::acquire`] are for reading only and never wait. (In the
//!   tests SQLite refuses a write on them.)
//! - Never hold a connection, a transaction or the turn while asking for another: the
//!   tests' in-memory pool has one connection, where that never ends.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::stream::{self, BoxStream, StreamExt, TryStreamExt};
use sqlx::any::{AnyArguments, AnyQueryResult, AnyRow, AnyStatement, AnyTypeInfo};
use sqlx::pool::PoolConnection;
use sqlx::{Any, AnyConnection, AnyPool, Either, Error, Execute, Executor, SqlStr, Transaction};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How long a write waits for its turn: well below what the apps give a request (the
/// extension 15 s, a refresh on the iPhone 20 s, the others 30 s), so an app gets the
/// answer. A refresh written after its app gave up would leave the app with the token
/// before it, which ends the session once [`crate::auth::REFRESH_RETRY_SECS`] are over.
const WRITE_WAIT: Duration = Duration::from_secs(10);
/// How long a write waits that may be left out ([`Db::execute_if_free`]).
const SHORT_WAIT: Duration = Duration::from_millis(250);

/// A write got no turn within [`WRITE_WAIT`]; nothing was written.
#[derive(Debug, thiserror::Error)]
#[error("the database is busy with a long write")]
pub struct Busy;

/// Whether `e` says that a write got no turn ([`Busy`]).
pub fn is_busy(e: &Error) -> bool {
    matches!(e, Error::AnyDriverError(e) if e.is::<Busy>())
}

#[derive(Clone, Debug)]
pub struct Db {
    pool: AnyPool,
    /// SQLite's one writer (`None`: PostgreSQL).
    turn: Option<Arc<Semaphore>>,
    /// The tests' [`WRITE_WAIT`] in milliseconds (0: the real one).
    #[cfg(test)]
    pub wait_ms: Arc<std::sync::atomic::AtomicU64>,
}

type Turn = Option<OwnedSemaphorePermit>;

/// A connection or transaction that may write, with the turn it holds until it is gone.
#[derive(Debug)]
pub struct Writing<C> {
    // Dropped in this order: the turn last.
    conn: C,
    _turn: Turn,
}

pub type WriteTx = Writing<Transaction<'static, Any>>;
pub type Writer = Writing<PoolConnection<Any>>;

impl WriteTx {
    pub async fn commit(self) -> Result<(), Error> {
        self.conn.commit().await
    }

    #[cfg(test)]
    pub async fn rollback(self) -> Result<(), Error> {
        self.conn.rollback().await
    }
}

impl<C: Deref<Target = AnyConnection>> Deref for Writing<C> {
    type Target = AnyConnection;
    fn deref(&self) -> &AnyConnection {
        &self.conn
    }
}

impl<C: DerefMut<Target = AnyConnection>> DerefMut for Writing<C> {
    fn deref_mut(&mut self) -> &mut AnyConnection {
        &mut self.conn
    }
}

impl Db {
    pub fn new(pool: AnyPool, sqlite: bool) -> Self {
        Self {
            pool,
            turn: sqlite.then(|| Arc::new(Semaphore::new(1))),
            #[cfg(test)]
            wait_ms: Arc::default(),
        }
    }

    fn wait(&self) -> Duration {
        #[cfg(test)]
        {
            let ms = self.wait_ms.load(std::sync::atomic::Ordering::Relaxed);
            if ms > 0 {
                return Duration::from_millis(ms);
            }
        }
        WRITE_WAIT
    }

    /// The turn to write, or [`Busy`] after `wait`.
    async fn turn(&self, wait: Duration) -> Result<Turn, Error> {
        let Some(turn) = &self.turn else {
            return Ok(None);
        };
        match tokio::time::timeout(wait, turn.clone().acquire_owned()).await {
            Ok(permit) => Ok(Some(permit.expect("never closed"))),
            Err(_) => Err(Error::AnyDriverError(Box::new(Busy))),
        }
    }

    /// In the tests a connection taken for reading refuses to write, so any test that runs
    /// a write there finds it: it would wait inside SQLite and keep its connection.
    #[cfg(test)]
    async fn guard(&self, conn: &mut AnyConnection, writes: bool) -> Result<(), Error> {
        if self.turn.is_some() {
            let sql = if writes {
                "PRAGMA query_only = OFF"
            } else {
                "PRAGMA query_only = ON"
            };
            sqlx::query(sql).execute(conn).await?;
        }
        Ok(())
    }

    #[cfg(not(test))]
    async fn guard(&self, _conn: &mut AnyConnection, _writes: bool) -> Result<(), Error> {
        Ok(())
    }

    async fn conn(&self, writes: bool) -> Result<PoolConnection<Any>, Error> {
        let mut conn = self.pool.acquire().await?;
        self.guard(&mut conn, writes).await?;
        Ok(conn)
    }

    /// A transaction that writes.
    pub async fn begin(&self) -> Result<WriteTx, Error> {
        let turn = self.turn(self.wait()).await?;
        let mut tx = self.pool.begin().await?;
        self.guard(&mut tx, true).await?;
        Ok(Writing {
            conn: tx,
            _turn: turn,
        })
    }

    /// A transaction that only reads: one state of the database for several queries.
    pub async fn snapshot(&self) -> Result<Transaction<'static, Any>, Error> {
        let mut tx = self.pool.begin().await?;
        self.guard(&mut tx, false).await?;
        Ok(tx)
    }

    /// A connection for reading.
    pub async fn acquire(&self) -> Result<PoolConnection<Any>, Error> {
        self.conn(false).await
    }

    /// A connection that writes.
    pub async fn writer(&self) -> Result<Writer, Error> {
        let turn = self.turn(self.wait()).await?;
        Ok(Writing {
            conn: self.conn(true).await?,
            _turn: turn,
        })
    }

    /// [`Self::writer`] for work in the background, which nobody waits for: it waits
    /// for its turn as long as it takes.
    pub async fn patient_writer(&self) -> Result<Writer, Error> {
        let turn = self.turn(Duration::from_secs(86_400)).await?;
        Ok(Writing {
            conn: self.conn(true).await?,
            _turn: turn,
        })
    }

    /// Run a write that may be left out: `None` when another write holds the turn for
    /// longer than a moment.
    pub async fn execute_if_free<'q>(
        &self,
        query: impl Execute<'q, Any> + 'q,
    ) -> Result<Option<AnyQueryResult>, Error> {
        let _turn = match self.turn(SHORT_WAIT).await {
            Err(e) if is_busy(&e) => return Ok(None),
            turn => turn?,
        };
        let mut conn = self.conn(true).await?;
        conn.execute(query).await.map(Some)
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// A connection for one statement, with the turn when it writes.
    async fn one(&self, sql: &str) -> Result<Writer, Error> {
        if is_read(sql) {
            Ok(Writing {
                conn: self.conn(false).await?,
                _turn: None,
            })
        } else {
            self.writer().await
        }
    }
}

/// Whether a statement only reads. Anything unknown counts as a write.
fn is_read(sql: &str) -> bool {
    let sql = sql.trim_start();
    sql.get(..6)
        .is_some_and(|word| word.eq_ignore_ascii_case("select"))
}

/// A query taken apart to look at its SQL.
struct Taken {
    sql: SqlStr,
    arguments: Option<AnyArguments>,
    persistent: bool,
}

impl Taken {
    fn from<'q>(mut query: impl Execute<'q, Any>) -> Result<Self, Error> {
        Ok(Self {
            arguments: query.take_arguments().map_err(Error::Encode)?,
            persistent: query.persistent(),
            sql: query.sql(),
        })
    }
}

impl Execute<'_, Any> for Taken {
    fn sql(self) -> SqlStr {
        self.sql
    }

    fn statement(&self) -> Option<&AnyStatement> {
        None
    }

    fn take_arguments(&mut self) -> Result<Option<AnyArguments>, sqlx::error::BoxDynError> {
        Ok(self.arguments.take())
    }

    fn persistent(&self) -> bool {
        self.persistent
    }
}

/// One statement on a connection of its own, like on sqlx's pool; one that writes waits
/// for its turn first. (The rows come once all of them are there.)
impl<'p> Executor<'p> for &'_ Db {
    type Database = Any;

    fn fetch_many<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxStream<'e, Result<Either<AnyQueryResult, AnyRow>, Error>>
    where
        'p: 'e,
        E: 'q + Execute<'q, Any>,
    {
        let db = self.clone();
        let query = Taken::from(query);
        stream::once(async move {
            let query = query?;
            let mut conn = db.one(query.sql.as_str()).await?;
            let all: Vec<_> = conn.fetch_many(query).try_collect().await?;
            Ok::<_, Error>(stream::iter(all.into_iter().map(Ok)))
        })
        .try_flatten()
        .boxed()
    }

    fn fetch_optional<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, Result<Option<AnyRow>, Error>>
    where
        'p: 'e,
        E: 'q + Execute<'q, Any>,
    {
        let db = self.clone();
        let query = Taken::from(query);
        Box::pin(async move {
            let query = query?;
            let mut conn = db.one(query.sql.as_str()).await?;
            conn.fetch_optional(query).await
        })
    }

    fn prepare_with<'e>(
        self,
        sql: SqlStr,
        parameters: &'e [AnyTypeInfo],
    ) -> BoxFuture<'e, Result<AnyStatement, Error>>
    where
        'p: 'e,
    {
        let db = self.clone();
        Box::pin(async move { db.conn(false).await?.prepare_with(sql, parameters).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The extension waits 15 s for an answer, the shortest of all apps.
    #[tokio::test(start_paused = true)]
    async fn a_write_is_refused_before_the_apps_give_up() {
        sqlx::any::install_default_drivers();
        let db = Db::new(AnyPool::connect_lazy("sqlite::memory:").unwrap(), true);
        let _long_write = db.turn(WRITE_WAIT).await.unwrap();
        let began = tokio::time::Instant::now();
        assert!(is_busy(&db.begin().await.unwrap_err()));
        assert!(began.elapsed() <= Duration::from_secs(12));
    }

    #[test]
    fn only_a_select_reads() {
        for sql in ["SELECT 1", "  select x FROM y", "\n SELECT\n1"] {
            assert!(is_read(sql), "{sql}");
        }
        for sql in [
            "UPDATE a SET b = 1 RETURNING b",
            "WITH x AS (SELECT 1) DELETE FROM a",
            "DELETE FROM a",
            "VACUUM",
            "",
            "sel",
        ] {
            assert!(!is_read(sql), "{sql}");
        }
    }
}
