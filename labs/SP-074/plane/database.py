"""The way to the bookings: the one database that takes writes, wherever it is, and this site's own copy when none does."""

import queue
import time

import psycopg

from common import No
from sites import DATABASES, SITE, used

LEASE = "('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::int"   # PostgreSQL raises this number with each new leader
TLS = "sslmode=verify-full sslrootcert=/lab/trust.pem sslcert=/keys/me.pem sslkey=/keys/me-key.pem user=app dbname=bookings connect_timeout=2 keepalives_idle=3 keepalives_interval=1 keepalives_count=3 tcp_user_timeout=6000 options='-c statement_timeout=4000'"
READ_ONLY = "the bookings can be read and not changed until a database takes writes again"


def names(site=None):
    return [f"bookings-db-{n}.osa.test" for n, at in DATABASES.items() if site in (None, at)]


class Pool:
    """Connections to whichever of these databases answers as wanted. The last one that did is asked first, so a site that is lost costs its wait once."""

    def __init__(self, hosts, wants):
        self.hosts, self.wants, self.free, self.not_before = hosts, wants, queue.LifoQueue(), 0

    def open(self):
        if time.time() < self.not_before:   # a moment ago nobody took writes, so say so at once
            raise No(503, READ_ONLY)
        for host in list(self.hosts):
            try:
                db = psycopg.connect(f"host={host} target_session_attrs={self.wants} {TLS}", autocommit=True)
            except psycopg.OperationalError as error:
                used[host] = "read-only" in str(error)   # it answered, and it's a copy
                continue
            used[host] = True
            self.hosts = [host, *(h for h in self.hosts if h != host)]
            return db
        self.not_before = time.time() + 1.5
        raise No(503, READ_ONLY)

    def __call__(self, work):
        """Runs `work(db)` in a transaction. A connection that has gone stale gets one more try, before anything was changed."""
        for again in (True, False):
            try:
                db, fresh = self.free.get_nowait(), False
            except queue.Empty:
                db, fresh = self.open(), True
            try:
                with db.transaction():
                    got = work(db)
                self.free.put(db)
                return got
            except (psycopg.errors.ReadOnlySqlTransaction, psycopg.OperationalError) as error:
                db.close()
                if fresh or not again or getattr(error, "sent", False):
                    raise No(503, READ_ONLY) from None
            except Exception:
                db.close()
                raise
        raise No(503, READ_ONLY)


writes = Pool(names(), "read-write")
copy = Pool(names(SITE or None), "any")


def read(work):
    """From the database that takes writes, or from this site's own copy when there's none in reach."""
    try:
        return writes(work)
    except No:
        return copy(work)
