CREATE TABLE agenda_lock (
  owner TEXT PRIMARY KEY NOT NULL,
  salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  session_key TEXT NOT NULL,
  attempt_window INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0
);
