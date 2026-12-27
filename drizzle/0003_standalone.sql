CREATE TABLE standalone_attempts (
  id INTEGER PRIMARY KEY CHECK(id=1),
  attempt_window INTEGER NOT NULL,
  attempts INTEGER NOT NULL
);
