CREATE TABLE entries (
  owner TEXT NOT NULL,
  id TEXT NOT NULL,
  day TEXT NOT NULL,
  title TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('Nota','Recordatorio')),
  body TEXT NOT NULL,
  PRIMARY KEY(owner,id)
);
CREATE INDEX entries_by_day ON entries(owner,day);
