CREATE TABLE habits (
  owner TEXT NOT NULL,
  id TEXT NOT NULL,
  title TEXT NOT NULL,
  PRIMARY KEY(owner,id)
);
CREATE TABLE habit_days (
  owner TEXT NOT NULL,
  habit_id TEXT NOT NULL,
  day TEXT NOT NULL,
  PRIMARY KEY(owner,habit_id,day)
);
