-- us: who is in the couple (whether there is a partner, married, each person's name and year of birth), a record every
-- member reads whatever is shared (src/households.ts mayRead; developer, 14 Dec 2026).
ALTER TABLE records DROP CONSTRAINT records_part_check;
ALTER TABLE records ADD CONSTRAINT records_part_check
  CHECK (part ~ '^((me|self):[a-z0-9-]{1,40}|money|people|docs|us)$');
