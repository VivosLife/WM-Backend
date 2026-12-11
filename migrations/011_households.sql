-- Households (partner sharing, ../mobile/PLAN.md phase 15 I): one owner and at most one member, each with a member id the
-- partner sees instead of the account's id. The household's records by part (mobile/src/store/parts.ts): me:<member>,
-- self:<member>, money, people, docs, each sealed with the household's own data key. Every account gets a household of one
-- the first time it asks (src/households.ts), as the data key needs the master key, which SQL never sees.
CREATE TABLE households (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  -- Deleting the owner's account deletes the household (making the member the owner first comes with invites).
  owner_id   uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  data_key   bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE members (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  household_id uuid NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  -- One household per account.
  user_id      uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  role         text NOT NULL CHECK (role IN ('owner', 'member')),
  joined_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE records (
  household_id uuid NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  part         text NOT NULL CHECK (part ~ '^((me|self):[a-z0-9-]{1,40}|money|people|docs)$'),
  version      integer NOT NULL CHECK (version > 0),
  envelope     bytea NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (household_id, part)
);
