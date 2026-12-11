-- Partner invites (phase 15 I3): what each member shares with the other (the invite sheet's four choices), and the one
-- invitation a household may have waiting. The invited address is sealed with the household key and found by its HMAC;
-- the 8 character code is kept only as SHA-256, lasts an hour, and dies after five wrong tries (the owner asks for another).
ALTER TABLE members
  ADD COLUMN shares text[] NOT NULL DEFAULT '{}' CHECK (shares <@ ARRAY['cash', 'cover', 'people', 'docs']);

CREATE TABLE invites (
  household_id uuid PRIMARY KEY REFERENCES households(id) ON DELETE CASCADE,
  email        bytea NOT NULL,
  email_hash   bytea NOT NULL,
  -- The inviter's first name as their phone has it, so the email and the partner's phone can say who asked.
  from_name    bytea NOT NULL,
  shares       text[] NOT NULL CHECK (shares <@ ARRAY['cash', 'cover', 'people', 'docs'] AND cardinality(shares) > 0),
  code_hash    bytea NOT NULL,
  expires_at   timestamptz NOT NULL,
  attempts     integer NOT NULL DEFAULT 0,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX invites_email ON invites(email_hash);
