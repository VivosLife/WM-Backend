-- Wrong passwords per email, by its HMAC and whether or not an account has it, so guessing one account's password stops
-- after 5 tries in 15 minutes from any number of addresses (src/auth.ts; developer, 14 Dec 2026).
CREATE TABLE sign_in_tries (
  email_hash bytea PRIMARY KEY,
  tries      integer NOT NULL CHECK (tries > 0),
  since      timestamptz NOT NULL DEFAULT now()
);
