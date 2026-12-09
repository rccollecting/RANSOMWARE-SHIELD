-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * tenant_signing_keys: the Ed25519 key that signs each tenant's envelopes,
--   stored as a versioned sealed value ("v<N>:" + nonce + ciphertext, AAD bound
--   to the tenant) so `shieldd secrets rotate-master` can re-encrypt it.
-- * master_key_rotations: progress of `shieldd secrets rotate-master` (design
--   18.5). Only the owner role (the CLI) touches it; shield_app has no grant.
--   Re-running is safe because every sealed value carries its key version, so
--   what is left to do is always "values not at to_version".

CREATE TABLE tenant_signing_keys (
  tenant_id  uuid PRIMARY KEY REFERENCES tenants (id),
  kid        text        NOT NULL,
  key_enc    bytea       NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
SELECT shield_apply_tenant_rls('tenant_signing_keys'::regclass);

CREATE TABLE master_key_rotations (
  id          bigserial PRIMARY KEY,
  to_version  integer     NOT NULL CHECK (to_version > 0),
  status      text        NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed')),
  resealed    bigint      NOT NULL DEFAULT 0,
  started_at  timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
REVOKE ALL ON master_key_rotations FROM shield_app;
REVOKE ALL ON SEQUENCE master_key_rotations_id_seq FROM shield_app;

-- +goose StatementEnd

-- +goose Down
DROP TABLE master_key_rotations;
DROP TABLE tenant_signing_keys;
