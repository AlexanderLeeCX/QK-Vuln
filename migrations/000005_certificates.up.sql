CREATE TABLE qk_certificate (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sha256 char(64) NOT NULL UNIQUE,
    subject_cn varchar(255),
    subject_org varchar(255),
    issuer_cn varchar(255),
    issuer_org varchar(255),
    san text[] NOT NULL DEFAULT '{}',
    serial_number varchar(128),
    not_before timestamptz,
    not_after timestamptz,
    is_self_signed boolean,
    is_expired boolean,
    is_mismatched boolean,
    is_untrusted boolean,
    is_wildcard boolean,
    signature_algo varchar(64),
    public_key_algo varchar(32),
    public_key_bits int,
    pem text,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_cert_not_after ON qk_certificate (not_after);
CREATE INDEX idx_cert_san ON qk_certificate USING gin (san);

ALTER TABLE qk_port ADD COLUMN cert_id bigint REFERENCES qk_certificate(id);
ALTER TABLE qk_web_endpoint ADD COLUMN cert_id bigint REFERENCES qk_certificate(id);
ALTER TABLE qk_web_endpoint ADD COLUMN tls_version varchar(32);
ALTER TABLE qk_web_endpoint ADD COLUMN cipher varchar(128);
ALTER TABLE qk_web_endpoint ADD COLUMN tls_verified boolean;
CREATE INDEX idx_web_cert ON qk_web_endpoint (cert_id);
CREATE INDEX idx_port_cert ON qk_port (cert_id);
