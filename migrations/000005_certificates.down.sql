ALTER TABLE qk_web_endpoint DROP COLUMN IF EXISTS tls_verified;
ALTER TABLE qk_web_endpoint DROP COLUMN IF EXISTS cipher;
ALTER TABLE qk_web_endpoint DROP COLUMN IF EXISTS tls_version;
ALTER TABLE qk_web_endpoint DROP COLUMN IF EXISTS cert_id;
ALTER TABLE qk_port DROP COLUMN IF EXISTS cert_id;
DROP TABLE IF EXISTS qk_certificate;
