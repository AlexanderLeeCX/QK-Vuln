CREATE TABLE qk_asset_relation (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    src_asset_id bigint NOT NULL REFERENCES qk_asset(id) ON DELETE CASCADE,
    dst_asset_id bigint NOT NULL REFERENCES qk_asset(id) ON DELETE CASCADE,
    relation_type varchar(16) NOT NULL CHECK (relation_type IN ('SUBDOMAIN_OF', 'RESOLVES_TO', 'CNAME_TO', 'CONTAINS', 'HOSTS')),
    source varchar(32) NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (src_asset_id, dst_asset_id, relation_type),
    CHECK (src_asset_id <> dst_asset_id)
);
CREATE INDEX idx_asset_relation_dst ON qk_asset_relation (dst_asset_id, relation_type);

CREATE TABLE qk_dns_record (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    domain_asset_id bigint NOT NULL REFERENCES qk_asset(id) ON DELETE CASCADE,
    record_type varchar(8) NOT NULL CHECK (record_type IN ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'PTR')),
    record_value varchar(1024) NOT NULL,
    ttl int,
    is_active boolean NOT NULL DEFAULT true,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (domain_asset_id, record_type, record_value)
);
CREATE INDEX idx_dns_record_value ON qk_dns_record (record_type, record_value) WHERE is_active;

CREATE TABLE qk_web_endpoint (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    url varchar(2048) NOT NULL,
    url_hash char(64) NOT NULL UNIQUE,
    scheme varchar(8) NOT NULL CHECK (scheme IN ('http', 'https')),
    host varchar(253) NOT NULL,
    port int NOT NULL CHECK (port BETWEEN 1 AND 65535),
    path varchar(1024) NOT NULL DEFAULT '/',
    host_asset_id bigint REFERENCES qk_asset(id) ON DELETE CASCADE,
    port_id bigint REFERENCES qk_port(id) ON DELETE SET NULL,
    ip inet,
    status_code smallint,
    title varchar(512),
    content_type varchar(128),
    content_length bigint,
    webserver varchar(255),
    location varchar(2048),
    body_hash char(64),
    favicon_hash varchar(64),
    tech jsonb,
    cdn_name varchar(64),
    waf_name varchar(64),
    response_time_ms int,
    status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE')),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    last_task_id bigint REFERENCES qk_scan_task(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_web_host ON qk_web_endpoint (host);
CREATE INDEX idx_web_host_asset ON qk_web_endpoint (host_asset_id);
CREATE INDEX idx_web_port ON qk_web_endpoint (port_id);
CREATE INDEX idx_web_status_code ON qk_web_endpoint (status_code) WHERE status = 'ACTIVE';
CREATE TRIGGER trg_qk_web_endpoint_updated BEFORE UPDATE ON qk_web_endpoint FOR EACH ROW EXECUTE FUNCTION qk_set_updated_at();

CREATE TABLE qk_fingerprint (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_type varchar(8) NOT NULL CHECK (target_type IN ('PORT', 'WEB')),
    port_id bigint REFERENCES qk_port(id) ON DELETE CASCADE,
    web_endpoint_id bigint REFERENCES qk_web_endpoint(id) ON DELETE CASCADE,
    category varchar(24) NOT NULL CHECK (category IN ('WEB_SERVER', 'FRAMEWORK', 'CMS', 'LANGUAGE', 'DATABASE', 'MIDDLEWARE', 'OS', 'CDN', 'WAF', 'JS_LIBRARY', 'OTHER')),
    vendor varchar(128),
    product varchar(128) NOT NULL,
    version varchar(64),
    cpe varchar(255),
    source varchar(32) NOT NULL,
    confidence smallint NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    is_active boolean NOT NULL DEFAULT true,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((target_type = 'PORT' AND port_id IS NOT NULL AND web_endpoint_id IS NULL) OR (target_type = 'WEB' AND web_endpoint_id IS NOT NULL AND port_id IS NULL))
);
CREATE UNIQUE INDEX uk_fingerprint ON qk_fingerprint (target_type, COALESCE(port_id, 0), COALESCE(web_endpoint_id, 0), lower(product), COALESCE(version, ''), source);
CREATE INDEX idx_fingerprint_product ON qk_fingerprint (lower(product), version) WHERE is_active;
