CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE OR REPLACE FUNCTION qk_set_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE qk_user (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username varchar(64) NOT NULL,
    display_name varchar(128) NOT NULL,
    email varchar(255),
    password_hash varchar(255) NOT NULL,
    status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED', 'LOCKED')),
    failed_login_count int NOT NULL DEFAULT 0,
    locked_until timestamptz,
    password_changed_at timestamptz,
    last_login_at timestamptz,
    last_login_ip inet,
    created_by bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);
CREATE UNIQUE INDEX uk_user_username ON qk_user (lower(username)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX uk_user_email ON qk_user (lower(email)) WHERE deleted_at IS NULL AND email IS NOT NULL;

CREATE TABLE qk_role (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code varchar(64) NOT NULL UNIQUE,
    name varchar(128) NOT NULL,
    permissions text[] NOT NULL DEFAULT '{}',
    is_builtin boolean NOT NULL DEFAULT false,
    description varchar(512),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE qk_user_role (
    user_id bigint NOT NULL REFERENCES qk_user(id),
    role_id bigint NOT NULL REFERENCES qk_role(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX idx_user_role_role ON qk_user_role (role_id);

CREATE TABLE qk_system_setting (
    key varchar(128) PRIMARY KEY,
    value jsonb NOT NULL,
    description varchar(512),
    updated_by bigint REFERENCES qk_user(id),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE qk_project (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code varchar(64) NOT NULL,
    name varchar(128) NOT NULL,
    department varchar(128),
    owner_user_id bigint REFERENCES qk_user(id),
    owner_name varchar(64),
    owner_contact varchar(128),
    criticality varchar(16) NOT NULL DEFAULT 'NORMAL' CHECK (criticality IN ('CORE', 'IMPORTANT', 'NORMAL')),
    description varchar(1024),
    status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
    created_by bigint REFERENCES qk_user(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);
CREATE UNIQUE INDEX uk_project_code ON qk_project (code) WHERE deleted_at IS NULL;

CREATE TABLE qk_file_object (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    bucket varchar(64) NOT NULL,
    object_key varchar(1024) NOT NULL,
    file_name varchar(255) NOT NULL,
    content_type varchar(128),
    size_bytes bigint NOT NULL DEFAULT 0,
    sha256 char(64),
    category varchar(32) NOT NULL CHECK (category IN ('AUTHORIZATION_DOC', 'IMPORT', 'RAW_OUTPUT', 'EVIDENCE', 'REPORT', 'TEMPLATE_PACKAGE', 'OTHER')),
    expire_at timestamptz,
    created_by bigint REFERENCES qk_user(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (bucket, object_key)
);

CREATE TABLE qk_authorization (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    auth_no varchar(64) NOT NULL UNIQUE,
    title varchar(255) NOT NULL,
    project_id bigint REFERENCES qk_project(id),
    grantor_org varchar(255) NOT NULL,
    grantor_contact varchar(255),
    basis_file_id bigint REFERENCES qk_file_object(id),
    valid_from timestamptz NOT NULL,
    valid_to timestamptz NOT NULL,
    status varchar(24) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'ACTIVE', 'SUSPENDED', 'EXPIRED', 'REVOKED')),
    max_scan_level varchar(16) NOT NULL DEFAULT 'STANDARD' CHECK (max_scan_level IN ('QUICK', 'STANDARD', 'DEEP')),
    allow_subdomain_enum boolean NOT NULL DEFAULT true,
    allow_udp boolean NOT NULL DEFAULT false,
    allow_intrusive boolean NOT NULL DEFAULT false,
    allow_active_web_scan boolean NOT NULL DEFAULT false,
    allow_internal boolean NOT NULL DEFAULT false,
    max_pps int NOT NULL DEFAULT 1000 CHECK (max_pps > 0),
    max_http_rps int NOT NULL DEFAULT 50 CHECK (max_http_rps > 0),
    max_concurrency int NOT NULL DEFAULT 10 CHECK (max_concurrency > 0),
    time_windows jsonb,
    emergency_stopped boolean NOT NULL DEFAULT false,
    emergency_stopped_by bigint REFERENCES qk_user(id),
    emergency_stopped_at timestamptz,
    applicant_id bigint REFERENCES qk_user(id),
    approved_by bigint REFERENCES qk_user(id),
    approved_at timestamptz,
    remark varchar(1024),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (valid_to > valid_from),
    CHECK (approved_by IS NULL OR approved_by <> applicant_id)
);
CREATE INDEX idx_authorization_status ON qk_authorization (status, valid_to);
CREATE INDEX idx_authorization_project ON qk_authorization (project_id);

CREATE TABLE qk_authorization_scope (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    authorization_id bigint NOT NULL REFERENCES qk_authorization(id) ON DELETE CASCADE,
    effect varchar(8) NOT NULL CHECK (effect IN ('INCLUDE', 'EXCLUDE')),
    rule_type varchar(16) NOT NULL CHECK (rule_type IN ('DOMAIN_EXACT', 'DOMAIN_SUFFIX', 'IP', 'CIDR', 'URL_PREFIX')),
    rule_value varchar(2048) NOT NULL,
    network cidr,
    domain varchar(253),
    domain_reversed varchar(253),
    ports varchar(256),
    remark varchar(512),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((rule_type IN ('IP', 'CIDR') AND network IS NOT NULL) OR (rule_type IN ('DOMAIN_EXACT', 'DOMAIN_SUFFIX', 'URL_PREFIX') AND domain IS NOT NULL))
);
CREATE INDEX idx_auth_scope_auth ON qk_authorization_scope (authorization_id);
CREATE INDEX idx_auth_scope_network ON qk_authorization_scope USING gist (network inet_ops) WHERE network IS NOT NULL;
CREATE INDEX idx_auth_scope_domain ON qk_authorization_scope (domain_reversed text_pattern_ops) WHERE domain_reversed IS NOT NULL;
CREATE UNIQUE INDEX uk_auth_scope_rule ON qk_authorization_scope (authorization_id, effect, rule_type, rule_value);

CREATE TABLE qk_asset (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_type varchar(16) NOT NULL CHECK (asset_type IN ('DOMAIN', 'IP', 'CIDR', 'URL')),
    asset_value varchar(2048) NOT NULL,
    asset_name varchar(255),
    project_id bigint REFERENCES qk_project(id),
    owner_user_id bigint REFERENCES qk_user(id),
    criticality varchar(16),
    source varchar(16) NOT NULL CHECK (source IN ('MANUAL', 'IMPORT', 'DISCOVERY', 'API')),
    discovery_engine varchar(32),
    discovered_by_task_id bigint,
    scope_status varchar(20) NOT NULL DEFAULT 'PENDING_CONFIRM' CHECK (scope_status IN ('IN_SCOPE', 'OUT_OF_SCOPE', 'EXCLUDED', 'PENDING_CONFIRM')),
    matched_authorization_id bigint REFERENCES qk_authorization(id),
    scope_checked_at timestamptz,
    scope_confirmed_by bigint REFERENCES qk_user(id),
    exposure varchar(16) NOT NULL DEFAULT 'UNKNOWN' CHECK (exposure IN ('PUBLIC', 'CDN', 'INTERNAL', 'UNKNOWN')),
    status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE', 'ARCHIVED')),
    is_enabled boolean NOT NULL DEFAULT true,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    last_scanned_at timestamptz,
    remark varchar(1024),
    created_by bigint REFERENCES qk_user(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz,
    CHECK (criticality IS NULL OR criticality IN ('CORE', 'IMPORTANT', 'NORMAL'))
);
CREATE UNIQUE INDEX uk_asset_value ON qk_asset (asset_type, asset_value) WHERE deleted_at IS NULL;
CREATE INDEX idx_asset_project ON qk_asset (project_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_asset_owner ON qk_asset (owner_user_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_asset_scope ON qk_asset (scope_status) WHERE deleted_at IS NULL;
CREATE INDEX idx_asset_value_trgm ON qk_asset USING gin (asset_value gin_trgm_ops);

CREATE TABLE qk_asset_domain (
    asset_id bigint PRIMARY KEY REFERENCES qk_asset(id) ON DELETE CASCADE,
    fqdn varchar(253) NOT NULL UNIQUE,
    root_domain varchar(253) NOT NULL,
    domain_reversed varchar(253) NOT NULL,
    level smallint NOT NULL,
    is_wildcard boolean NOT NULL DEFAULT false,
    is_resolvable boolean,
    last_resolved_at timestamptz
);
CREATE INDEX idx_asset_domain_root ON qk_asset_domain (root_domain);

CREATE TABLE qk_asset_ip (
    asset_id bigint PRIMARY KEY REFERENCES qk_asset(id) ON DELETE CASCADE,
    ip inet NOT NULL UNIQUE,
    ip_version smallint NOT NULL CHECK (ip_version IN (4, 6)),
    is_private boolean NOT NULL DEFAULT false,
    is_cdn boolean NOT NULL DEFAULT false,
    cdn_provider varchar(64),
    is_waf boolean NOT NULL DEFAULT false,
    waf_provider varchar(64),
    cloud_provider varchar(64),
    asn int,
    as_org varchar(255),
    country varchar(8),
    region varchar(64),
    reverse_dns varchar(253),
    intel_updated_at timestamptz
);
CREATE INDEX idx_asset_ip_gist ON qk_asset_ip USING gist (ip inet_ops);

CREATE TABLE qk_asset_network (
    asset_id bigint PRIMARY KEY REFERENCES qk_asset(id) ON DELETE CASCADE,
    network cidr NOT NULL UNIQUE,
    ip_version smallint NOT NULL CHECK (ip_version IN (4, 6)),
    prefix_len smallint NOT NULL
);
CREATE INDEX idx_asset_network_gist ON qk_asset_network USING gist (network inet_ops);

CREATE TABLE qk_audit_log (
    id bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    user_id bigint,
    username varchar(64),
    action varchar(64) NOT NULL,
    resource_type varchar(64) NOT NULL,
    resource_id varchar(64),
    result varchar(16) NOT NULL DEFAULT 'SUCCESS' CHECK (result IN ('SUCCESS', 'FAILURE')),
    detail jsonb,
    client_ip inet,
    user_agent varchar(512),
    trace_id varchar(64),
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX idx_audit_log_user ON qk_audit_log (user_id, occurred_at DESC);
CREATE INDEX idx_audit_log_resource ON qk_audit_log (resource_type, resource_id, occurred_at DESC);

DO $$
DECLARE
    month_start date;
    suffix text;
BEGIN
    FOR i IN 0..2 LOOP
        month_start := date_trunc('month', now())::date + (i || ' months')::interval;
        suffix := to_char(month_start, 'YYYY_MM');
        EXECUTE format('CREATE TABLE qk_audit_log_%s PARTITION OF qk_audit_log FOR VALUES FROM (%L) TO (%L)', suffix, month_start, month_start + interval '1 month');
    END LOOP;
END $$;

DO $$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['qk_user', 'qk_role', 'qk_project', 'qk_authorization', 'qk_asset'] LOOP
        EXECUTE format('CREATE TRIGGER trg_%s_updated BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION qk_set_updated_at()', table_name, table_name);
    END LOOP;
END $$;

INSERT INTO qk_role (code, name, permissions, is_builtin, description) VALUES
    ('SYS_ADMIN', '系统管理员', '{"*"}', true, '系统配置、用户、引擎、Worker 与全局紧急停止'),
    ('SEC_ADMIN', '安全管理员', '{"authorization:*","policy:*","template:review","task:approve","estop:auth"}', true, '授权审批、策略与模板审核'),
    ('SEC_OPERATOR', '安全运营', '{"asset:*","project:read","project:write","task:create","task:control","finding:*","report:*","evidence:read"}', true, '资产、扫描任务和漏洞处置'),
    ('ASSET_OWNER', '资产负责人', '{"asset:read:own","finding:read:own","finding:update:own"}', true, '本人负责资产和漏洞'),
    ('AUDITOR', '审计员', '{"audit:read","*:read"}', true, '只读审计')
ON CONFLICT (code) DO NOTHING;

INSERT INTO qk_system_setting (key, value, description) VALUES
    ('risk.scoring', '{"criticality":{"CORE":1.2,"IMPORTANT":1.0,"NORMAL":0.8},"exposure":{"PUBLIC":1.1,"CDN":1.0,"INTERNAL":0.8},"kev_bonus":1.5,"epss_threshold":0.5,"epss_bonus":1.0}', '风险评分参数'),
    ('retention.days', '{"scan_log":90,"port_observation":180,"vuln_occurrence":365,"raw_artifact":90}', '数据保留期限')
ON CONFLICT (key) DO NOTHING;
