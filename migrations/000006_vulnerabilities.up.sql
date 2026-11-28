CREATE TABLE qk_vulnerability (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    vuln_key varchar(255) NOT NULL UNIQUE,
    title varchar(512) NOT NULL,
    description text,
    category varchar(24) NOT NULL DEFAULT 'OTHER' CHECK (category IN ('NETWORK_SERVICE', 'OS', 'WEB_APP', 'DATABASE', 'MIDDLEWARE', 'TLS', 'MISCONFIG', 'EXPOSURE', 'OTHER')),
    cve_ids text[] NOT NULL DEFAULT '{}',
    cwe_ids text[] NOT NULL DEFAULT '{}',
    default_severity varchar(8) NOT NULL CHECK (default_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    cvss_score numeric(3,1),
    cvss_vector varchar(255),
    remediation text,
    reference_links jsonb,
    tags text[] NOT NULL DEFAULT '{}',
    source varchar(16) NOT NULL CHECK (source IN ('NUCLEI', 'OPENVAS', 'ZAP', 'NMAP', 'CUSTOM')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_vuln_cve ON qk_vulnerability USING gin (cve_ids);
CREATE TRIGGER trg_qk_vulnerability_updated BEFORE UPDATE ON qk_vulnerability FOR EACH ROW EXECUTE FUNCTION qk_set_updated_at();

CREATE TABLE qk_vuln_template (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    engine_code varchar(32) NOT NULL REFERENCES qk_scan_engine(code),
    template_id varchar(255) NOT NULL,
    content_hash char(64) NOT NULL,
    name varchar(512) NOT NULL,
    severity varchar(8) NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN')),
    protocol_type varchar(16),
    tags text[] NOT NULL DEFAULT '{}',
    author varchar(255),
    source varchar(16) NOT NULL CHECK (source IN ('OFFICIAL', 'CUSTOM')),
    repo_version varchar(32),
    file_path varchar(1024),
    is_signed boolean NOT NULL DEFAULT false,
    is_intrusive boolean NOT NULL DEFAULT false,
    vulnerability_id bigint REFERENCES qk_vulnerability(id),
    review_status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (review_status IN ('DRAFT', 'PENDING', 'APPROVED', 'REJECTED')),
    reviewed_by bigint REFERENCES qk_user(id),
    reviewed_at timestamptz,
    review_comment varchar(1024),
    is_enabled boolean NOT NULL DEFAULT false,
    is_current boolean NOT NULL DEFAULT true,
    false_positive_count int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (engine_code, template_id, content_hash),
    CHECK (NOT is_enabled OR review_status = 'APPROVED')
);
CREATE UNIQUE INDEX uk_vuln_template_current ON qk_vuln_template (engine_code, template_id) WHERE is_current;
CREATE INDEX idx_vuln_template_review ON qk_vuln_template (review_status) WHERE review_status = 'PENDING';
CREATE TRIGGER trg_qk_vuln_template_updated BEFORE UPDATE ON qk_vuln_template FOR EACH ROW EXECUTE FUNCTION qk_set_updated_at();

CREATE TABLE qk_vuln_finding (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fingerprint char(64) NOT NULL UNIQUE,
    vulnerability_id bigint NOT NULL REFERENCES qk_vulnerability(id),
    template_id bigint REFERENCES qk_vuln_template(id),
    engine_code varchar(32) NOT NULL,
    rule_id varchar(255) NOT NULL,
    asset_id bigint NOT NULL REFERENCES qk_asset(id),
    port_id bigint REFERENCES qk_port(id) ON DELETE SET NULL,
    web_endpoint_id bigint REFERENCES qk_web_endpoint(id) ON DELETE SET NULL,
    project_id bigint REFERENCES qk_project(id),
    host varchar(253) NOT NULL,
    ip inet,
    port int,
    protocol varchar(8),
    url varchar(2048),
    matcher_name varchar(255),
    title varchar(512) NOT NULL,
    severity varchar(8) NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN')),
    cvss_score numeric(3,1),
    risk_score numeric(4,2) NOT NULL DEFAULT 0,
    risk_level varchar(8) NOT NULL DEFAULT 'INFO' CHECK (risk_level IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    risk_dirty boolean NOT NULL DEFAULT false,
    verification_status varchar(16) NOT NULL DEFAULT 'UNVERIFIED' CHECK (verification_status IN ('UNVERIFIED', 'LIKELY', 'CONFIRMED', 'FALSE_POSITIVE', 'NOT_AFFECTED')),
    status varchar(16) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'IN_PROGRESS', 'FIXED', 'RISK_ACCEPTED', 'REOPENED', 'CLOSED')),
    suppressed_hash char(64),
    first_found_at timestamptz NOT NULL,
    last_found_at timestamptz NOT NULL,
    found_count int NOT NULL DEFAULT 1,
    miss_count smallint NOT NULL DEFAULT 0,
    last_task_id bigint REFERENCES qk_scan_task(id),
    latest_occurrence_id bigint,
    assignee_user_id bigint REFERENCES qk_user(id),
    due_at timestamptz,
    fixed_at timestamptz,
    fix_source varchar(8) CHECK (fix_source IS NULL OR fix_source IN ('MANUAL', 'AUTO', 'RETEST')),
    risk_accept_until timestamptz,
    risk_accept_reason varchar(1024),
    closed_reason varchar(1024),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_finding_status ON qk_vuln_finding (status, risk_level);
CREATE INDEX idx_finding_asset ON qk_vuln_finding (asset_id, status);
CREATE INDEX idx_finding_port ON qk_vuln_finding (port_id);
CREATE INDEX idx_finding_web ON qk_vuln_finding (web_endpoint_id);
CREATE INDEX idx_finding_vuln ON qk_vuln_finding (vulnerability_id);
CREATE INDEX idx_finding_project ON qk_vuln_finding (project_id, status, risk_level);
CREATE INDEX idx_finding_last_found ON qk_vuln_finding (last_found_at DESC);
CREATE TRIGGER trg_qk_finding_updated BEFORE UPDATE ON qk_vuln_finding FOR EACH ROW EXECUTE FUNCTION qk_set_updated_at();

CREATE TABLE qk_vuln_occurrence (
    id bigint GENERATED ALWAYS AS IDENTITY,
    observed_at timestamptz NOT NULL,
    finding_id bigint NOT NULL REFERENCES qk_vuln_finding(id) ON DELETE CASCADE,
    task_id bigint NOT NULL REFERENCES qk_scan_task(id) ON DELETE CASCADE,
    subtask_id bigint NOT NULL REFERENCES qk_scan_subtask(id) ON DELETE CASCADE,
    artifact_id bigint NOT NULL REFERENCES qk_scan_artifact(id) ON DELETE CASCADE,
    engine_version varchar(64),
    template_hash char(64),
    matched_at varchar(2048),
    extracted jsonb,
    request text,
    response text,
    curl_command text,
    evidence_file_id bigint REFERENCES qk_file_object(id),
    PRIMARY KEY (id, observed_at)
) PARTITION BY RANGE (observed_at);
CREATE INDEX idx_vuln_occ_finding ON qk_vuln_occurrence (finding_id, observed_at DESC);
CREATE INDEX idx_vuln_occ_task ON qk_vuln_occurrence (task_id);
CREATE UNIQUE INDEX idx_vuln_occ_idempotent ON qk_vuln_occurrence (subtask_id, finding_id, observed_at);

CREATE TABLE qk_vuln_finding_activity (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id bigint NOT NULL REFERENCES qk_vuln_finding(id) ON DELETE CASCADE,
    action varchar(24) NOT NULL CHECK (action IN ('CREATED', 'STATUS_CHANGED', 'VERIFIED', 'ASSIGNED', 'COMMENTED', 'REOPENED', 'AUTO_FIXED', 'RISK_ACCEPTED', 'RISK_ACCEPT_EXPIRED', 'RETEST_REQUESTED', 'RISK_RECALCULATED')),
    from_value varchar(64),
    to_value varchar(64),
    comment text,
    attachment_file_id bigint REFERENCES qk_file_object(id),
    operator_id bigint REFERENCES qk_user(id),
    task_id bigint,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_finding_activity ON qk_vuln_finding_activity (finding_id, created_at DESC);

DO $$
DECLARE
    month_start date;
    suffix text;
BEGIN
    FOR i IN 0..2 LOOP
        month_start := date_trunc('month', now())::date + (i || ' months')::interval;
        suffix := to_char(month_start, 'YYYY_MM');
        EXECUTE format('CREATE TABLE qk_vuln_occurrence_%s PARTITION OF qk_vuln_occurrence FOR VALUES FROM (%L) TO (%L)', suffix, month_start, month_start + interval '1 month');
    END LOOP;
END $$;

INSERT INTO qk_vulnerability (vuln_key, title, description, category, default_severity, remediation, reference_links, tags, source)
VALUES ('nuclei:qk-missing-security-headers', 'Missing HTTP Security Headers', 'The HTTP response is missing baseline browser security headers.', 'MISCONFIG', 'MEDIUM', 'Configure Content-Security-Policy, X-Frame-Options and X-Content-Type-Options according to the application security policy.', '["https://owasp.org/www-project-secure-headers/"]', '{misconfig,nginx,headers}', 'NUCLEI');

INSERT INTO qk_vuln_template (engine_code, template_id, content_hash, name, severity, protocol_type, tags, author, source, repo_version, file_path, is_signed, is_intrusive, vulnerability_id, review_status, review_comment, is_enabled)
SELECT 'nuclei', 'qk-missing-security-headers', '65353b4de38fa7fee462f8808b6144c696b26629d61b69dcbe6218560c105b06', 'Missing HTTP Security Headers', 'MEDIUM', 'http', '{misconfig,nginx,headers}', 'qk-security', 'CUSTOM', 'v1.0.0', 'templates/approved/qk-missing-security-headers.yaml', true, false, id, 'APPROVED', 'Approved for the internal non-intrusive verification lab', true FROM qk_vulnerability WHERE vuln_key = 'nuclei:qk-missing-security-headers';
