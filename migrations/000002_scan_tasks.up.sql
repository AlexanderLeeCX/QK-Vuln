CREATE TABLE qk_scan_engine (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code varchar(32) NOT NULL UNIQUE,
    name varchar(64) NOT NULL,
    engine_type varchar(8) NOT NULL CHECK (engine_type IN ('CLI', 'SERVICE')),
    stages text[] NOT NULL,
    required_version varchar(64),
    default_config jsonb NOT NULL DEFAULT '{}',
    max_global_concurrency int NOT NULL DEFAULT 10 CHECK (max_global_concurrency > 0),
    default_timeout_seconds int NOT NULL DEFAULT 1800 CHECK (default_timeout_seconds > 0),
    is_enabled boolean NOT NULL DEFAULT true,
    description varchar(512),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE qk_scan_policy (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code varchar(64) NOT NULL,
    name varchar(128) NOT NULL,
    level varchar(16) NOT NULL CHECK (level IN ('QUICK', 'STANDARD', 'DEEP')),
    config jsonb NOT NULL,
    version int NOT NULL DEFAULT 1,
    is_builtin boolean NOT NULL DEFAULT false,
    is_intrusive boolean NOT NULL DEFAULT false,
    requires_approval boolean NOT NULL DEFAULT false,
    is_enabled boolean NOT NULL DEFAULT true,
    description varchar(1024),
    created_by bigint REFERENCES qk_user(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);
CREATE UNIQUE INDEX uk_scan_policy_code ON qk_scan_policy (code) WHERE deleted_at IS NULL;

CREATE TABLE qk_worker_node (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_code varchar(64) NOT NULL UNIQUE,
    name varchar(128) NOT NULL,
    zone varchar(64) NOT NULL DEFAULT 'default',
    hostname varchar(255),
    egress_ip inet,
    agent_version varchar(32),
    capabilities jsonb NOT NULL DEFAULT '{}',
    labels jsonb NOT NULL DEFAULT '{}',
    max_concurrency int NOT NULL DEFAULT 4 CHECK (max_concurrency > 0),
    running_count int NOT NULL DEFAULT 0 CHECK (running_count >= 0),
    status varchar(16) NOT NULL DEFAULT 'OFFLINE' CHECK (status IN ('ONLINE', 'OFFLINE', 'DRAINING', 'DISABLED')),
    cert_fingerprint char(64),
    cert_expires_at timestamptz,
    resource_stats jsonb,
    registered_at timestamptz NOT NULL DEFAULT now(),
    last_heartbeat_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_worker_status ON qk_worker_node (zone, status);

CREATE TABLE qk_scan_task (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_no varchar(32) NOT NULL UNIQUE,
    name varchar(255) NOT NULL,
    task_type varchar(16) NOT NULL CHECK (task_type IN ('ONE_TIME', 'SCHEDULED', 'RETEST')),
    authorization_id bigint NOT NULL REFERENCES qk_authorization(id),
    project_id bigint REFERENCES qk_project(id),
    policy_id bigint NOT NULL REFERENCES qk_scan_policy(id),
    policy_version int NOT NULL,
    policy_snapshot jsonb NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING_APPROVAL', 'PENDING', 'RUNNING', 'PAUSED', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
    priority smallint NOT NULL DEFAULT 5 CHECK (priority BETWEEN 1 AND 9),
    scheduled_at timestamptz,
    total_targets int NOT NULL DEFAULT 0,
    total_subtasks int NOT NULL DEFAULT 0,
    done_subtasks int NOT NULL DEFAULT 0,
    failed_subtasks int NOT NULL DEFAULT 0,
    stage_progress jsonb NOT NULL DEFAULT '{}',
    result_summary jsonb NOT NULL DEFAULT '{}',
    approved_by bigint REFERENCES qk_user(id),
    approved_at timestamptz,
    reject_reason varchar(512),
    started_at timestamptz,
    finished_at timestamptz,
    cancelled_by bigint REFERENCES qk_user(id),
    error_message varchar(2048),
    created_by bigint NOT NULL REFERENCES qk_user(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_scan_task_status ON qk_scan_task (status, priority, created_at);
CREATE INDEX idx_scan_task_auth ON qk_scan_task (authorization_id);
CREATE INDEX idx_scan_task_project ON qk_scan_task (project_id, created_at DESC);
CREATE INDEX idx_scan_task_creator ON qk_scan_task (created_by, created_at DESC);

CREATE TABLE qk_scan_subtask (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_id bigint NOT NULL REFERENCES qk_scan_task(id) ON DELETE CASCADE,
    stage varchar(20) NOT NULL CHECK (stage IN ('DISCOVERY', 'DNS_RESOLVE', 'PORT_SCAN', 'SERVICE_DETECT', 'WEB_PROBE', 'VULN_SCAN', 'SPECIAL_SCAN')),
    engine_code varchar(32) NOT NULL REFERENCES qk_scan_engine(code),
    batch_no int NOT NULL,
    parent_subtask_id bigint REFERENCES qk_scan_subtask(id),
    idempotency_key varchar(128) NOT NULL UNIQUE,
    status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'TIMEOUT', 'CANCELLED', 'SKIPPED')),
    priority smallint NOT NULL DEFAULT 5,
    zone varchar(64) NOT NULL DEFAULT 'default',
    params jsonb NOT NULL,
    target_count int NOT NULL CHECK (target_count > 0),
    input_file_id bigint REFERENCES qk_file_object(id),
    template_set_hash char(64),
    worker_id bigint REFERENCES qk_worker_node(id),
    attempt smallint NOT NULL DEFAULT 0,
    max_attempts smallint NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
    timeout_seconds int NOT NULL CHECK (timeout_seconds > 0),
    lease_expires_at timestamptz,
    last_heartbeat_at timestamptz,
    next_retry_at timestamptz,
    queued_at timestamptz,
    started_at timestamptz,
    finished_at timestamptz,
    progress smallint NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
    exit_code int,
    error_type varchar(24) CHECK (error_type IS NULL OR error_type IN ('TIMEOUT', 'ENGINE_ERROR', 'WORKER_LOST', 'SCOPE_VIOLATION', 'INVALID_SPEC', 'UPLOAD_FAILED', 'CANCELLED')),
    error_message varchar(2048),
    engine_version varchar(64),
    stats jsonb,
    result_status varchar(16) NOT NULL DEFAULT 'NONE' CHECK (result_status IN ('NONE', 'PENDING', 'PROCESSING', 'DONE', 'FAILED')),
    next_stage_emitted boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_subtask_task ON qk_scan_subtask (task_id, stage, status);
CREATE INDEX idx_subtask_queued ON qk_scan_subtask (zone, engine_code, priority, queued_at) WHERE status = 'QUEUED';
CREATE INDEX idx_subtask_pending ON qk_scan_subtask (next_retry_at) WHERE status = 'PENDING';
CREATE INDEX idx_subtask_lease ON qk_scan_subtask (lease_expires_at) WHERE status = 'RUNNING';
CREATE INDEX idx_subtask_reconcile ON qk_scan_subtask (result_status, next_stage_emitted) WHERE status = 'SUCCEEDED' AND (result_status <> 'DONE' OR NOT next_stage_emitted);

CREATE TABLE qk_scan_task_target (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_id bigint NOT NULL REFERENCES qk_scan_task(id) ON DELETE CASCADE,
    stage varchar(20) NOT NULL,
    target_type varchar(16) NOT NULL CHECK (target_type IN ('DOMAIN', 'IP', 'CIDR', 'URL', 'HOST_PORT')),
    target_value varchar(2048) NOT NULL,
    asset_id bigint REFERENCES qk_asset(id),
    finding_id bigint,
    origin varchar(16) NOT NULL CHECK (origin IN ('INPUT', 'DISCOVERED')),
    discovered_by_subtask_id bigint REFERENCES qk_scan_subtask(id),
    scope_result varchar(20) NOT NULL CHECK (scope_result IN ('ALLOW', 'DENY', 'PENDING_CONFIRM', 'SKIPPED_CDN')),
    scope_rule_id bigint REFERENCES qk_authorization_scope(id),
    scope_reason varchar(255),
    subtask_id bigint REFERENCES qk_scan_subtask(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (task_id, stage, target_type, target_value)
);
CREATE INDEX idx_task_target_task ON qk_scan_task_target (task_id, scope_result);
CREATE INDEX idx_task_target_asset ON qk_scan_task_target (asset_id);

CREATE TABLE qk_scan_artifact (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    subtask_id bigint NOT NULL REFERENCES qk_scan_subtask(id) ON DELETE CASCADE,
    attempt smallint NOT NULL,
    artifact_type varchar(16) NOT NULL CHECK (artifact_type IN ('RAW_OUTPUT', 'STDERR', 'STATS', 'SCREENSHOT')),
    format varchar(8) NOT NULL CHECK (format IN ('JSONL', 'JSON', 'XML', 'TEXT', 'PNG')),
    file_id bigint NOT NULL REFERENCES qk_file_object(id),
    engine varchar(32) NOT NULL,
    engine_version varchar(64),
    record_count int,
    parse_status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (parse_status IN ('PENDING', 'PARSING', 'DONE', 'FAILED', 'SKIPPED')),
    parser_version varchar(32),
    parsed_records int,
    parse_error varchar(2048),
    parsed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (subtask_id, attempt, artifact_type)
);

CREATE TABLE qk_scan_log (
    id bigint GENERATED ALWAYS AS IDENTITY,
    logged_at timestamptz NOT NULL DEFAULT now(),
    task_id bigint NOT NULL REFERENCES qk_scan_task(id) ON DELETE CASCADE,
    subtask_id bigint REFERENCES qk_scan_subtask(id) ON DELETE CASCADE,
    worker_id bigint REFERENCES qk_worker_node(id),
    level varchar(8) NOT NULL CHECK (level IN ('DEBUG', 'INFO', 'WARN', 'ERROR')),
    source varchar(16) NOT NULL CHECK (source IN ('ORCHESTRATOR', 'SCOPE', 'WORKER', 'ENGINE', 'PROCESSOR')),
    message text NOT NULL,
    context jsonb,
    PRIMARY KEY (id, logged_at)
) PARTITION BY RANGE (logged_at);
CREATE INDEX idx_scan_log_task ON qk_scan_log (task_id, logged_at);
CREATE INDEX idx_scan_log_subtask ON qk_scan_log (subtask_id, logged_at) WHERE subtask_id IS NOT NULL;

DO $$
DECLARE
    month_start date;
    suffix text;
BEGIN
    FOR i IN 0..2 LOOP
        month_start := date_trunc('month', now())::date + (i || ' months')::interval;
        suffix := to_char(month_start, 'YYYY_MM');
        EXECUTE format('CREATE TABLE qk_scan_log_%s PARTITION OF qk_scan_log FOR VALUES FROM (%L) TO (%L)', suffix, month_start, month_start + interval '1 month');
    END LOOP;
END $$;

DO $$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['qk_scan_engine', 'qk_scan_policy', 'qk_worker_node', 'qk_scan_task', 'qk_scan_subtask'] LOOP
        EXECUTE format('CREATE TRIGGER trg_%s_updated BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION qk_set_updated_at()', table_name, table_name);
    END LOOP;
END $$;

INSERT INTO qk_scan_engine (code, name, engine_type, stages, default_config, max_global_concurrency, default_timeout_seconds, description) VALUES
    ('subfinder', 'Subfinder', 'CLI', '{DISCOVERY}', '{}', 5, 1200, '被动子域名发现'),
    ('dnsx', 'DNSx', 'CLI', '{DNS_RESOLVE}', '{}', 10, 900, 'DNS 解析与记录采集'),
    ('naabu', 'Naabu', 'CLI', '{PORT_SCAN}', '{}', 5, 1800, 'TCP 端口发现'),
    ('nmap', 'Nmap', 'CLI', '{SERVICE_DETECT,PORT_SCAN}', '{}', 5, 3600, '服务版本与 UDP 探测'),
    ('httpx', 'httpx', 'CLI', '{WEB_PROBE}', '{}', 10, 1800, 'Web 服务与技术指纹探测'),
    ('tlsx', 'tlsx', 'CLI', '{WEB_PROBE}', '{}', 10, 900, 'TLS 证书信息采集'),
    ('nuclei', 'Nuclei', 'CLI', '{VULN_SCAN}', '{"exclude_tags":["dos","intrusive","fuzz","bruteforce"],"no_interactsh":true}', 5, 7200, '非破坏性漏洞检测')
ON CONFLICT (code) DO NOTHING;

INSERT INTO qk_scan_policy (code, name, level, config, is_builtin, requires_approval, description) VALUES
    ('QUICK', '快速扫描', 'QUICK', '{"discovery":{"enabled":false,"subdomain_enum":false},"port_scan":{"enabled":true,"ports":"top-100","scan_type":"SYN","rate":500,"skip_cdn":true},"service_detect":{"enabled":true,"version_intensity":3},"web_probe":{"enabled":true,"follow_redirects":false,"rate_limit":20,"tls_grab":true},"vuln_scan":{"enabled":false},"batch_size":{"DNS_RESOLVE":500,"PORT_SCAN":64,"SERVICE_DETECT":100,"WEB_PROBE":200,"VULN_SCAN":100},"timeout_seconds":{"DISCOVERY":1200,"DNS_RESOLVE":900,"PORT_SCAN":1800,"SERVICE_DETECT":1800,"WEB_PROBE":1800,"VULN_SCAN":7200},"max_attempts":3}', true, false, '常见端口与基础服务识别'),
    ('STANDARD', '标准扫描', 'STANDARD', '{"discovery":{"enabled":true,"subdomain_enum":true,"dns_types":["A","AAAA","CNAME"]},"port_scan":{"enabled":true,"ports":"top-1000","scan_type":"SYN","rate":1000,"skip_cdn":true,"udp":{"enabled":false}},"service_detect":{"enabled":true,"version_intensity":7},"web_probe":{"enabled":true,"follow_redirects":false,"rate_limit":50,"tls_grab":true},"vuln_scan":{"enabled":true,"engine":"nuclei","severity":["critical","high","medium"],"exclude_tags":["dos","intrusive","fuzz","bruteforce"],"interactsh":false,"rate_limit":50,"concurrency":25},"batch_size":{"DISCOVERY":10,"DNS_RESOLVE":2000,"PORT_SCAN":256,"SERVICE_DETECT":200,"WEB_PROBE":500,"VULN_SCAN":200},"timeout_seconds":{"DISCOVERY":1200,"DNS_RESOLVE":900,"PORT_SCAN":1800,"SERVICE_DETECT":3600,"WEB_PROBE":1800,"VULN_SCAN":7200},"max_attempts":3}', true, false, '完整服务识别与非侵入式漏洞检测'),
    ('DEEP', '深度扫描', 'DEEP', '{"discovery":{"enabled":true,"subdomain_enum":true,"dns_types":["A","AAAA","CNAME"]},"port_scan":{"enabled":true,"ports":"full","scan_type":"SYN","rate":1000,"skip_cdn":true,"udp":{"enabled":true,"top_ports":50}},"service_detect":{"enabled":true,"version_intensity":9},"web_probe":{"enabled":true,"follow_redirects":false,"rate_limit":50,"tls_grab":true},"vuln_scan":{"enabled":true,"engine":"nuclei","severity":["critical","high","medium","low"],"exclude_tags":["dos","intrusive","fuzz","bruteforce"],"interactsh":false,"rate_limit":50,"concurrency":25},"batch_size":{"DISCOVERY":10,"DNS_RESOLVE":2000,"PORT_SCAN":256,"SERVICE_DETECT":200,"WEB_PROBE":500,"VULN_SCAN":200},"timeout_seconds":{"DISCOVERY":1200,"DNS_RESOLVE":900,"PORT_SCAN":1800,"SERVICE_DETECT":3600,"WEB_PROBE":1800,"VULN_SCAN":7200},"max_attempts":3}', true, true, '扩展端口与 UDP 探测，必须双人审批')
ON CONFLICT DO NOTHING;

UPDATE qk_role
SET permissions = array_cat(permissions, '{policy:read,authorization:read,task:read}'::text[])
WHERE code = 'SEC_OPERATOR';
