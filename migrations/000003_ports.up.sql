CREATE TABLE qk_port (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ip_asset_id bigint NOT NULL REFERENCES qk_asset(id) ON DELETE CASCADE,
    ip inet NOT NULL,
    port int NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol varchar(4) NOT NULL CHECK (protocol IN ('TCP', 'UDP')),
    state varchar(16) NOT NULL CHECK (state IN ('OPEN', 'OPEN_FILTERED', 'FILTERED', 'CLOSED')),
    service_name varchar(64),
    product varchar(255),
    version varchar(128),
    extra_info varchar(512),
    cpe text[],
    os_hint varchar(128),
    is_tls boolean,
    banner varchar(4096),
    service_confidence smallint CHECK (service_confidence BETWEEN 0 AND 100),
    service_source varchar(32),
    status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'CLOSED')),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz,
    last_task_id bigint REFERENCES qk_scan_task(id),
    service_changed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (ip_asset_id, port, protocol)
);
CREATE INDEX idx_port_ip ON qk_port USING gist (ip inet_ops);
CREATE INDEX idx_port_port ON qk_port (port, protocol) WHERE status = 'ACTIVE';
CREATE INDEX idx_port_service ON qk_port (service_name) WHERE status = 'ACTIVE';
CREATE INDEX idx_port_product ON qk_port (lower(product), version) WHERE status = 'ACTIVE';
CREATE TRIGGER trg_qk_port_updated BEFORE UPDATE ON qk_port FOR EACH ROW EXECUTE FUNCTION qk_set_updated_at();

CREATE TABLE qk_port_observation (
    id bigint GENERATED ALWAYS AS IDENTITY,
    observed_at timestamptz NOT NULL,
    port_id bigint NOT NULL REFERENCES qk_port(id) ON DELETE CASCADE,
    task_id bigint NOT NULL REFERENCES qk_scan_task(id) ON DELETE CASCADE,
    subtask_id bigint NOT NULL REFERENCES qk_scan_subtask(id) ON DELETE CASCADE,
    ip inet NOT NULL,
    port int NOT NULL,
    protocol varchar(4) NOT NULL,
    state varchar(16) NOT NULL,
    service_name varchar(64),
    product varchar(255),
    version varchar(128),
    engine varchar(32) NOT NULL,
    raw jsonb,
    PRIMARY KEY (id, observed_at)
) PARTITION BY RANGE (observed_at);
CREATE INDEX idx_port_obs_port ON qk_port_observation (port_id, observed_at DESC);
CREATE INDEX idx_port_obs_task ON qk_port_observation (task_id);
CREATE UNIQUE INDEX idx_port_obs_idempotent ON qk_port_observation (subtask_id, port_id, observed_at);

DO $$
DECLARE
    month_start date;
    suffix text;
BEGIN
    FOR i IN 0..2 LOOP
        month_start := date_trunc('month', now())::date + (i || ' months')::interval;
        suffix := to_char(month_start, 'YYYY_MM');
        EXECUTE format('CREATE TABLE qk_port_observation_%s PARTITION OF qk_port_observation FOR VALUES FROM (%L) TO (%L)', suffix, month_start, month_start + interval '1 month');
    END LOOP;
END $$;
