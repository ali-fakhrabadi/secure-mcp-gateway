-- Gateway tables. Applied by the database owner; idempotent.
--
-- Separation of duties is enforced here, not only in application code:
--   gateway_app  files approval requests and executes approved ones, cannot decide
--   console_app  records the operator's decisions, cannot file requests or execute
--   both         may append to the audit log, neither may change it

CREATE SCHEMA IF NOT EXISTS gateway;

-- The record text is what is signed. Every other column is generated from it, so a
-- column can never disagree with the signed record.
CREATE TABLE IF NOT EXISTS gateway.audit_log (
    seq        bigint PRIMARY KEY,
    record     text NOT NULL,
    prev_hash  text NOT NULL,
    hash       text NOT NULL UNIQUE,
    event      text GENERATED ALWAYS AS (record::jsonb ->> 'event') STORED,
    call_id    text GENERATED ALWAYS AS (record::jsonb ->> 'call_id') STORED,
    actor      text GENERATED ALWAYS AS (record::jsonb ->> 'actor') STORED,
    session_id text GENERATED ALWAYS AS (record::jsonb ->> 'session_id') STORED,
    tool       text GENERATED ALWAYS AS (record::jsonb ->> 'tool') STORED,
    decision   text GENERATED ALWAYS AS (record::jsonb ->> 'decision') STORED
);
CREATE INDEX IF NOT EXISTS audit_log_call_id ON gateway.audit_log (call_id);

CREATE TABLE IF NOT EXISTS gateway.approval_requests (
    id          uuid PRIMARY KEY,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    call_id     uuid NOT NULL,
    user_name   text NOT NULL,
    session_id  text NOT NULL,
    tool        text NOT NULL,
    args        text NOT NULL,
    args_hash   text NOT NULL,
    risk_notes  jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS approval_requests_session
    ON gateway.approval_requests (user_name, session_id);
CREATE INDEX IF NOT EXISTS approval_requests_same
    ON gateway.approval_requests (user_name, tool, args_hash);

-- One row per request: the primary key makes a second decision impossible.
CREATE TABLE IF NOT EXISTS gateway.approval_decisions (
    approval_id uuid PRIMARY KEY REFERENCES gateway.approval_requests (id),
    decided_at  timestamptz NOT NULL DEFAULT now(),
    operator    text NOT NULL,
    decision    text NOT NULL CHECK (decision IN ('approved', 'denied')),
    reason      text NOT NULL DEFAULT '',
    args_hash   text NOT NULL
);

-- Claimed before the call is made: an approved write runs at most once.
CREATE TABLE IF NOT EXISTS gateway.approval_executions (
    approval_id uuid PRIMARY KEY REFERENCES gateway.approval_decisions (approval_id),
    claimed_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS gateway.approval_results (
    approval_id uuid PRIMARY KEY REFERENCES gateway.approval_executions (approval_id),
    finished_at timestamptz NOT NULL DEFAULT now(),
    ok          boolean NOT NULL,
    result      text NOT NULL
);
-- True when the call was sent and nobody knows whether it was carried out.
ALTER TABLE gateway.approval_results
    ADD COLUMN IF NOT EXISTS unknown boolean NOT NULL DEFAULT false;

-- An operator looked at the business system and says what really happened.
CREATE TABLE IF NOT EXISTS gateway.approval_resolutions (
    approval_id uuid PRIMARY KEY REFERENCES gateway.approval_results (approval_id),
    resolved_at timestamptz NOT NULL DEFAULT now(),
    operator    text NOT NULL,
    done        boolean NOT NULL,
    note        text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS gateway.sessions (
    user_name    text NOT NULL,
    session_id   text NOT NULL,
    started_at   timestamptz NOT NULL DEFAULT now(),
    calls        integer NOT NULL DEFAULT 0,
    writes       integer NOT NULL DEFAULT 0,
    result_chars bigint NOT NULL DEFAULT 0,
    flags        jsonb NOT NULL DEFAULT '[]',
    PRIMARY KEY (user_name, session_id)
);
ALTER TABLE gateway.sessions ADD COLUMN IF NOT EXISTS flagged_at timestamptz;

-- The agent chooses its session names, so the budgets also count per agent and day (UTC).
CREATE TABLE IF NOT EXISTS gateway.user_days (
    user_name    text NOT NULL,
    day          date NOT NULL,
    calls        integer NOT NULL DEFAULT 0,
    writes       integer NOT NULL DEFAULT 0,
    result_chars bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (user_name, day)
);

CREATE TABLE IF NOT EXISTS gateway.rate_buckets (
    user_name  text PRIMARY KEY,
    tokens     double precision NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Calls refused by the rate limit since the last one that was written to the audit log.
ALTER TABLE gateway.rate_buckets ADD COLUMN IF NOT EXISTS refused integer NOT NULL DEFAULT 0;
ALTER TABLE gateway.rate_buckets ADD COLUMN IF NOT EXISTS refusal_logged_at timestamptz;

-- Console sign-ins that were ended by "Sign out" before their cookie expired.
CREATE TABLE IF NOT EXISTS gateway.console_sign_outs (
    nonce      text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

CREATE OR REPLACE FUNCTION gateway.refuse_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%.% is append-only', TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END $$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['audit_log', 'approval_requests', 'approval_decisions',
                             'approval_executions', 'approval_results',
                             'approval_resolutions'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS append_only ON gateway.%I', t);
        EXECUTE format('CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE '
                       'ON gateway.%I FOR EACH STATEMENT '
                       'EXECUTE FUNCTION gateway.refuse_change()', t);
    END LOOP;
END $$;

-- A decision must be for the exact arguments that were filed, and in time.
CREATE OR REPLACE FUNCTION gateway.check_decision() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE req gateway.approval_requests;
BEGIN
    SELECT * INTO req FROM gateway.approval_requests WHERE id = NEW.approval_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown approval request' USING ERRCODE = 'check_violation';
    END IF;
    IF req.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'approval request has expired' USING ERRCODE = 'check_violation';
    END IF;
    IF req.args_hash <> NEW.args_hash THEN
        RAISE EXCEPTION 'arguments differ from the request' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS check_decision ON gateway.approval_decisions;
CREATE TRIGGER check_decision BEFORE INSERT ON gateway.approval_decisions
    FOR EACH ROW EXECUTE FUNCTION gateway.check_decision();

-- An execution needs an 'approved' decision, whatever the application believes.
CREATE OR REPLACE FUNCTION gateway.check_execution() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM gateway.approval_decisions d
      JOIN gateway.approval_requests r ON r.id = d.approval_id
     WHERE d.approval_id = NEW.approval_id AND d.decision = 'approved'
       AND r.args_hash = d.args_hash AND r.expires_at > clock_timestamp();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no valid approval on record' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS check_execution ON gateway.approval_executions;
CREATE TRIGGER check_execution BEFORE INSERT ON gateway.approval_executions
    FOR EACH ROW EXECUTE FUNCTION gateway.check_execution();

-- Only an unknown outcome can be settled by hand. A result the tool gave stands.
CREATE OR REPLACE FUNCTION gateway.check_resolution() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM gateway.approval_results WHERE approval_id = NEW.approval_id AND unknown;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the outcome of this request is not unknown'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS check_resolution ON gateway.approval_resolutions;
CREATE TRIGGER check_resolution BEFORE INSERT ON gateway.approval_resolutions
    FOR EACH ROW EXECUTE FUNCTION gateway.check_resolution();

CREATE OR REPLACE VIEW gateway.approvals AS
SELECT r.id, r.created_at, r.expires_at, r.call_id, r.user_name, r.session_id, r.tool,
       r.args, r.args_hash, r.risk_notes,
       d.operator, d.decided_at, coalesce(d.reason, '') AS reason, x.result, x.finished_at,
       CASE WHEN x.ok OR s.done THEN 'executed'
            WHEN x.unknown AND s.done IS NULL THEN 'unknown'
            WHEN NOT x.ok THEN 'failed'
            WHEN e.approval_id IS NOT NULL THEN 'executing'
            WHEN d.decision = 'denied' THEN 'denied'
            WHEN r.expires_at <= now() THEN 'expired'
            WHEN d.decision = 'approved' THEN 'approved'
            ELSE 'pending' END AS status,
       e.claimed_at, s.operator AS resolved_by, s.note AS resolution_note
  FROM gateway.approval_requests r
  LEFT JOIN gateway.approval_decisions d ON d.approval_id = r.id
  LEFT JOIN gateway.approval_executions e ON e.approval_id = r.id
  LEFT JOIN gateway.approval_results x ON x.approval_id = r.id
  LEFT JOIN gateway.approval_resolutions s ON s.approval_id = r.id;

REVOKE ALL ON SCHEMA gateway FROM PUBLIC;
GRANT USAGE ON SCHEMA gateway TO gateway_app, console_app;
GRANT SELECT, INSERT ON gateway.audit_log TO gateway_app, console_app;
GRANT SELECT ON gateway.approval_requests, gateway.approval_decisions,
    gateway.approval_executions, gateway.approval_results, gateway.approval_resolutions,
    gateway.approvals TO gateway_app, console_app;
GRANT INSERT ON gateway.approval_requests, gateway.approval_executions,
    gateway.approval_results TO gateway_app;
GRANT INSERT ON gateway.approval_decisions, gateway.approval_resolutions TO console_app;
GRANT SELECT, INSERT, DELETE ON gateway.console_sign_outs TO console_app;
GRANT SELECT, INSERT, UPDATE ON gateway.sessions, gateway.rate_buckets, gateway.user_days
    TO gateway_app;
GRANT SELECT ON gateway.sessions TO console_app;
