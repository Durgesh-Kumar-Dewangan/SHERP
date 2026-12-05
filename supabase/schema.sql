-- SHERP schema for Supabase (PostgreSQL). Generated from app/db.py. Run once in the Supabase SQL editor.
-- Row level security is enabled with NO policies: the public anon key cannot read or write these tables.
-- The API connects with the database role (which bypasses RLS) and enforces per-user access itself.

CREATE TABLE ai_credentials (
	id SERIAL NOT NULL, 
	owner VARCHAR(64) NOT NULL, 
	provider VARCHAR(20) NOT NULL, 
	enc_key TEXT NOT NULL, 
	masked VARCHAR(20) NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (owner, provider)
);
CREATE INDEX ix_ai_credentials_owner ON ai_credentials (owner);
ALTER TABLE "ai_credentials" ENABLE ROW LEVEL SECURITY;

CREATE TABLE ai_provider_config (
	id SERIAL NOT NULL, 
	owner VARCHAR(64) NOT NULL, 
	"primary" VARCHAR(20) NOT NULL, 
	ollama_url VARCHAR(200) NOT NULL, 
	ollama_model VARCHAR(80) NOT NULL, 
	fallback VARCHAR(20) NOT NULL, 
	fallback_enabled BOOLEAN NOT NULL, 
	fb_base_url VARCHAR(200) NOT NULL, 
	fb_model VARCHAR(80) NOT NULL, 
	last_tested TIMESTAMP WITHOUT TIME ZONE, 
	status VARCHAR(200) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (owner)
);
ALTER TABLE "ai_provider_config" ENABLE ROW LEVEL SECURITY;

CREATE TABLE audit_events (
	id SERIAL NOT NULL, 
	incident_id VARCHAR(20), 
	ts TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	actor VARCHAR(50) NOT NULL, 
	event VARCHAR(80) NOT NULL, 
	detail JSONB NOT NULL, 
	owner VARCHAR(64) NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX ix_audit_events_incident_id ON audit_events (incident_id);
CREATE INDEX ix_audit_events_ts ON audit_events (ts);
CREATE INDEX ix_audit_events_owner ON audit_events (owner);
ALTER TABLE "audit_events" ENABLE ROW LEVEL SECURITY;

CREATE TABLE incidents (
	id VARCHAR(20) NOT NULL, 
	title VARCHAR(200) NOT NULL, 
	description TEXT NOT NULL, 
	service VARCHAR(50) NOT NULL, 
	severity INTEGER NOT NULL, 
	severity_reason TEXT NOT NULL, 
	source VARCHAR(20) NOT NULL, 
	status VARCHAR(30) NOT NULL, 
	category VARCHAR(30) NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	resolved_at TIMESTAMP WITHOUT TIME ZONE, 
	owner VARCHAR(64) NOT NULL, 
	PRIMARY KEY (id), 
	CHECK (severity BETWEEN 1 AND 4)
);
CREATE INDEX ix_inc_status ON incidents (status);
CREATE INDEX ix_incidents_owner ON incidents (owner);
ALTER TABLE "incidents" ENABLE ROW LEVEL SECURITY;

CREATE TABLE runbooks (
	owner VARCHAR(64) NOT NULL, 
	id SERIAL NOT NULL, 
	slug VARCHAR(60) NOT NULL, 
	title VARCHAR(200) NOT NULL, 
	kind VARCHAR(20) NOT NULL, 
	body TEXT NOT NULL, 
	tags JSONB NOT NULL, 
	version INTEGER NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (owner, slug, version)
);
CREATE INDEX ix_runbooks_owner ON runbooks (owner);
CREATE INDEX ix_runbooks_slug ON runbooks (slug);
ALTER TABLE "runbooks" ENABLE ROW LEVEL SECURITY;

CREATE TABLE sim_state (
	owner VARCHAR(64) NOT NULL, 
	state JSONB NOT NULL, 
	PRIMARY KEY (owner)
);
ALTER TABLE "sim_state" ENABLE ROW LEVEL SECURITY;

CREATE TABLE analyses (
	id SERIAL NOT NULL, 
	incident_id VARCHAR(20) NOT NULL, 
	kind VARCHAR(20) NOT NULL, 
	data JSONB NOT NULL, 
	provider VARCHAR(30) NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE INDEX ix_analyses_incident_id ON analyses (incident_id);
ALTER TABLE "analyses" ENABLE ROW LEVEL SECURITY;

CREATE TABLE evidence (
	id SERIAL NOT NULL, 
	incident_id VARCHAR(20) NOT NULL, 
	kind VARCHAR(20) NOT NULL, 
	ref VARCHAR(80) NOT NULL, 
	summary TEXT NOT NULL, 
	data JSONB NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE INDEX ix_evidence_incident_id ON evidence (incident_id);
ALTER TABLE "evidence" ENABLE ROW LEVEL SECURITY;

CREATE TABLE log_records (
	id SERIAL NOT NULL, 
	incident_id VARCHAR(20) NOT NULL, 
	ts VARCHAR(40) NOT NULL, 
	level VARCHAR(10) NOT NULL, 
	service VARCHAR(50) NOT NULL, 
	message TEXT NOT NULL, 
	fields JSONB NOT NULL, 
	pattern VARCHAR(30), 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE INDEX ix_log_records_incident_id ON log_records (incident_id);
ALTER TABLE "log_records" ENABLE ROW LEVEL SECURITY;

CREATE TABLE remediations (
	id SERIAL NOT NULL, 
	incident_id VARCHAR(20) NOT NULL, 
	action VARCHAR(40) NOT NULL, 
	service VARCHAR(50) NOT NULL, 
	risk_class VARCHAR(12) NOT NULL, 
	risk VARCHAR(10) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	plan JSONB NOT NULL, 
	before JSONB, 
	after JSONB, 
	result JSONB, 
	idempotency_key VARCHAR(120) NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	executed_at TIMESTAMP WITHOUT TIME ZONE, 
	PRIMARY KEY (id), 
	UNIQUE (idempotency_key), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE INDEX ix_remediations_incident_id ON remediations (incident_id);
ALTER TABLE "remediations" ENABLE ROW LEVEL SECURITY;

CREATE TABLE verifications (
	id SERIAL NOT NULL, 
	incident_id VARCHAR(20) NOT NULL, 
	remediation_id INTEGER, 
	result VARCHAR(30) NOT NULL, 
	before JSONB NOT NULL, 
	after JSONB NOT NULL, 
	summary TEXT NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE INDEX ix_verifications_incident_id ON verifications (incident_id);
ALTER TABLE "verifications" ENABLE ROW LEVEL SECURITY;

CREATE TABLE approvals (
	id SERIAL NOT NULL, 
	remediation_id INTEGER NOT NULL, 
	incident_id VARCHAR(20) NOT NULL, 
	status VARCHAR(10) NOT NULL, 
	requested_by VARCHAR(50) NOT NULL, 
	requested_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	decided_by VARCHAR(50), 
	decided_at TIMESTAMP WITHOUT TIME ZONE, 
	note TEXT NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(remediation_id) REFERENCES remediations (id)
);
CREATE INDEX ix_approvals_incident_id ON approvals (incident_id);
CREATE INDEX ix_approvals_remediation_id ON approvals (remediation_id);
ALTER TABLE "approvals" ENABLE ROW LEVEL SECURITY;
