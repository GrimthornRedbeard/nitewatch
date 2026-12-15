-- Ledger database as created by release v0.1.9-pre (user_version 0): the
-- schema.sql, alertSchema, allowSchema and actionSchema of that tag, the
-- settings table, and at least one row in every table.
CREATE TABLE IF NOT EXISTS connections (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	ts          TEXT NOT NULL,
	last_seen   TEXT NOT NULL DEFAULT '',
	events      INTEGER NOT NULL DEFAULT 1,
	pid         INTEGER NOT NULL,
	image       TEXT NOT NULL,
	remote_ip   TEXT NOT NULL,
	remote_port INTEGER NOT NULL,
	proto       TEXT NOT NULL,
	domain      TEXT,
	verdict     TEXT NOT NULL DEFAULT 'clean',
	inbound     INTEGER NOT NULL DEFAULT 0,
	asn         INTEGER NOT NULL DEFAULT 0,
	as_org      TEXT,
	country     TEXT,
	story       TEXT,
	bytes_sent  INTEGER NOT NULL DEFAULT 0,
	bytes_recv  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_conn_ts ON connections(ts);
CREATE INDEX IF NOT EXISTS idx_conn_image_domain ON connections(image, domain);
-- Dedupe lookup: the kernel reports network activity per packet, so many
-- events collapse onto one logical connection row.
CREATE INDEX IF NOT EXISTS idx_conn_flow ON connections(image, remote_ip, remote_port, proto, last_seen);
CREATE INDEX IF NOT EXISTS idx_conn_flow_pid ON connections(pid, remote_ip, remote_port, proto, last_seen);

CREATE TABLE IF NOT EXISTS alerts (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	ts        TEXT NOT NULL,
	rule_id   TEXT NOT NULL,
	area      TEXT NOT NULL,
	severity  TEXT NOT NULL,
	title     TEXT NOT NULL,
	narrative TEXT NOT NULL,
	playbook  TEXT NOT NULL DEFAULT '[]',
	conn_id   INTEGER NOT NULL DEFAULT 0,
	evidence  TEXT NOT NULL DEFAULT '{}',
	status    TEXT NOT NULL DEFAULT 'new',
	mac       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
-- One alert per rule per connection: a rule that matches on every packet of a
-- conversation must not produce an alert per packet.
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(rule_id, conn_id);


CREATE TABLE IF NOT EXISTS allowlist (
	key   TEXT PRIMARY KEY,
	ts    TEXT NOT NULL,
	label TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS actions (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	ts       TEXT NOT NULL,
	alert_id INTEGER NOT NULL,
	kind     TEXT NOT NULL,
	label    TEXT NOT NULL,
	params   TEXT NOT NULL DEFAULT '{}',
	ok       INTEGER NOT NULL DEFAULT 0,
	message  TEXT NOT NULL DEFAULT '',
	undo     TEXT NOT NULL DEFAULT '{}',
	undone   INTEGER NOT NULL DEFAULT 0,
	mac      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO connections (ts,last_seen,events,pid,image,remote_ip,remote_port,proto,domain,verdict,inbound,asn,as_org,country,story,bytes_sent,bytes_recv)
 VALUES ('2026-11-01T10:00:00.000000000Z','2026-11-01T10:00:05.000000000Z',7,4242,'browser.exe','93.184.216.34',443,'TCP','cdn.example.net','clean',0,15133,'Example CDN','US','story-text',1234,5678);
INSERT INTO connections (ts,last_seen,events,pid,image,remote_ip,remote_port,proto)
 VALUES ('2026-11-01T11:00:00.000000000Z','2026-11-01T11:00:00.000000000Z',1,99,'updater.exe','203.0.113.9',8443,'TCP');
INSERT INTO alerts (ts,rule_id,area,severity,title,narrative,conn_id,mac)
 VALUES ('2026-11-01T10:01:00.000000000Z','r-fixture','c2','high','fixture alert','fixture narrative',1,'');
INSERT INTO allowlist (key,ts,label) VALUES ('browser.exe|cdn.example.net','2026-11-01T10:02:00.000000000Z','fixture');
INSERT INTO actions (ts,alert_id,kind,label,ok,message,mac)
 VALUES ('2026-11-01T10:03:00.000000000Z',1,'block-address','fixture action',1,'done','');
INSERT INTO settings (key,value) VALUES ('RetentionDays','45');
