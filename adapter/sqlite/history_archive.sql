CREATE TABLE IF NOT EXISTS history_schema (version INTEGER PRIMARY KEY);
INSERT OR IGNORE INTO history_schema VALUES (7);
CREATE TABLE IF NOT EXISTS hist_batch (
  batch TEXT PRIMARY KEY, at INTEGER NOT NULL, detail INTEGER NOT NULL,
  manifest BLOB, receipts BLOB, digest TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hist_batch_at ON hist_batch(at,batch);
CREATE TABLE IF NOT EXISTS hist_device (id TEXT PRIMARY KEY, model BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS hist_table (
  id TEXT PRIMARY KEY, host TEXT NOT NULL,device_id TEXT NOT NULL, dimension TEXT NOT NULL,
  sampled INTEGER, coverage TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hist_member (
  batch TEXT NOT NULL REFERENCES hist_batch, host TEXT NOT NULL,name TEXT NOT NULL,
  device TEXT NOT NULL REFERENCES hist_device,
  arp TEXT NOT NULL REFERENCES hist_table, fdb TEXT NOT NULL REFERENCES hist_table,
  PRIMARY KEY(batch,host)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_member_device ON hist_member(device);
CREATE INDEX IF NOT EXISTS hist_member_arp ON hist_member(arp);
CREATE INDEX IF NOT EXISTS hist_member_fdb ON hist_member(fdb);
CREATE TABLE IF NOT EXISTS hist_address (
  source TEXT NOT NULL REFERENCES hist_table ON DELETE CASCADE, ordinal INTEGER NOT NULL,
  ip TEXT, mac TEXT, port TEXT, vlan INTEGER, vrf TEXT, kind TEXT,
  remote TEXT, incomplete INTEGER, age INTEGER,port_key TEXT NOT NULL,
  PRIMARY KEY(source,ordinal)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_address_port ON hist_address(source,port_key);
CREATE INDEX IF NOT EXISTS hist_lookup_ip ON hist_address(ip,source) WHERE ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS hist_lookup_mac ON hist_address(mac,source);
CREATE TABLE IF NOT EXISTS hist_port (
  source TEXT NOT NULL REFERENCES hist_table ON DELETE CASCADE, port_key TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY(source,port_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hist_identity (id TEXT PRIMARY KEY, device_id TEXT NOT NULL, identity BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS hist_sample (
  metric TEXT NOT NULL, host TEXT NOT NULL, generation TEXT NOT NULL, port_key TEXT NOT NULL, sampled INTEGER NOT NULL,
  batch TEXT NOT NULL, name TEXT NOT NULL, port TEXT NOT NULL, value TEXT NOT NULL, identity TEXT NOT NULL REFERENCES hist_identity,
  PRIMARY KEY(metric,host,generation,port_key,sampled)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_sample_time ON hist_sample(sampled);
CREATE INDEX IF NOT EXISTS hist_sample_query ON hist_sample(metric,sampled);
CREATE INDEX IF NOT EXISTS hist_sample_port_time ON hist_sample(metric,host,port_key,sampled);
CREATE INDEX IF NOT EXISTS hist_sample_identity ON hist_sample(identity);
CREATE TABLE IF NOT EXISTS hist_day (
  metric TEXT NOT NULL, host TEXT NOT NULL, generation TEXT NOT NULL, port_key TEXT NOT NULL, day INTEGER NOT NULL,
  summary BLOB NOT NULL,carry BLOB, identity TEXT NOT NULL REFERENCES hist_identity, sealed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(metric,host,generation,port_key,day)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_day_identity ON hist_day(identity);
CREATE INDEX IF NOT EXISTS hist_day_port_time ON hist_day(metric,host,port_key,day);
CREATE INDEX IF NOT EXISTS hist_day_time ON hist_day(day);
CREATE TABLE IF NOT EXISTS hist_metric_gap (
 metric TEXT NOT NULL,host TEXT NOT NULL,generation TEXT NOT NULL,at INTEGER NOT NULL,
 PRIMARY KEY(metric,host,generation,at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hist_gap (
  batch TEXT NOT NULL REFERENCES hist_batch, previous TEXT NOT NULL, at INTEGER NOT NULL,
  host TEXT NOT NULL, side TEXT NOT NULL, dimension TEXT NOT NULL, kind TEXT NOT NULL,
  reason TEXT NOT NULL, object_key TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hist_gap_at ON hist_gap(at,batch);
CREATE TABLE IF NOT EXISTS hist_change (
  batch TEXT NOT NULL, previous TEXT NOT NULL, at INTEGER NOT NULL,
  host TEXT NOT NULL, kind TEXT NOT NULL, payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS hist_change_at ON hist_change(at,batch);
CREATE TABLE IF NOT EXISTS hist_risk (
  batch TEXT NOT NULL, at INTEGER NOT NULL, host TEXT NOT NULL, policy TEXT NOT NULL, policy_source TEXT NOT NULL,
  scope TEXT NOT NULL,coverage BLOB NOT NULL,assessment BLOB NOT NULL, PRIMARY KEY(batch,host)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_risk_at ON hist_risk(at,batch);
CREATE TABLE IF NOT EXISTS hist_endpoint (
  ip TEXT NOT NULL,mac TEXT NOT NULL,site TEXT NOT NULL,vrf TEXT NOT NULL,vlan INTEGER NOT NULL, sampled INTEGER NOT NULL,
  host TEXT NOT NULL,device_id TEXT NOT NULL,port TEXT NOT NULL,batch TEXT NOT NULL,payload BLOB NOT NULL,
  PRIMARY KEY(ip,mac,site,vrf,vlan,sampled,host,device_id,port)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_endpoint_mac ON hist_endpoint(mac,sampled);
CREATE INDEX IF NOT EXISTS hist_endpoint_time ON hist_endpoint(sampled);
CREATE INDEX IF NOT EXISTS hist_endpoint_batch ON hist_endpoint(batch);
CREATE TABLE IF NOT EXISTS hist_endpoint_revision (
  batch TEXT PRIMARY KEY REFERENCES hist_batch, revision INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS hist_route_model (
  device TEXT PRIMARY KEY REFERENCES hist_device(id) ON DELETE CASCADE,
  facts BLOB NOT NULL, digest TEXT NOT NULL, forwarding TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hist_route_set (id TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hist_route_table (
  device TEXT NOT NULL REFERENCES hist_route_model(device) ON DELETE CASCADE,
  vrf TEXT NOT NULL, family TEXT NOT NULL, sampled INTEGER, coverage TEXT NOT NULL, source TEXT NOT NULL,
  routes TEXT NOT NULL REFERENCES hist_route_set(id),
  PRIMARY KEY(device,vrf,family)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_route_table_set ON hist_route_table(routes);
CREATE TABLE IF NOT EXISTS hist_route_entry (
  routes TEXT NOT NULL REFERENCES hist_route_set(id) ON DELETE CASCADE,
  bits INTEGER NOT NULL, network TEXT NOT NULL, ordinal INTEGER NOT NULL, payload BLOB NOT NULL, digest TEXT NOT NULL,
  PRIMARY KEY(routes,bits,network,ordinal)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hist_route_subnet ON hist_route_entry(routes,network,bits,ordinal);
