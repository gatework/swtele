CREATE TABLE IF NOT EXISTS observation_snapshots (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, origin TEXT NOT NULL,
    observed_ns INTEGER, digest TEXT NOT NULL, UNIQUE(kind, origin, digest),
    UNIQUE(id, kind, origin)
);
CREATE TABLE IF NOT EXISTS observation_publications (
    kind TEXT NOT NULL, origin TEXT NOT NULL, batch TEXT NOT NULL, published_ns INTEGER NOT NULL,
    snapshot_id INTEGER NOT NULL, PRIMARY KEY (batch, kind, origin),
    FOREIGN KEY(snapshot_id, kind, origin) REFERENCES observation_snapshots(id, kind, origin)
);
CREATE INDEX IF NOT EXISTS observations_origin_time ON observation_publications(kind, origin, published_ns DESC, batch DESC);
CREATE INDEX IF NOT EXISTS observations_publication_age ON observation_publications(published_ns);
CREATE INDEX IF NOT EXISTS observations_publication_snapshot ON observation_publications(snapshot_id);
CREATE TABLE IF NOT EXISTS observation_facts (
    snapshot_id INTEGER NOT NULL REFERENCES observation_snapshots(id) ON DELETE CASCADE,
    family TEXT NOT NULL, ordinal INTEGER NOT NULL, fact TEXT NOT NULL CHECK(json_valid(fact)),
    device TEXT GENERATED ALWAYS AS (json_extract(fact,'$.device')) VIRTUAL,
    dimension TEXT GENERATED ALWAYS AS (json_extract(fact,'$.dimension')) VIRTUAL,
    ip TEXT GENERATED ALWAYS AS (json_extract(fact,'$.ip')) VIRTUAL,
    mac TEXT GENERATED ALWAYS AS (json_extract(fact,'$.mac')) VIRTUAL,
    vlan INTEGER GENERATED ALWAYS AS (json_extract(fact,'$.vlan')) VIRTUAL,
    vni INTEGER GENERATED ALWAYS AS (json_extract(fact,'$.vni')) VIRTUAL,
    vrf TEXT GENERATED ALWAYS AS (json_extract(fact,'$.vrf')) VIRTUAL,
    PRIMARY KEY(snapshot_id, family, ordinal)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS observations_binding_ip ON observation_facts(snapshot_id, family, ip, vrf, vni, vlan);
CREATE INDEX IF NOT EXISTS observations_binding_mac ON observation_facts(snapshot_id, family, mac);
