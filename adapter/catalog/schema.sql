CREATE TABLE IF NOT EXISTS catalog_sources (
    source TEXT PRIMARY KEY,
    synced_ns INTEGER NOT NULL,
    digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inventory_source_devices (
    source TEXT NOT NULL,
    mgmt TEXT NOT NULL,
    id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    platform TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL DEFAULT '',
    labels TEXT NOT NULL DEFAULT '{}',
    overrides TEXT NOT NULL DEFAULT '[]',
    removed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(source,mgmt)
);
CREATE TABLE IF NOT EXISTS catalog_objects (
    seq INTEGER PRIMARY KEY,
    object_type TEXT NOT NULL CHECK(object_type IN ('node','link','scope','subnet')),
    id TEXT NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_to INTEGER,
    kind TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT '',
    mgmt TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    account TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    vpc TEXT NOT NULL DEFAULT '',
    vrf TEXT NOT NULL DEFAULT '',
    cidr TEXT NOT NULL DEFAULT '',
    from_node TEXT NOT NULL DEFAULT '',
    from_port TEXT NOT NULL DEFAULT '',
    to_node TEXT NOT NULL DEFAULT '',
    to_port TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL DEFAULT '',
    fabric TEXT NOT NULL DEFAULT '',
    gateway TEXT NOT NULL DEFAULT '',
    node TEXT NOT NULL DEFAULT '',
    iface TEXT NOT NULL DEFAULT '',
    cloud_id TEXT NOT NULL DEFAULT '',
    vlan INTEGER NOT NULL DEFAULT 0,
    vni INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS catalog_objects_current ON catalog_objects(object_type,id) WHERE valid_to IS NULL;
CREATE INDEX IF NOT EXISTS catalog_objects_interval ON catalog_objects(object_type,id,valid_from,valid_to);

CREATE TABLE IF NOT EXISTS catalog_managed_addresses (mgmt TEXT PRIMARY KEY);
INSERT OR IGNORE INTO catalog_managed_addresses(mgmt) SELECT mgmt FROM inventory_source_devices;
CREATE TRIGGER IF NOT EXISTS inventory_known_address AFTER INSERT ON inventory_source_devices
BEGIN
    INSERT OR IGNORE INTO catalog_managed_addresses(mgmt) VALUES(NEW.mgmt);
END;
