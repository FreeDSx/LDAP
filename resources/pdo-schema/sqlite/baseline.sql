-- One row per naming context: the stable id carried by every entry below a suffix.
CREATE TABLE IF NOT EXISTS naming_contexts (
    naming_context_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    lc_suffix          TEXT NOT NULL UNIQUE,
    suffix             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entries (
    entry_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_uuid        TEXT NOT NULL UNIQUE,
    lc_dn             TEXT NOT NULL UNIQUE,
    dn                TEXT NOT NULL,
    lc_parent_dn      TEXT NOT NULL DEFAULT '',
    naming_context_id INTEGER NOT NULL REFERENCES naming_contexts(naming_context_id),
    attributes        BLOB NOT NULL DEFAULT 'a:0:{}'
);

CREATE INDEX IF NOT EXISTS idx_lc_parent_dn ON entries (lc_parent_dn);

-- The equality prefix a subtree or one-level search prunes on, keeping a small context off a large sibling.
CREATE INDEX IF NOT EXISTS idx_entries_nc ON entries (naming_context_id);

-- Named apart from entries.entry_id so the correlated filter and sort SQL cannot bind to the inner scope.
CREATE TABLE IF NOT EXISTS entry_attribute_values (
    value_id         INTEGER PRIMARY KEY,
    owner_entry_id   INTEGER NOT NULL,
    attr_name_lower  TEXT NOT NULL,
    value_lower      TEXT NOT NULL,
    value_original   TEXT NOT NULL,
    naming_context_id INTEGER NOT NULL,
    FOREIGN KEY (owner_entry_id) REFERENCES entries(entry_id) ON DELETE CASCADE
);

-- The owner last keeps the entries holding one value in key order, for a read to resume past one of them.
CREATE INDEX IF NOT EXISTS idx_eav_attr_value ON entry_attribute_values (attr_name_lower, value_lower, owner_entry_id);

CREATE INDEX IF NOT EXISTS idx_eav_nc_value ON entry_attribute_values (naming_context_id, attr_name_lower, value_lower, owner_entry_id);

-- Covering (owner_entry_id leads): entry-scoped lookups plus index-only sort MIN() and correlated EXISTS.
CREATE INDEX IF NOT EXISTS idx_eav_entry ON entry_attribute_values (owner_entry_id, attr_name_lower, value_lower);

-- Values of a linked attribute: a reference to the target entry.
CREATE TABLE IF NOT EXISTS entry_attribute_links (
    owner_entry_id   INTEGER NOT NULL,
    attr_name_lower  TEXT NOT NULL,
    attr_options     TEXT NOT NULL DEFAULT '',
    target_entry_id  INTEGER NOT NULL,
    target_uid       TEXT NOT NULL DEFAULT '',
    backlinked       INTEGER NOT NULL,
    FOREIGN KEY (owner_entry_id)  REFERENCES entries(entry_id) ON DELETE CASCADE,
    FOREIGN KEY (target_entry_id) REFERENCES entries(entry_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_link ON entry_attribute_links (owner_entry_id, attr_name_lower, attr_options, target_entry_id, target_uid);

CREATE INDEX IF NOT EXISTS idx_link_target ON entry_attribute_links (target_entry_id, attr_name_lower, backlinked, owner_entry_id);

-- Values naming an entry that is not stored yet: invisible to reads until the target arrives.
CREATE TABLE IF NOT EXISTS entry_link_pending (
    owner_entry_id   INTEGER NOT NULL,
    attr_name_lower  TEXT NOT NULL,
    attr_options     TEXT NOT NULL DEFAULT '',
    target_lc_dn     TEXT NOT NULL,
    target_value     TEXT NOT NULL,
    target_uid       TEXT NOT NULL DEFAULT '',
    backlinked       INTEGER NOT NULL,
    FOREIGN KEY (owner_entry_id) REFERENCES entries(entry_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_pending_target ON entry_link_pending (target_lc_dn);

CREATE INDEX IF NOT EXISTS idx_pending_owner ON entry_link_pending (owner_entry_id, attr_name_lower);

-- Values a replica's refresh holds back from its writes: linked once the refresh has placed every entry.
CREATE TABLE IF NOT EXISTS entry_link_deferred (
    owner_entry_id   INTEGER NOT NULL,
    attr_name_lower  TEXT NOT NULL,
    attr_options     TEXT NOT NULL DEFAULT '',
    target_value     TEXT NOT NULL,
    backlinked       INTEGER NOT NULL,
    FOREIGN KEY (owner_entry_id) REFERENCES entries(entry_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_deferred_owner ON entry_link_deferred (owner_entry_id);

CREATE TABLE IF NOT EXISTS ldap_change_journal (
    seq          INTEGER NOT NULL PRIMARY KEY,
    origin       TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    change_type  TEXT NOT NULL,
    dn           TEXT NOT NULL,
    entry_uuid   TEXT NOT NULL,
    authz_id     TEXT NOT NULL,
    previous_dn  TEXT,
    pre_image    BLOB,
    token        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_journal_created_at ON ldap_change_journal (created_at);

CREATE TABLE IF NOT EXISTS ldap_change_journal_seq (
    id          INTEGER NOT NULL PRIMARY KEY,
    seq         INTEGER NOT NULL DEFAULT 0,
    generation  TEXT NOT NULL DEFAULT ''
);

INSERT OR IGNORE INTO ldap_change_journal_seq (id, seq) VALUES (1, 0);

CREATE TABLE IF NOT EXISTS ldap_change_journal_floor (
    id    INTEGER NOT NULL PRIMARY KEY,
    seq   INTEGER NOT NULL DEFAULT 0,
    token TEXT NOT NULL DEFAULT ''
);

INSERT OR IGNORE INTO ldap_change_journal_floor (id, seq) VALUES (1, 0);

-- Keyed by entry_uuid so the state survives a rename and goes with the entry it describes.
CREATE TABLE IF NOT EXISTS ldap_replica_pwpolicy_state (
    entry_uuid     TEXT NOT NULL PRIMARY KEY,
    state          TEXT NOT NULL,
    seq              INTEGER NOT NULL DEFAULT 0,
    forwarded_seq    INTEGER NOT NULL DEFAULT 0,
    acked_origin     TEXT,
    acked_generation TEXT,
    acked_seq        INTEGER,
    FOREIGN KEY (entry_uuid) REFERENCES entries(entry_uuid) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_replica_pwpolicy_acked ON ldap_replica_pwpolicy_state (acked_origin, acked_generation, acked_seq);

-- The primary's journal position the replica's data sync has applied through.
CREATE TABLE IF NOT EXISTS ldap_replica_sync_position (
    id         INTEGER NOT NULL PRIMARY KEY,
    origin     TEXT,
    generation TEXT,
    seq        INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO ldap_replica_sync_position (id, seq) VALUES (1, 0);

-- Stamped from PdoStorage::SCHEMA_VERSION on connect, so a database states which schema it holds.
CREATE TABLE IF NOT EXISTS ldap_schema_version (
    id       INTEGER NOT NULL PRIMARY KEY,
    version  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ldap_storage_settings (
    name   TEXT NOT NULL PRIMARY KEY,
    value  TEXT NOT NULL
);
