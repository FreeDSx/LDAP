-- One row per naming context: the stable id carried by every entry below a suffix.
CREATE TABLE IF NOT EXISTS naming_contexts (
    naming_context_id  BIGINT NOT NULL AUTO_INCREMENT,
    lc_suffix          VARBINARY(8192) NOT NULL,
    lc_suffix_hash     BINARY(32) GENERATED ALWAYS AS (UNHEX(SHA2(lc_suffix, 256))) STORED,
    suffix             VARBINARY(8192) NOT NULL,
    PRIMARY KEY (naming_context_id),
    UNIQUE KEY uq_nc_lc_suffix (lc_suffix_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS entries (
    entry_id          BIGINT NOT NULL AUTO_INCREMENT,
    entry_uuid        VARCHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lc_dn             VARBINARY(8192) NOT NULL,
    lc_dn_hash        BINARY(32) GENERATED ALWAYS AS (UNHEX(SHA2(lc_dn, 256))) STORED,
    dn                VARBINARY(8192) NOT NULL,
    lc_parent_dn      VARBINARY(8192) NOT NULL DEFAULT '',
    lc_parent_dn_hash BINARY(32) GENERATED ALWAYS AS (UNHEX(SHA2(lc_parent_dn, 256))) STORED,
    naming_context_id BIGINT NOT NULL,
    attributes        LONGBLOB NOT NULL,
    PRIMARY KEY (entry_id),
    UNIQUE KEY uq_lc_dn (lc_dn_hash),
    UNIQUE KEY uq_entry_uuid (entry_uuid),
    INDEX idx_lc_parent_dn (lc_parent_dn_hash),
    -- The equality prefix a subtree or one-level search prunes on, keeping a small context off a large sibling.
    INDEX idx_entries_nc (naming_context_id),
    CONSTRAINT fk_entries_nc FOREIGN KEY (naming_context_id)
        REFERENCES naming_contexts(naming_context_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Named apart from entries.entry_id so the correlated filter and sort SQL cannot bind to the inner scope.
CREATE TABLE IF NOT EXISTS entry_attribute_values (
    owner_entry_id   BIGINT NOT NULL,
    attr_name_lower  VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    value_lower      VARCHAR(255) NOT NULL,
    value_original   TEXT NOT NULL,
    naming_context_id BIGINT NOT NULL,
    -- The owner last keeps the entries holding one value in key order, for a read to resume past one of them.
    INDEX idx_eav_attr_value (attr_name_lower, value_lower, owner_entry_id),
    INDEX idx_eav_nc_value (naming_context_id, attr_name_lower, value_lower, owner_entry_id),
    INDEX idx_eav_entry (owner_entry_id, attr_name_lower, value_lower),
    CONSTRAINT fk_eav_entry FOREIGN KEY (owner_entry_id)
        REFERENCES entries(entry_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Values of a linked attribute: a reference to the target entry.
CREATE TABLE IF NOT EXISTS entry_attribute_links (
    owner_entry_id   BIGINT NOT NULL,
    attr_name_lower  VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    attr_options     VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    target_entry_id  BIGINT NOT NULL,
    target_uid       VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    backlinked       TINYINT NOT NULL,
    UNIQUE KEY uq_link (owner_entry_id, attr_name_lower, attr_options, target_entry_id, target_uid),
    INDEX idx_link_target (target_entry_id, attr_name_lower, backlinked, owner_entry_id),
    CONSTRAINT fk_link_owner FOREIGN KEY (owner_entry_id)
        REFERENCES entries(entry_id) ON DELETE CASCADE,
    CONSTRAINT fk_link_target FOREIGN KEY (target_entry_id)
        REFERENCES entries(entry_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Values naming an entry that is not stored yet: invisible to reads until the target arrives.
CREATE TABLE IF NOT EXISTS entry_link_pending (
    owner_entry_id   BIGINT NOT NULL,
    attr_name_lower  VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    attr_options     VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    target_lc_dn     VARBINARY(8192) NOT NULL,
    target_lc_dn_hash BINARY(32) GENERATED ALWAYS AS (UNHEX(SHA2(target_lc_dn, 256))) STORED,
    target_value     TEXT COLLATE utf8mb4_bin NOT NULL,
    target_uid       VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    backlinked       TINYINT NOT NULL,
    INDEX idx_pending_target (target_lc_dn_hash),
    INDEX idx_pending_owner (owner_entry_id, attr_name_lower),
    CONSTRAINT fk_pending_owner FOREIGN KEY (owner_entry_id)
        REFERENCES entries(entry_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Values a replica's refresh holds back from its writes: linked once the refresh has placed every entry.
CREATE TABLE IF NOT EXISTS entry_link_deferred (
    owner_entry_id   BIGINT NOT NULL,
    attr_name_lower  VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    attr_options     VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    target_value     TEXT COLLATE utf8mb4_bin NOT NULL,
    backlinked       TINYINT NOT NULL,
    INDEX idx_deferred_owner (owner_entry_id),
    CONSTRAINT fk_deferred_owner FOREIGN KEY (owner_entry_id)
        REFERENCES entries(entry_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS ldap_change_journal (
    seq          BIGINT NOT NULL,
    origin       VARCHAR(255) NOT NULL,
    created_at   BIGINT NOT NULL,
    change_type  VARCHAR(16) NOT NULL,
    dn           TEXT COLLATE utf8mb4_bin NOT NULL,
    entry_uuid   VARCHAR(255) NOT NULL,
    authz_id     TEXT NOT NULL,
    previous_dn  TEXT COLLATE utf8mb4_bin,
    pre_image    LONGBLOB,
    token        VARCHAR(64) NOT NULL,
    PRIMARY KEY (seq),
    INDEX idx_journal_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ldap_change_journal_seq (
    id          INT NOT NULL,
    seq         BIGINT NOT NULL DEFAULT 0,
    generation  VARCHAR(64) NOT NULL DEFAULT '',
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO ldap_change_journal_seq (id, seq) VALUES (1, 0);

CREATE TABLE IF NOT EXISTS ldap_change_journal_floor (
    id    INT NOT NULL,
    seq   BIGINT NOT NULL DEFAULT 0,
    token VARCHAR(64) NOT NULL DEFAULT '',
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO ldap_change_journal_floor (id, seq) VALUES (1, 0);

-- Keyed by entry_uuid so the state survives a rename and goes with the entry it describes.
CREATE TABLE IF NOT EXISTS ldap_replica_pwpolicy_state (
    entry_uuid     VARCHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    state          JSON NOT NULL,
    seq              BIGINT NOT NULL DEFAULT 0,
    forwarded_seq    BIGINT NOT NULL DEFAULT 0,
    acked_origin     VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    acked_generation VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    acked_seq        BIGINT NULL,
    PRIMARY KEY (entry_uuid),
    INDEX idx_replica_pwpolicy_acked (acked_origin, acked_generation, acked_seq),
    FOREIGN KEY (entry_uuid) REFERENCES entries(entry_uuid) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The primary's journal position the replica's data sync has applied through.
CREATE TABLE IF NOT EXISTS ldap_replica_sync_position (
    id         INT NOT NULL,
    origin     VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    generation VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    seq        BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO ldap_replica_sync_position (id, seq) VALUES (1, 0);

-- Stamped from PdoStorage::SCHEMA_VERSION on connect, so a database states which schema it holds.
CREATE TABLE IF NOT EXISTS ldap_schema_version (
    id       INT NOT NULL,
    version  INT NOT NULL,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ldap_storage_settings (
    name   VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    value  VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
