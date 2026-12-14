PRAGMA foreign_keys = ON;

-- =========================================================
-- 1. RBAC: Roles, Permissions, and Role-Permission Mapping
-- =========================================================
CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    is_system   INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS permissions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    code        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    category    TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       INTEGER NOT NULL,
    permission_id INTEGER NOT NULL,
    granted_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);

-- =========================================================
-- 2. Application Users (Strictly separate from Linux OS users)
-- =========================================================
CREATE TABLE IF NOT EXISTS app_users (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    username              TEXT NOT NULL UNIQUE,
    email                 TEXT UNIQUE,
    full_name             TEXT NOT NULL DEFAULT '',
    password_hash         TEXT NOT NULL,
    role_id               INTEGER NOT NULL,
    is_active             INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    must_change_password  INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    failed_login_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
    locked_until          TEXT,
    last_login_at         TEXT,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE RESTRICT
);

-- =========================================================
-- 3. Password Policies
-- =========================================================
CREATE TABLE IF NOT EXISTS password_policies (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL UNIQUE,
    min_length          INTEGER NOT NULL DEFAULT 8 CHECK (min_length BETWEEN 6 AND 128),
    require_uppercase   INTEGER NOT NULL DEFAULT 1 CHECK (require_uppercase IN (0, 1)),
    require_lowercase   INTEGER NOT NULL DEFAULT 1 CHECK (require_lowercase IN (0, 1)),
    require_digit       INTEGER NOT NULL DEFAULT 1 CHECK (require_digit IN (0, 1)),
    require_special     INTEGER NOT NULL DEFAULT 1 CHECK (require_special IN (0, 1)),
    max_age_days        INTEGER NOT NULL DEFAULT 90 CHECK (max_age_days >= 1),
    min_age_days        INTEGER NOT NULL DEFAULT 1 CHECK (min_age_days >= 0),
    warn_days           INTEGER NOT NULL DEFAULT 7 CHECK (warn_days >= 0),
    max_failed_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_failed_attempts >= 1),
    is_active           INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
    created_by          INTEGER,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (created_by) REFERENCES app_users(id) ON DELETE SET NULL
);

-- =========================================================
-- 4. Groups & Managed Linux User Records (Dedicated Test Accounts Only)
-- =========================================================
CREATE TABLE IF NOT EXISTS linux_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_name  TEXT NOT NULL UNIQUE,
    linux_gid   INTEGER UNIQUE CHECK (linux_gid IS NULL OR linux_gid >= 1000),
    description TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deleted')),
    created_by  INTEGER,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (created_by) REFERENCES app_users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS bulk_user_batches (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    filename      TEXT NOT NULL,
    total_rows    INTEGER NOT NULL DEFAULT 0 CHECK (total_rows >= 0),
    success_count INTEGER NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    failed_count  INTEGER NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
    status        TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('pending', 'completed', 'partial', 'failed')),
    uploaded_by   INTEGER,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (uploaded_by) REFERENCES app_users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS linux_users (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    username            TEXT NOT NULL UNIQUE,
    linux_uid           INTEGER UNIQUE CHECK (linux_uid IS NULL OR linux_uid >= 1000),
    primary_group_id    INTEGER,
    home_dir            TEXT NOT NULL,
    shell               TEXT NOT NULL DEFAULT '/bin/bash',
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'locked', 'deleted')),
    policy_id           INTEGER,
    password_expires_at TEXT,
    batch_id            INTEGER,
    created_by          INTEGER,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (primary_group_id) REFERENCES linux_groups(id) ON DELETE SET NULL,
    FOREIGN KEY (policy_id) REFERENCES password_policies(id) ON DELETE SET NULL,
    FOREIGN KEY (batch_id) REFERENCES bulk_user_batches(id) ON DELETE SET NULL,
    FOREIGN KEY (created_by) REFERENCES app_users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS linux_user_groups (
    linux_user_id  INTEGER NOT NULL,
    linux_group_id INTEGER NOT NULL,
    assigned_by    INTEGER,
    assigned_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (linux_user_id, linux_group_id),
    FOREIGN KEY (linux_user_id) REFERENCES linux_users(id) ON DELETE CASCADE,
    FOREIGN KEY (linux_group_id) REFERENCES linux_groups(id) ON DELETE CASCADE,
    FOREIGN KEY (assigned_by) REFERENCES app_users(id) ON DELETE SET NULL
);

-- =========================================================
-- 5. Login Activities (Web Console + Real Ubuntu WSL Events)
-- =========================================================
CREATE TABLE IF NOT EXISTS login_activities (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    source_type       TEXT NOT NULL CHECK (source_type IN ('web_app', 'linux_wsl')),
    username          TEXT NOT NULL,
    app_user_id       INTEGER,
    linux_user_id     INTEGER,
    event_type        TEXT NOT NULL CHECK (
        event_type IN ('login_success', 'login_failed', 'logout', 'session_active', 'session_closed')
    ),
    ip_address        TEXT,
    terminal_or_agent TEXT,
    login_at          TEXT NOT NULL,
    logout_at         TEXT,
    raw_entry         TEXT,
    recorded_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (app_user_id) REFERENCES app_users(id) ON DELETE SET NULL,
    FOREIGN KEY (linux_user_id) REFERENCES linux_users(id) ON DELETE SET NULL
);

-- =========================================================
-- 6. Immutable Audit Logs (All User/Group/RBAC/Policy/File Actions)
-- =========================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id          INTEGER,
    actor_username    TEXT NOT NULL,
    action            TEXT NOT NULL,
    target_type       TEXT NOT NULL CHECK (
        target_type IN (
            'app_user', 'linux_user', 'linux_group', 'role',
            'permission', 'password_policy', 'sandbox_file', 'bulk_batch', 'system'
        )
    ),
    target_identifier TEXT NOT NULL,
    linux_user_id     INTEGER,
    linux_group_id    INTEGER,
    command_executed  TEXT,
    status            TEXT NOT NULL CHECK (status IN ('success', 'failure', 'blocked')),
    details           TEXT,
    ip_address        TEXT,
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (actor_id) REFERENCES app_users(id) ON DELETE SET NULL,
    FOREIGN KEY (linux_user_id) REFERENCES linux_users(id) ON DELETE SET NULL,
    FOREIGN KEY (linux_group_id) REFERENCES linux_groups(id) ON DELETE SET NULL
);

-- =========================================================
-- 7. Indexes
-- =========================================================
CREATE INDEX IF NOT EXISTS idx_app_users_role_id
    ON app_users(role_id);

CREATE INDEX IF NOT EXISTS idx_role_permissions_permission_id
    ON role_permissions(permission_id);

-- Enforce at most one active password policy at a time
CREATE UNIQUE INDEX IF NOT EXISTS idx_password_policies_single_active
    ON password_policies(is_active) WHERE is_active = 1;

CREATE INDEX IF NOT EXISTS idx_linux_users_status
    ON linux_users(status);

CREATE INDEX IF NOT EXISTS idx_linux_users_policy_id
    ON linux_users(policy_id);

CREATE INDEX IF NOT EXISTS idx_linux_users_batch_id
    ON linux_users(batch_id);

CREATE INDEX IF NOT EXISTS idx_linux_groups_status
    ON linux_groups(status);

CREATE INDEX IF NOT EXISTS idx_linux_user_groups_group_id
    ON linux_user_groups(linux_group_id);

CREATE INDEX IF NOT EXISTS idx_login_activities_source_time
    ON login_activities(source_type, login_at DESC);

CREATE INDEX IF NOT EXISTS idx_login_activities_username
    ON login_activities(username);

CREATE INDEX IF NOT EXISTS idx_login_activities_app_user_id
    ON login_activities(app_user_id);

CREATE INDEX IF NOT EXISTS idx_login_activities_linux_user_id
    ON login_activities(linux_user_id);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_id
    ON audit_logs(actor_id);

CREATE INDEX IF NOT EXISTS idx_audit_logs_target
    ON audit_logs(target_type, target_identifier);

CREATE INDEX IF NOT EXISTS idx_audit_logs_status
    ON audit_logs(status);
