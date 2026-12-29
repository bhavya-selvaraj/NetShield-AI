-- ====================================================================
-- PostgreSQL Schema for AI-Powered NIDS & User Management Platform
-- Run this in pgAdmin or psql: \i postgres_schema.sql
-- ====================================================================

-- 1. Roles Table
CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    role_name VARCHAR(100) UNIQUE NOT NULL,
    description TEXT
);

-- 2. Users Table
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    status VARCHAR(20) DEFAULT 'active' CHECK(status IN ('active', 'deactivated')),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 3. User Roles Mapping Table
CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- 4. Teams Table
CREATE TABLE IF NOT EXISTS teams (
    id SERIAL PRIMARY KEY,
    team_name VARCHAR(150) UNIQUE NOT NULL,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 5. Team Members Mapping Table
CREATE TABLE IF NOT EXISTS team_members (
    id SERIAL PRIMARY KEY,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    assigned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(team_id, user_id)
);

-- 6. Audit Logs Table
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_name VARCHAR(100) DEFAULT 'System',
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(50),
    target_id VARCHAR(100),
    status VARCHAR(20) NOT NULL CHECK(status IN ('SUCCESS', 'FAILURE')),
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    details TEXT,
    ip_address VARCHAR(50) DEFAULT '127.0.0.1'
);

-- 7. Revoked Tokens Table (For Secure Logout)
CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_jti VARCHAR(64) PRIMARY KEY,
    revoked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 8. Network Traffic Packets Table (Module 2 - Tasks 1 & 2)
CREATE TABLE IF NOT EXISTS packets (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP NOT NULL,
    source_ip VARCHAR(50) NOT NULL,
    destination_ip VARCHAR(50) NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(20) NOT NULL,
    packet_size INTEGER NOT NULL,
    direction VARCHAR(20) NOT NULL CHECK(direction IN ('Incoming', 'Outgoing', 'Internal')),
    classification VARCHAR(20) NOT NULL CHECK(classification IN ('Normal', 'Suspicious', 'Malicious')),
    info TEXT
);

-- 9. Security Alerts Table
CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP NOT NULL,
    alert_type VARCHAR(100) NOT NULL,
    source_ip VARCHAR(50) NOT NULL,
    destination_ip VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low')),
    action VARCHAR(20) NOT NULL CHECK(action IN ('Blocked', 'Flagged', 'Logged')),
    status VARCHAR(20) DEFAULT 'Open' CHECK(status IN ('Open', 'Investigating', 'Resolved', 'Dismissed')),
    description TEXT
);

-- Indexes for high-speed SOC querying
CREATE INDEX IF NOT EXISTS idx_pg_packets_proto ON packets(protocol);
CREATE INDEX IF NOT EXISTS idx_pg_packets_src ON packets(source_ip);
CREATE INDEX IF NOT EXISTS idx_pg_packets_dst ON packets(destination_ip);
CREATE INDEX IF NOT EXISTS idx_pg_audit_time ON audit_logs(timestamp);
