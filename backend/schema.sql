-- ============================================================
--  PropEase Database Schema
--  Run this file once to set up all tables
-- ============================================================

CREATE DATABASE IF NOT EXISTS propease;
USE propease;

-- ── OWNERS ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS owners (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(100) NOT NULL,
  email       VARCHAR(150) NOT NULL UNIQUE,
  phone       VARCHAR(20),
  password    VARCHAR(255) NOT NULL,
  upi_id      VARCHAR(100),
  bank_name   VARCHAR(100),
  bank_acc    VARCHAR(50),
  bank_ifsc   VARCHAR(20),
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ── TENANTS ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS tenants (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  name         VARCHAR(100) NOT NULL,
  email        VARCHAR(150) NOT NULL UNIQUE,
  phone        VARCHAR(20),
  password     VARCHAR(255) NOT NULL,
  invite_code  VARCHAR(20) UNIQUE,
  owner_id     INT DEFAULT NULL,
  created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (owner_id) REFERENCES owners(id) ON DELETE SET NULL
);

-- ── PROPERTIES ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS properties (
  id              INT AUTO_INCREMENT PRIMARY KEY,
  owner_id        INT NOT NULL,
  flat_number     VARCHAR(50) NOT NULL,
  block_floor     VARCHAR(100),
  description     TEXT,
  total_units     INT DEFAULT 1,
  address         TEXT,
  created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (owner_id) REFERENCES owners(id) ON DELETE CASCADE
);

-- ── LEASES ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS leases (
  id               INT AUTO_INCREMENT PRIMARY KEY,
  owner_id         INT NOT NULL,
  tenant_id        INT NOT NULL,
  property_id      INT NOT NULL,
  rent_amount      DECIMAL(10,2) NOT NULL,
  security_deposit DECIMAL(10,2) DEFAULT 0,
  deposit_paid     BOOLEAN DEFAULT FALSE,
  move_in_date     DATE NOT NULL,
  rent_due_day     TINYINT DEFAULT 5,
  rent_status      ENUM('paid','unpaid') DEFAULT 'unpaid',
  last_paid_date   DATE,
  active           BOOLEAN DEFAULT TRUE,
  lease_document   LONGTEXT,
  lease_doc_name   VARCHAR(255),
  created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (owner_id)    REFERENCES owners(id)     ON DELETE CASCADE,
  FOREIGN KEY (tenant_id)   REFERENCES tenants(id)    ON DELETE CASCADE,
  FOREIGN KEY (property_id) REFERENCES properties(id) ON DELETE CASCADE
);

-- ── PAYMENT HISTORY ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS payments (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  lease_id    INT NOT NULL,
  amount      DECIMAL(10,2) NOT NULL,
  method      ENUM('upi','bank_transfer','cash','other') DEFAULT 'other',
  paid_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  note        VARCHAR(255),
  screenshot  LONGTEXT,
  rent_month  VARCHAR(30),
  FOREIGN KEY (lease_id) REFERENCES leases(id) ON DELETE CASCADE
);

-- ── NOTIFICATIONS ────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS notifications (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_type   ENUM('owner','tenant') NOT NULL,
  user_id     INT NOT NULL,
  message     TEXT NOT NULL,
  is_read     BOOLEAN DEFAULT FALSE,
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
--  SAFE MIGRATIONS — adds missing columns to existing tables
--  These use IF NOT EXISTS so they are safe to run multiple times
-- ============================================================

ALTER TABLE leases
  ADD COLUMN IF NOT EXISTS lease_document LONGTEXT,
  ADD COLUMN IF NOT EXISTS lease_doc_name VARCHAR(255);

ALTER TABLE payments
  ADD COLUMN IF NOT EXISTS screenshot  LONGTEXT,
  ADD COLUMN IF NOT EXISTS rent_month  VARCHAR(30);
