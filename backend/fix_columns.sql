-- ============================================================
--  PropEase — One-time column fix
--  Run this in MySQL Workbench on the propease database
-- ============================================================

USE propease;

ALTER TABLE leases
  ADD COLUMN IF NOT EXISTS lease_document LONGTEXT,
  ADD COLUMN IF NOT EXISTS lease_doc_name VARCHAR(255);

ALTER TABLE payments
  ADD COLUMN IF NOT EXISTS screenshot  LONGTEXT,
  ADD COLUMN IF NOT EXISTS rent_month  VARCHAR(30);

-- Confirm the columns exist after running:
DESCRIBE leases;
DESCRIBE payments;
