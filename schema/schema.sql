-- Run once as an admin user on the remote MySQL 8 server.
CREATE TABLE IF NOT EXISTS sales_vouchers (
  vchid       VARCHAR(100) NOT NULL PRIMARY KEY,   -- Tally voucher id (idempotency key)
  altid       VARCHAR(100),
  vchno       VARCHAR(100),
  vchdt       DATE,
  vchtype     VARCHAR(100),
  partyname   VARCHAR(255),
  total_amt   DECIMAL(14,2),
  payload     JSON         NOT NULL,               -- full voucher as received
  received_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Least-privilege account used by the API (no DROP / ALTER / DELETE).
-- CREATE USER 'tally_api'@'%' IDENTIFIED BY '<long random>' REQUIRE SSL;
-- GRANT SELECT, INSERT, UPDATE ON <dbname>.sales_vouchers TO 'tally_api'@'%';
