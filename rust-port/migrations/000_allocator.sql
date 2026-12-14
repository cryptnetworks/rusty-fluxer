-- SPDX-License-Identifier: AGPL-3.0-or-later
CREATE TABLE rusty_fluxer_snowflake_allocator (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    high_water bigint NOT NULL CHECK (high_water >= 0)
);
INSERT INTO rusty_fluxer_snowflake_allocator (high_water) VALUES (0);
