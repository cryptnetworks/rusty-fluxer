-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE rusty_fluxer_message_attachments
    ADD COLUMN content_type TEXT NOT NULL DEFAULT 'text/plain',
    ADD COLUMN width INTEGER,
    ADD COLUMN height INTEGER,
    ADD CONSTRAINT rusty_fluxer_attachment_geometry CHECK (
        (content_type = 'text/plain' AND width IS NULL AND height IS NULL)
        OR (
            content_type IN ('image/png', 'image/jpeg')
            AND width IS NOT NULL AND height IS NOT NULL
            AND width BETWEEN 1 AND 2048 AND height BETWEEN 1 AND 2048
            AND width::BIGINT * height <= 2097152
        )
    );
