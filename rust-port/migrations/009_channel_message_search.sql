-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The durable wire row preserves escaped NULs. PostgreSQL JSONB cannot represent
-- them, so replace only actual JSON NUL escapes with a search word separator.
-- A literal backslash followed by "u0000" is an even escape run and stays intact.
CREATE FUNCTION rusty_fluxer_message_document(wire TEXT)
RETURNS TSVECTOR
LANGUAGE SQL IMMUTABLE STRICT PARALLEL SAFE
SET search_path TO pg_catalog
RETURN (
    SELECT to_tsvector('pg_catalog.simple'::regconfig,
        CASE WHEN payload ->> 'type' IN ('0', '19')
             THEN coalesce(payload ->> 'content', '')
             ELSE ''
        END)
    FROM (
        SELECT regexp_replace(wire, $escape$(?<!\\)((?:\\\\)*)\\u0000$escape$,
            $separator$\1 $separator$, 'g')::jsonb AS payload
    ) AS normalized
);

REVOKE EXECUTE ON FUNCTION rusty_fluxer_message_document(TEXT) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        GRANT EXECUTE ON FUNCTION rusty_fluxer_message_document(TEXT) TO rusty_app;
    END IF;
END
$$;

-- Maintaining an expression index with the primary message row makes edits and
-- deletions searchable as soon as their existing transaction commits.
CREATE INDEX rusty_fluxer_message_document_gin ON rusty_fluxer_message_rows
    USING GIN (rusty_fluxer_message_document(body));
