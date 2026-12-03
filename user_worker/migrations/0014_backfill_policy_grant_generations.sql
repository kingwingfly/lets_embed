-- user_worker D1 migration 0014: One-time backfill of `policy_grant_generations`
-- from all existing historical `site_settings` revisions (including deleted slugs)
-- so runtime `/admin/api/safety` saves never scan the full `site_settings` log.
WITH extracted AS (
    SELECT
        lower(trim(json_extract(p.value, '$.id'))) AS policy_id,
        CASE
            WHEN json_type(p.value, '$.grant_generation') = 'integer'
                 AND json_extract(p.value, '$.grant_generation') > 0
                THEN CAST(json_extract(p.value, '$.grant_generation') AS TEXT)
            WHEN json_type(p.value, '$.grant_generation') = 'text'
                 AND length(trim(json_extract(p.value, '$.grant_generation'))) > 0
                 AND trim(json_extract(p.value, '$.grant_generation')) GLOB '[1-9]*'
                 AND trim(json_extract(p.value, '$.grant_generation')) NOT GLOB '*[^0-9]*'
                THEN trim(json_extract(p.value, '$.grant_generation'))
            ELSE '1'
        END AS gen_text
    FROM site_settings s
    JOIN json_each(
        CASE
            WHEN json_valid(s.document) = 1
                 AND json_type(s.document, '$.policies') = 'array'
                THEN s.document
            ELSE '{"policies":[]}'
        END,
        '$.policies'
    ) AS p
    WHERE json_valid(s.document) = 1
      AND json_type(s.document, '$.policies') = 'array'
      AND json_type(p.value) = 'object'
      AND json_type(p.value, '$.id') = 'text'
      AND length(trim(json_extract(p.value, '$.id'))) > 0
),
ranked AS (
    SELECT
        policy_id,
        gen_text,
        ROW_NUMBER() OVER (
            PARTITION BY policy_id
            ORDER BY length(gen_text) DESC, gen_text DESC
        ) AS rn
    FROM extracted
)
INSERT INTO policy_grant_generations (policy_id, max_generation, updated_at)
SELECT policy_id, gen_text, unixepoch()
FROM ranked
WHERE rn = 1
ON CONFLICT(policy_id) DO UPDATE SET
    max_generation = CASE
        WHEN length(excluded.max_generation) > length(policy_grant_generations.max_generation)
          OR (length(excluded.max_generation) = length(policy_grant_generations.max_generation)
              AND excluded.max_generation > policy_grant_generations.max_generation)
        THEN excluded.max_generation
        ELSE policy_grant_generations.max_generation
    END,
    updated_at = unixepoch();
