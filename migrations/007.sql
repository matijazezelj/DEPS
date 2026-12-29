CREATE TABLE import_gaps(
 document bigint REFERENCES documents,ref text,reason text,amount int NOT NULL,
 PRIMARY KEY(document,ref,reason));
CREATE VIEW gap_details AS
 SELECT d.project,d.release,d.revision,g.document,o.name,o.ref,g.reason,g.amount
 FROM import_gaps g JOIN documents d ON d.id=g.document
 LEFT JOIN occurrences o ON o.document=g.document AND o.ref=g.ref;

CREATE TABLE release_catalogue(identity text PRIMARY KEY, version text NOT NULL, as_of timestamptz NOT NULL);

-- Compare stable, three-part releases only. Build metadata has no precedence.
CREATE FUNCTION stable_version(eco text,v text) RETURNS numeric[] LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN eco IN ('golang','npm')
  AND v ~ '^v?(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)(?:[+][0-9A-Za-z-]+(?:[.][0-9A-Za-z-]+)*)?$'
  THEN string_to_array(ltrim(split_part(v,'+',1),'v'),'.')::numeric[]
 END
$$;

CREATE VIEW dependency_freshness AS
WITH current_packages AS (
 SELECT i.project,i.document,i.identity,i.ecosystem,i.version,min(i.name) AS name,
        bool_or(d.policy='unknown') AS unknown_licence
 FROM inventory i JOIN declarations d USING(document,ref)
 WHERE i.document IN (SELECT max(id) FROM documents GROUP BY project)
 GROUP BY i.project,i.document,i.identity,i.ecosystem,i.version
), spread AS (
 SELECT identity,count(DISTINCT version) AS versions,count(DISTINCT project) AS projects
 FROM current_packages WHERE version<>'' GROUP BY identity
 HAVING count(DISTINCT version)>1 AND count(DISTINCT project)>1
), per_document AS (
 SELECT DISTINCT ON (v.identity,o.document) v.identity,o.document,v.version,
        stable_version(i.ecosystem,v.version) AS precedence
 FROM occurrences o JOIN versions v ON v.id=o.version_id JOIN identities i USING(identity)
 WHERE i.ecosystem IN ('npm','golang')
 AND v.identity IN (SELECT identity FROM versions GROUP BY identity HAVING count(*)>1)
 ORDER BY v.identity,o.document,precedence DESC NULLS LAST,v.version
), highest AS (
 -- Keep the runner-up so a package never cites its own SBOM as evidence.
 SELECT DISTINCT ON (identity) identity,document,version,
        lead(version) OVER (PARTITION BY identity ORDER BY precedence DESC,document DESC) AS runner_up
 FROM per_document WHERE precedence IS NOT NULL
 ORDER BY identity,precedence DESC,document DESC
), packages AS (
 SELECT p.*,CASE WHEN h.document=p.document THEN h.runner_up ELSE h.version END AS observed
 FROM current_packages p LEFT JOIN highest h USING(identity)
)
SELECT p.project,p.document,p.name,p.identity,p.version,
 CASE WHEN p.version='' THEN 'Missing version'
      WHEN stable_version(p.ecosystem,p.version) IS NULL THEN 'Unsupported'
      WHEN c.identity IS NULL THEN 'Unknown'
      WHEN stable_version(p.ecosystem,c.version)>stable_version(p.ecosystem,p.version) THEN c.version
      ELSE 'No newer listed' END AS catalogue,
 c.as_of,CASE WHEN p.observed IS NOT NULL AND
                   stable_version(p.ecosystem,p.observed)>stable_version(p.ecosystem,p.version)
              THEN p.observed END AS newer_observed,
 s.versions,s.projects,p.unknown_licence
FROM packages p LEFT JOIN release_catalogue c USING(identity)
 LEFT JOIN spread s USING(identity);
GRANT SELECT ON dependency_freshness,gap_details TO deps_report;
