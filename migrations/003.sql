CREATE TABLE advisories(id text PRIMARY KEY,modified timestamptz NOT NULL,withdrawn timestamptz,body jsonb,received timestamptz DEFAULT now());
CREATE TABLE aliases(alias text PRIMARY KEY, vulnerability text);
CREATE INDEX aliases_canonical ON aliases(vulnerability);
CREATE TABLE affected(version_id bigint REFERENCES versions, vulnerability text, advisory text REFERENCES advisories, fix text, severity text, PRIMARY KEY(version_id,vulnerability,advisory));
CREATE TABLE findings(document bigint,ref text,vulnerability text,first_seen timestamptz DEFAULT now(),PRIMARY KEY(document,ref,vulnerability),FOREIGN KEY(document,ref) REFERENCES occurrences);
CREATE TABLE finding_history(document bigint,ref text,vulnerability text,event text,recorded timestamptz DEFAULT now());
CREATE TABLE integrations(source text PRIMARY KEY,status text,attempted timestamptz,last_success timestamptz,metadata jsonb,failures bigint DEFAULT 0);
CREATE TABLE intelligence(cve text PRIMARY KEY,kev jsonb,epss jsonb,checked timestamptz,snapshot text,partial boolean);
CREATE VIEW integration_status AS SELECT source,status,attempted,last_success,failures,metadata,
 status<>'ok' OR last_success IS NULL OR last_success<now()-CASE source WHEN 'tib' THEN interval '2 hours' ELSE interval '1 day' END AS stale FROM integrations;
CREATE VIEW exposure AS
WITH fixes AS (
 SELECT version_id,vulnerability,string_agg(DISTINCT nullif(fix,''),', ' ORDER BY nullif(fix,'')) AS fixes,
 array_agg(advisory ORDER BY advisory) advisories,
 CASE max(CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END)
 WHEN 4 THEN 'CRITICAL' WHEN 3 THEN 'HIGH' WHEN 2 THEN 'MEDIUM' WHEN 1 THEN 'LOW' ELSE 'UNKNOWN' END severity FROM affected GROUP BY 1,2)
SELECT i.*,f.vulnerability,f.first_seen,x.fixes,x.advisories,x.severity,
 CASE WHEN f.vulnerability LIKE 'CVE-%' THEN f.vulnerability END cve,
 (t.kev->>'listed')::boolean kev,t.kev->>'date_added' date_added,t.kev->>'required_action' guidance,t.kev->>'ransomware' ransomware,
 (t.epss->>'score')::float epss,(t.epss->>'percentile')::float percentile,t.checked,t.snapshot,
 coalesce(s.stale OR t.partial OR t.checked<now()-interval '2 hours',true) intelligence_stale
FROM findings f JOIN inventory i USING(document,ref) JOIN occurrences o USING(document,ref)
 JOIN fixes x ON x.version_id=o.version_id AND x.vulnerability=f.vulnerability
 LEFT JOIN intelligence t ON t.cve=f.vulnerability LEFT JOIN integration_status s ON s.source='tib';
CREATE VIEW impact AS SELECT i.*,o.kind evidence,o.environment,o.source,o.host,o.image,o.platform,o.observed,
 f.vulnerability,f.cve,f.severity,f.fixes,f.kev,f.epss,f.intelligence_stale
 FROM inventory i LEFT JOIN observations o USING(document) LEFT JOIN exposure f USING(document,ref);
CREATE VIEW exposure_changes AS
 WITH pairs AS (SELECT project,release,id,lag(id) OVER (PARTITION BY project ORDER BY id) previous FROM documents)
 SELECT DISTINCT p.project,p.release,p.id,f.vulnerability,i.identity,'newly_vulnerable' AS change FROM pairs p JOIN findings f ON f.document=p.id JOIN inventory i USING(document,ref)
 WHERE p.previous IS NOT NULL AND NOT EXISTS(SELECT FROM findings a JOIN inventory b USING(document,ref) WHERE a.document=p.previous AND b.identity=i.identity AND a.vulnerability=f.vulnerability)
 UNION SELECT p.project,p.release,p.id,f.vulnerability,i.identity,'vulnerable_component_removed' FROM pairs p JOIN findings f ON f.document=p.previous JOIN inventory i USING(document,ref)
 WHERE NOT EXISTS(SELECT FROM inventory b WHERE b.document=p.id AND b.identity=i.identity AND b.version=i.version);
GRANT SELECT ON exposure,impact,exposure_changes,integration_status TO deps_report;
