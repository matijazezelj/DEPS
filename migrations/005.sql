CREATE OR REPLACE VIEW completeness AS
SELECT p.project,max(imported) last_import,max(least(generated,imported)) document_time,
 count(id) snapshots,count(id) FILTER (WHERE gaps>0 OR relationships=0 OR generated>imported) incomplete,
 count(id) FILTER (WHERE generated>imported) future_dates
 FROM projects p LEFT JOIN documents d USING(project) GROUP BY p.project;

ALTER TABLE intelligence ADD kev_checked timestamptz, ADD epss_checked timestamptz,
 ADD kev_snapshot text, ADD epss_snapshot text;
-- Legacy partial rows have no reliable source timestamp for their retained values.
UPDATE intelligence SET kev_checked=checked,epss_checked=checked,kev_snapshot=snapshot,epss_snapshot=snapshot
 WHERE NOT partial;

CREATE VIEW cve_aliases AS
 SELECT vulnerability,alias AS cve FROM aliases WHERE alias ~ '^CVE-[0-9]{4}-[0-9]{4,19}$';

CREATE VIEW alias_evidence AS
 SELECT vulnerability,array_agg(cve ORDER BY cve) cves,
 (array_agg(cve ORDER BY (kev->>'listed')::boolean DESC NULLS LAST,
     (kev->>'ransomware'='Known') DESC NULLS LAST,cve))[1] kev_cve,
 (array_agg(cve ORDER BY (epss->>'score')::float DESC NULLS LAST,cve))[1] epss_cve,
 bool_or(coalesce(partial,true) OR checked<now()-interval '2 hours') stale,
 bool_and(kev->>'listed' IS NOT NULL) kev_complete
 FROM cve_aliases LEFT JOIN intelligence USING(cve) GROUP BY vulnerability;

CREATE OR REPLACE VIEW exposure AS
WITH fixes AS (
 SELECT version_id,vulnerability,string_agg(DISTINCT nullif(fix,''),', ' ORDER BY nullif(fix,'')) AS fixes,
 array_agg(advisory ORDER BY advisory) advisories,
 CASE max(CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END)
 WHEN 4 THEN 'CRITICAL' WHEN 3 THEN 'HIGH' WHEN 2 THEN 'MEDIUM' WHEN 1 THEN 'LOW' ELSE 'UNKNOWN' END severity FROM affected GROUP BY 1,2)
SELECT i.*,f.vulnerability,f.first_seen,x.fixes,x.advisories,x.severity,
 a.cves[1] cve,
 CASE WHEN (k.kev->>'listed')::boolean THEN true WHEN a.kev_complete AND NOT (a.stale OR s.stale) THEN false END kev,
 k.kev->>'date_added' date_added,k.kev->>'required_action' guidance,k.kev->>'ransomware' ransomware,
 (p.epss->>'score')::float epss,(p.epss->>'percentile')::float percentile,
 least(k.kev_checked,p.epss_checked) checked,
 CASE WHEN k.kev_snapshot=p.epss_snapshot THEN k.kev_snapshot END snapshot,
 coalesce(s.stale OR a.stale,true) intelligence_stale,
 a.cves,k.cve kev_cve,k.kev_checked,k.kev_snapshot,p.cve epss_cve,p.epss_checked,p.epss_snapshot
FROM findings f JOIN inventory i USING(document,ref) JOIN occurrences o USING(document,ref)
 JOIN fixes x ON x.version_id=o.version_id AND x.vulnerability=f.vulnerability
 LEFT JOIN alias_evidence a ON a.vulnerability=f.vulnerability
 LEFT JOIN intelligence k ON k.cve=a.kev_cve LEFT JOIN intelligence p ON p.cve=a.epss_cve
 LEFT JOIN integration_status s ON s.source='tib';

CREATE OR REPLACE VIEW impact AS SELECT i.*,o.kind evidence,o.environment,o.source,o.host,o.image,o.platform,o.observed,
 f.vulnerability,f.cve,f.severity,f.fixes,f.kev,f.epss,f.intelligence_stale,f.cves,f.kev_cve,f.epss_cve
 FROM inventory i LEFT JOIN observations o USING(document) LEFT JOIN exposure f USING(document,ref);
UPDATE integrations SET status='ok' WHERE source='osv' AND status='unconfigured' AND last_success IS NOT NULL;
