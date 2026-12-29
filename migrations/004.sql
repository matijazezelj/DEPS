CREATE VIEW completeness AS
SELECT p.project,max(imported) last_import,max(coalesce(generated,imported)) document_time,
 count(id) snapshots,count(id) FILTER (WHERE gaps>0 OR relationships=0) incomplete
 FROM projects p LEFT JOIN documents d USING(project) GROUP BY p.project;
GRANT SELECT ON completeness TO deps_report;
