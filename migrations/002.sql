CREATE TABLE declarations(document bigint,ref text,reason text,expression text,policy text,FOREIGN KEY(document,ref) REFERENCES occurrences);
CREATE INDEX declarations_doc ON declarations(document,ref);
CREATE VIEW licenses AS SELECT project,release,document,ref,name,version,reason,expression,policy FROM inventory JOIN declarations USING(document,ref);
CREATE VIEW component_history AS
 SELECT identity,version,min(imported) first_observed,max(imported) last_observed,
 (array_agg(project||'/'||release ORDER BY document))[1] first_release,
 (array_agg(project||'/'||release ORDER BY document DESC))[1] last_release,
 count(distinct project) projects,count(distinct (project,release)) releases
 FROM inventory GROUP BY identity,version;
CREATE TABLE changes(previous bigint REFERENCES documents, document bigint REFERENCES documents, identity text, change text, before_value text, after_value text);
CREATE INDEX changes_document ON changes(document);
CREATE VIEW change_log AS SELECT a.project,a.release AS from_release,b.release,a.revision AS from_revision,b.revision,c.* FROM changes c JOIN documents a ON a.id=c.previous JOIN documents b ON b.id=c.document;
CREATE FUNCTION dependency_path(doc bigint,node text) RETURNS text[] LANGUAGE sql STABLE AS $$
 WITH RECURSIVE chain AS (
 SELECT ref,parent,depth FROM occurrences WHERE document=doc AND ref=node AND depth IS NOT NULL
 UNION ALL SELECT o.ref,o.parent,o.depth FROM chain c JOIN occurrences o ON o.document=doc AND o.ref=c.parent WHERE o.depth<c.depth)
 SELECT array_agg(ref ORDER BY depth) FROM chain
$$;
GRANT SELECT ON licenses,component_history,change_log TO deps_report;
