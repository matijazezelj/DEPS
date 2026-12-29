CREATE TABLE projects(project text PRIMARY KEY, group_name text, created_at timestamptz DEFAULT now());
CREATE TABLE releases(project text REFERENCES projects, release text, created_at timestamptz DEFAULT now(), PRIMARY KEY(project,release));
CREATE TABLE documents(
 id bigserial PRIMARY KEY, project text, release text, revision int NOT NULL,
 sha256 text NOT NULL, format text NOT NULL, serial text, identifier text, generated timestamptz, tools jsonb,
 imported timestamptz DEFAULT now(), components int, relationships int, gaps int, raw bytea NOT NULL,
 FOREIGN KEY(project,release) REFERENCES releases,
 UNIQUE(project,release,sha256), UNIQUE(project,release,revision));
CREATE TABLE jobs(id bigserial PRIMARY KEY, actor text, project text, release text, state text, started timestamptz DEFAULT now(), finished timestamptz, document bigint REFERENCES documents);
CREATE TABLE audit(id bigserial PRIMARY KEY, actor text, action text, recorded timestamptz DEFAULT now(), job bigint REFERENCES jobs);
CREATE TABLE environments(environment text PRIMARY KEY);
CREATE TABLE observations(document bigint REFERENCES documents, source text, environment text REFERENCES environments, host text, image text, platform text, observed timestamptz, kind text, PRIMARY KEY(document,source,environment,host,image,observed));
CREATE TABLE identities(identity text PRIMARY KEY, ecosystem text);
CREATE TABLE versions(id bigserial PRIMARY KEY, identity text REFERENCES identities, version text, UNIQUE(identity,version));
CREATE TABLE occurrences(document bigint REFERENCES documents, ref text, version_id bigint REFERENCES versions, name text, purl text, supplier text, publisher text, cpe text, kind text, scope text, source text, hashes jsonb, external_refs jsonb, depth int, parent text, PRIMARY KEY(document,ref));
CREATE INDEX occurrence_version ON occurrences(version_id);
CREATE INDEX occurrence_name ON occurrences(name);
CREATE TABLE edges(document bigint, parent text, child text, PRIMARY KEY(document,parent,child), FOREIGN KEY(document,parent) REFERENCES occurrences, FOREIGN KEY(document,child) REFERENCES occurrences);
CREATE INDEX reverse_edges ON edges(document,child);
CREATE VIEW snapshots AS SELECT id,project,release,revision,revision>1 AS discrepancy,sha256,format,serial,identifier,generated,imported,components,relationships,gaps FROM documents;
CREATE VIEW inventory AS
 SELECT d.project,d.release,d.revision,d.imported,o.document,o.ref,o.name,v.identity,v.version,i.ecosystem,o.purl,o.supplier,o.publisher,o.cpe,o.kind,o.scope,o.depth,o.parent,
 CASE WHEN depth=0 THEN 'root' WHEN depth=1 THEN 'direct' WHEN depth>1 THEN 'transitive' ELSE 'unknown' END AS dependency
 FROM occurrences o JOIN versions v ON v.id=o.version_id JOIN identities i USING(identity) JOIN documents d ON d.id=o.document;
GRANT SELECT ON snapshots,inventory,edges,observations,projects,releases TO deps_report;
