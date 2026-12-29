\getenv app APP_PASSWORD
\getenv reader REPORT_PASSWORD
CREATE ROLE deps LOGIN PASSWORD :'app';
CREATE ROLE deps_report LOGIN PASSWORD :'reader';
REVOKE ALL ON DATABASE deps FROM PUBLIC;
GRANT CONNECT,TEMP ON DATABASE deps TO deps;
GRANT CONNECT ON DATABASE deps TO deps_report;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA public TO deps;
GRANT USAGE ON SCHEMA public TO deps_report;
ALTER ROLE deps_report SET statement_timeout='15s';
ALTER ROLE deps_report SET default_transaction_read_only=on;
