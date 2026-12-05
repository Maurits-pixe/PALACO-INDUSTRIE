-- v8.4 draft: dedicated non-login function owner, minimal table privileges.
-- Apply after v8.3 as trusted provisioning administrator.
BEGIN;
DO $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='palaco_succession_executor_v84') THEN
  CREATE ROLE palaco_succession_executor_v84 NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='palaco_succession_executor_v84' AND
  (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r
 ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname='palaco_succession_executor_v84')
 THEN RAISE EXCEPTION 'unsafe executor identity or membership'; END IF;
END $$;
REVOKE ALL ON SCHEMA palaco_forensic_succession FROM palaco_succession_executor_v84;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_forensic_succession FROM palaco_succession_executor_v84;
GRANT USAGE,CREATE ON SCHEMA palaco_forensic_succession TO palaco_succession_executor_v84;
GRANT SELECT,INSERT ON palaco_forensic_succession.checkpoints TO palaco_succession_executor_v84;
ALTER FUNCTION palaco_forensic_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb)
 OWNER TO palaco_succession_executor_v84;
REVOKE CREATE ON SCHEMA palaco_forensic_succession FROM palaco_succession_executor_v84;
REVOKE ALL ON FUNCTION palaco_forensic_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb)
 FROM PUBLIC,palaco_succession_reader_v83,palaco_succession_witness_v83;
GRANT EXECUTE ON FUNCTION palaco_forensic_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb)
 TO palaco_succession_writer_v83;
COMMIT;
