-- v10.8 draft: isolated constitutional evidence roles.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_constauth_issuer_v108','palaco_constauth_consumer_v108','palaco_constauth_reader_v108','palaco_constauth_executor_v108'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',n);
  END IF;
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe constitutional authority role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_constitutional_authority FROM PUBLIC,palaco_constauth_issuer_v108,palaco_constauth_consumer_v108,palaco_constauth_reader_v108,palaco_constauth_executor_v108;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_constitutional_authority FROM PUBLIC,palaco_constauth_issuer_v108,palaco_constauth_consumer_v108,palaco_constauth_reader_v108,palaco_constauth_executor_v108;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_constitutional_authority FROM PUBLIC,palaco_constauth_issuer_v108,palaco_constauth_consumer_v108,palaco_constauth_reader_v108,palaco_constauth_executor_v108;
GRANT USAGE ON SCHEMA palaco_constitutional_authority TO palaco_constauth_issuer_v108,palaco_constauth_consumer_v108,palaco_constauth_reader_v108,palaco_constauth_executor_v108;
GRANT SELECT ON palaco_constitutional_authority.issued,palaco_constitutional_authority.evidence TO palaco_constauth_reader_v108,palaco_constauth_executor_v108;
GRANT INSERT ON palaco_constitutional_authority.issued,palaco_constitutional_authority.evidence TO palaco_constauth_executor_v108;
ALTER FUNCTION palaco_constitutional_authority.issue(text,text,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION palaco_constitutional_authority.consume(text,text,jsonb) SECURITY DEFINER;
GRANT CREATE ON SCHEMA palaco_constitutional_authority TO palaco_constauth_executor_v108;
ALTER FUNCTION palaco_constitutional_authority.issue(text,text,text,bigint,text) OWNER TO palaco_constauth_executor_v108;
ALTER FUNCTION palaco_constitutional_authority.consume(text,text,jsonb) OWNER TO palaco_constauth_executor_v108;
REVOKE CREATE ON SCHEMA palaco_constitutional_authority FROM palaco_constauth_executor_v108;
GRANT EXECUTE ON FUNCTION palaco_constitutional_authority.issue(text,text,text,bigint,text) TO palaco_constauth_issuer_v108;
GRANT EXECUTE ON FUNCTION palaco_constitutional_authority.consume(text,text,jsonb) TO palaco_constauth_consumer_v108;
COMMIT;
-- Trusted application verifies signatures; SQL alone does not establish cryptographic trust.
