-- Smoke test for supabase/bootstrap.sql applied (twice) to a fresh database. The full checks are in hardening.test.sql.
\set ON_ERROR_STOP on
insert into auth.users (id) values ('00000000-0000-0000-0000-0000000000aa');
begin;
set local role authenticated;
set local "request.jwt.claim.sub" = '00000000-0000-0000-0000-0000000000aa';
do $$
declare r jsonb; r2 jsonb; big text := '{"format":"luciverse.pevv","v":1,"id":"aabbccddeeff00112233aabb","rev":1,"pad":"' || repeat('x', 300000) || '"}';
begin
  r := public.pevv_put('/vault/pevv.vault.json', big, 0);
  assert (r->>'ok')::boolean, 'first pevv_put failed: ' || r::text;
  r2 := public.pevv_put('/vault/pevv.vault.json', big, 0);
  assert not (r2->>'ok')::boolean and r2->>'error' = 'conflict', 'a stale write must conflict';
  assert (select count(*) from public.pevv_blobs) = 1, 'own row not visible';
  raise notice 'ok: bootstrap database accepts a put, refuses a stale one, has no size cap';
end $$;
commit;
