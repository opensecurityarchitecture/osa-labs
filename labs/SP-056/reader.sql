-- An account for the backup: it reads every table and can change none.
do $$ begin
  if not exists (select from pg_roles where rolname = 'backup') then create role backup login; end if;
end $$;
grant pg_read_all_data to backup;
select pg_reload_conf();
