-- Choir Room: run this once in Supabase > SQL Editor. Safe to run again.

create table if not exists settings(
  id int primary key check (id = 1),
  join_code text not null,
  director_code text not null
);
insert into settings values (1,
  substr(replace(gen_random_uuid()::text,'-',''),1,8),
  substr(replace(gen_random_uuid()::text,'-',''),1,12))
on conflict (id) do nothing;

create table if not exists profiles(
  id uuid primary key references auth.users on delete cascade,
  full_name text not null check (char_length(full_name) between 1 and 80),
  part text not null default '?' check (part in ('S','A','T','B','?')),
  role text not null default 'member' check (role in ('member','leader','director')),
  created_at timestamptz not null default now()
);
create table if not exists songs(
  id uuid primary key default gen_random_uuid(),
  title text not null, composer text, notes text, video_url text, sheet_path text,
  due_date date, created_at timestamptz not null default now()
);
create table if not exists tracks(
  id uuid primary key default gen_random_uuid(),
  song_id uuid not null references songs on delete cascade,
  part text not null check (part in ('S','A','T','B','Full','Backing')),
  label text, path text not null, offset_ms int not null default 0,
  created_at timestamptz not null default now()
);
create table if not exists takes(
  id uuid primary key default gen_random_uuid(),
  song_id uuid not null references songs on delete cascade,
  user_id uuid not null default auth.uid() references profiles on delete cascade,
  path text not null, note text, feedback text,
  rating int check (rating between 1 and 5),
  created_at timestamptz not null default now()
);
create table if not exists events(
  id uuid primary key default gen_random_uuid(),
  title text not null, starts_at timestamptz not null, place text, link text,
  kind text not null default 'rehearsal' check (kind in ('rehearsal','online','performance')),
  notes text
);
create table if not exists rsvps(
  event_id uuid references events on delete cascade,
  user_id uuid default auth.uid() references profiles on delete cascade,
  answer text not null check (answer in ('yes','no','maybe')),
  primary key (event_id, user_id)
);
create table if not exists attendance(
  event_id uuid references events on delete cascade,
  user_id uuid references profiles on delete cascade,
  primary key (event_id, user_id)
);
create table if not exists messages(
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references profiles on delete cascade,
  body text not null check (char_length(body) between 1 and 1000),
  pinned boolean not null default false,
  created_at timestamptz not null default now()
);
create table if not exists practice(
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references profiles on delete cascade,
  song_id uuid references songs on delete cascade,
  seconds int not null check (seconds between 1 and 7200),
  created_at timestamptz not null default now()
);

create or replace function is_member() returns boolean language sql stable security definer set search_path = public as
$$ select exists(select 1 from profiles where id = auth.uid()) $$;
create or replace function is_leader() returns boolean language sql stable security definer set search_path = public as
$$ select exists(select 1 from profiles where id = auth.uid() and role in ('leader','director')) $$;
create or replace function is_director() returns boolean language sql stable security definer set search_path = public as
$$ select exists(select 1 from profiles where id = auth.uid() and role = 'director') $$;

create or replace function join_choir(code text, name text, voice text) returns void
language plpgsql security definer set search_path = public as $$
declare s settings; r text;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  select * into s from settings where id = 1;
  if lower(trim(code)) = lower(s.director_code) then r := 'director';
  elsif lower(trim(code)) = lower(s.join_code) then r := 'member';
  else raise exception 'That choir code is not correct'; end if;
  insert into profiles(id, full_name, part, role) values (auth.uid(), trim(name), voice, r)
  on conflict (id) do update set role = case when excluded.role = 'director' then 'director' else profiles.role end;
end $$;

create or replace function get_join_code() returns text language sql stable security definer set search_path = public as
$$ select join_code from settings where is_leader() $$;
create or replace function set_join_code(code text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_director() then raise exception 'Director only'; end if;
  if char_length(trim(code)) < 6 then raise exception 'Use at least 6 characters'; end if;
  update settings set join_code = trim(code) where id = 1;
end $$;
create or replace function set_role(member uuid, new_role text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_director() or member = auth.uid() then raise exception 'Not allowed'; end if;
  update profiles set role = new_role where id = member;
end $$;

-- Access rules
do $$ declare t text; p record; begin
  foreach t in array array['settings','profiles','songs','tracks','takes','events','rsvps','attendance','messages','practice'] loop
    execute format('alter table %I enable row level security', t);
    for p in select policyname from pg_policies where schemaname='public' and tablename=t loop
      execute format('drop policy %I on %I', p.policyname, t);
    end loop;
  end loop;
end $$;

grant select, insert, update, delete on profiles, songs, tracks, takes, events, rsvps, attendance, messages, practice to authenticated;
revoke all on settings from anon, authenticated;
revoke update on profiles from anon, authenticated;
grant update (full_name, part) on profiles to authenticated;

create policy r on profiles for select to authenticated using (is_member());
create policy u on profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy d on profiles for delete to authenticated using (is_director() and id <> auth.uid());

create policy r on songs for select to authenticated using (is_member());
create policy w on songs for all to authenticated using (is_leader()) with check (is_leader());
create policy r on tracks for select to authenticated using (is_member());
create policy w on tracks for all to authenticated using (is_leader()) with check (is_leader());
create policy r on events for select to authenticated using (is_member());
create policy w on events for all to authenticated using (is_leader()) with check (is_leader());

create policy r on takes for select to authenticated using (is_member() and (user_id = auth.uid() or is_leader()));
create policy i on takes for insert to authenticated with check (is_member() and user_id = auth.uid() and feedback is null and rating is null);
create policy u on takes for update to authenticated using (is_leader()) with check (is_leader());
create policy d on takes for delete to authenticated using (user_id = auth.uid() or is_leader());

create policy r on rsvps for select to authenticated using (is_member());
create policy w on rsvps for all to authenticated using (is_member() and user_id = auth.uid()) with check (is_member() and user_id = auth.uid());
create policy r on attendance for select to authenticated using (is_member() and (user_id = auth.uid() or is_leader()));
create policy w on attendance for all to authenticated using (is_leader()) with check (is_leader());

create policy r on messages for select to authenticated using (is_member());
create policy i on messages for insert to authenticated with check (is_member() and user_id = auth.uid() and (not pinned or is_leader()));
create policy d on messages for delete to authenticated using (user_id = auth.uid() or is_leader());

create policy r on practice for select to authenticated using (is_member() and (user_id = auth.uid() or is_leader()));
create policy i on practice for insert to authenticated with check (is_member() and user_id = auth.uid());

-- Private file storage
insert into storage.buckets(id, name, public) values ('library','library',false), ('takes','takes',false)
on conflict (id) do nothing;

drop policy if exists lib_read on storage.objects;
drop policy if exists lib_write on storage.objects;
drop policy if exists take_read on storage.objects;
drop policy if exists take_add on storage.objects;
drop policy if exists take_del on storage.objects;
create policy lib_read on storage.objects for select to authenticated using (bucket_id = 'library' and public.is_member());
create policy lib_write on storage.objects for all to authenticated
  using (bucket_id = 'library' and public.is_leader()) with check (bucket_id = 'library' and public.is_leader());
create policy take_read on storage.objects for select to authenticated using
  (bucket_id = 'takes' and public.is_member() and (public.is_leader() or (storage.foldername(name))[1] = auth.uid()::text));
create policy take_add on storage.objects for insert to authenticated with check
  (bucket_id = 'takes' and public.is_member() and (storage.foldername(name))[1] = auth.uid()::text);
create policy take_del on storage.objects for delete to authenticated using
  (bucket_id = 'takes' and (public.is_leader() or (storage.foldername(name))[1] = auth.uid()::text));

-- COPY THESE TWO CODES. Keep the director code to yourself.
select join_code as "CHOIR CODE (give to members)", director_code as "DIRECTOR CODE (only you)" from settings;
