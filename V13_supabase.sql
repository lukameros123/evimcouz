-- CoD Normandie V10 - SQL FIX 2 (safe DELETE). Run the entire file in Supabase SQL Editor.
-- No Supabase Auth required. Each client uses a private random 256-bit session secret.
-- Dedicated tables/functions; no changes to other applications' tables.
begin;
create table if not exists public.cod_v10_room (
  id integer primary key check (id=1), host uuid, bots jsonb not null default '[]',
  scores integer[] not null default array[0,0], touched timestamptz not null default now()
);
insert into public.cod_v10_room(id) values(1) on conflict do nothing;
create table if not exists public.cod_v10_players (
  id uuid primary key, nick text not null, team integer not null check(team in (0,1)),
  x double precision not null, y double precision not null, z double precision not null default 0,
  yaw double precision not null default 0, pitch double precision not null default 0,
  moving double precision not null default 0, firing bigint not null default 0,
  hp integer not null default 100, kills integer not null default 0, deaths integer not null default 0,
  life integer not null default 1, dead_until timestamptz,
  shield_until timestamptz not null default now()+interval '2 seconds',
  seen timestamptz not null default now(), last_seq bigint not null default 0,
  last_fire timestamptz not null default '-infinity'
);
create table if not exists public.cod_v10_bot_hits (
  id bigint generated always as identity primary key,
  attacker uuid not null, team integer not null, bot text not null, life integer not null,
  damage integer not null, created timestamptz not null default now()
);
alter table public.cod_v10_players add column if not exists hits_confirmed bigint not null default 0;
alter table public.cod_v10_room enable row level security;
alter table public.cod_v10_players enable row level security;
alter table public.cod_v10_bot_hits enable row level security;
revoke all on public.cod_v10_room,public.cod_v10_players,public.cod_v10_bot_hits from anon, authenticated;
-- Only this RPC exposes the game state. Enemy names are redacted on the server.
create or replace function public.cod_v10_tick(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  me uuid; session_secret text; tm timestamptz := clock_timestamp();
  r public.cod_v10_room%rowtype; a public.cod_v10_players%rowtype; victim public.cod_v10_players%rowtype;
  ev jsonb; k text; seq bigint; amt integer; tid uuid; bt integer; was_host boolean; px double precision; py double precision;
  all_players jsonb; my_state jsonb; hits jsonb; bstate jsonb; lastseq bigint;
  fire_interval interval;
begin
  if p is null or octet_length(p::text)>100000 then raise exception 'Invalid packet'; end if;
  session_secret := p->>'session';
  if session_secret is null or session_secret !~ '^[0-9a-f]{64}$' then raise exception 'Invalid session'; end if;
  -- The public player ID is derived from the secret, never accepted from the client.
  me := substr(encode(sha256(convert_to(session_secret,'UTF8')),'hex'),1,32)::uuid;
  select * into r from public.cod_v10_room where id=1 for update;
  -- Reset an abandoned match. All active players use the same fixed map seed.
  if not exists(select 1 from public.cod_v10_players where seen>tm-interval '12 seconds') then
    -- Only reset stale players after verifying there are no active players.
    delete from public.cod_v10_players where seen <= tm - interval '12 seconds';
    -- Clear pending hits belonging to the abandoned match.
    delete from public.cod_v10_bot_hits where id is not null;
    update public.cod_v10_room set host=null,bots='[]',scores=array[0,0] where id=1 returning * into r;
  end if;
  delete from public.cod_v10_players where seen < tm - interval '30 minutes';
  select * into a from public.cod_v10_players where id=me;
  px:=greatest(-5980,least(5980,coalesce((p->>'x')::double precision,0)));
  py:=greatest(-5980,least(5980,coalesce((p->>'y')::double precision,0)));
  if not found then
    if length(trim(coalesce(p->>'nick',''))) not between 1 and 20 or coalesce((p->>'team')::integer,-1) not in (0,1) then raise exception 'Invalid nickname or team'; end if;
    if (select count(*) from public.cod_v10_players where seen>tm-interval '8 seconds')>=40 then raise exception 'Server is full'; end if;
    insert into public.cod_v10_players(id,nick,team,x,y,seen) values(me,trim(p->>'nick'),(p->>'team')::integer,px,py,tm) returning * into a;
  end if;
  was_host:=coalesce(r.host=me,false);
  if r.host is null or not exists(select 1 from public.cod_v10_players where id=r.host and seen>tm-interval '5 seconds') then
    r.host:=me;
    update public.cod_v10_room set host=me where id=1;
  end if;
  -- Respawn is decided by server time, not by the target client.
  if a.hp=0 and a.dead_until<=tm then
    update public.cod_v10_players set hp=100,life=life+1,dead_until=null,shield_until=tm+interval '2 seconds',seen=tm where id=me returning * into a;
  end if;
  update public.cod_v10_players set seen=tm,
    x=case when hp>0 then px else x end, y=case when hp>0 then py else y end,
    z=greatest(0,least(110,coalesce((p->>'z')::double precision,0))),
    yaw=coalesce((p->>'yaw')::double precision,0),pitch=greatest(-1.42,least(1.42,coalesce((p->>'pitch')::double precision,0))),
    moving=greatest(0,least(1,coalesce((p->>'moving')::double precision,0))),firing=greatest(firing,coalesce((p->>'firing')::bigint,0))
    where id=me returning * into a;
  -- Host updates the shared bot simulation. On takeover it first receives the last snapshot.
  if was_host and r.host=me and jsonb_typeof(p->'bots')='array' and jsonb_array_length(p->'bots')=40 then
    r.bots:=p->'bots';
    if jsonb_typeof(p->'acks')='array' then
      delete from public.cod_v10_bot_hits where id in (select value::text::bigint from jsonb_array_elements(p->'acks'));
    end if;
  end if;
  lastseq:=a.last_seq;
  for ev in select value from jsonb_array_elements(coalesce(p->'events','[]'::jsonb)) limit 120 loop
    seq:=(ev->>'seq')::bigint;
    if seq<=lastseq then continue; end if;
    lastseq:=seq; k:=ev->>'type';
    if k in ('pvp','hitbot') then
      if a.hp<=0 or coalesce((ev->>'life')::integer,-1)<>a.life then continue; end if;
      -- Basic fire-rate gate, with a small allowance for network batching.
      if a.team=1 then
        fire_interval := interval '0.105 seconds';
      else
        fire_interval := interval '1.20 seconds';
      end if;
      if (a.last_fire > tm - interval '5 seconds')
         and (a.last_fire + fire_interval > tm + interval '0.45 seconds') then
        continue;
      end if;
      a.last_fire := greatest(a.last_fire + fire_interval, tm - interval '0.15 seconds');
      if a.team=1 then
        amt := 45;
        if coalesce((ev->>'head')::boolean,false) then amt := 90; end if;
      else
        amt := 75;
        if coalesce((ev->>'head')::boolean,false) then amt := 100; end if;
      end if;
      if k='hitbot' then
        if (ev->>'bot') !~ '^[01]:([0-9]|1[0-9])$' then continue; end if;
        bt:=split_part(ev->>'bot',':',1)::integer;
        if bt=a.team then continue; end if;
        select value into bstate from jsonb_array_elements(r.bots) where value->>'key'=ev->>'bot' limit 1;
        if bstate is null or (bstate->>'hp')::integer<=0 or (bstate->>'life')::integer<>(ev->>'targetLife')::integer or coalesce((bstate->>'shield')::double precision,0)>0 then continue; end if;
        if (a.x-(bstate->>'x')::double precision)^2+(a.y-(bstate->>'y')::double precision)^2>4000^2 then continue; end if;
        insert into public.cod_v10_bot_hits(attacker,team,bot,life,damage) values(me,a.team,ev->>'bot',(ev->>'targetLife')::integer,amt);
        continue;
      end if;
      tid:=(ev->>'target')::uuid;
      select * into victim from public.cod_v10_players where id=tid;
      if not found or victim.team=a.team or victim.seen<tm-interval '8 seconds' or victim.hp<=0 or victim.life<>(ev->>'targetLife')::integer or victim.shield_until>tm then continue; end if;
      if (a.x-victim.x)^2+(a.y-victim.y)^2>4000^2 then continue; end if;
      bt:=a.team;
    elsif k='botplayer' and was_host and r.host=me then
      tid:=(ev->>'target')::uuid; bt:=(ev->>'team')::integer;
      select * into victim from public.cod_v10_players where id=tid;
      if not found or bt not in (0,1) or victim.team=bt or victim.hp<=0 or victim.life<>(ev->>'targetLife')::integer or victim.shield_until>tm then continue; end if;
      amt:=greatest(1,least(20,(ev->>'damage')::integer));
    elsif k='botkill' and was_host and r.host=me then
      bt:=(ev->>'team')::integer;
      if bt not in (0,1) then continue; end if;
      r.scores[bt+1]:=r.scores[bt+1]+1;
      if ev->>'attacker' is not null then
        update public.cod_v10_players set kills=kills+1 where id=(ev->>'attacker')::uuid and team=bt;
      end if;
      continue;
    else continue;
    end if;
    update public.cod_v10_players set hp=greatest(0,hp-amt),
      deaths=deaths+case when hp<=amt then 1 else 0 end,
      dead_until=case when hp<=amt then tm+interval '10 seconds' else dead_until end where id=tid returning * into victim;
    if k='pvp' then update public.cod_v10_players set hits_confirmed=hits_confirmed+1 where id=me; end if;
    if victim.hp=0 then
      r.scores[bt+1]:=r.scores[bt+1]+1;
      if k='pvp' then update public.cod_v10_players set kills=kills+1 where id=me; end if;
    end if;
  end loop;
  update public.cod_v10_players set last_seq=lastseq,last_fire=a.last_fire where id=me returning * into a;
  update public.cod_v10_room set bots=r.bots,scores=r.scores,touched=tm where id=1;
  delete from public.cod_v10_bot_hits where created<tm-interval '15 seconds';
  select coalesce(jsonb_agg(jsonb_build_object('id',v.id,'nick',case when v.team=a.team then v.nick else null end,'team',v.team,'x',v.x,'y',v.y,'z',v.z,'yaw',v.yaw,'pitch',v.pitch,'moving',v.moving,'firing',v.firing,'hp',v.hp,'kills',v.kills,'deaths',v.deaths,'life',v.life,'shield',greatest(0,extract(epoch from v.shield_until-tm)))),'[]') into all_players from public.cod_v10_players v where v.seen>tm-interval '8 seconds';
  my_state:=jsonb_build_object('hp',a.hp,'life',a.life,'kills',a.kills,'deaths',a.deaths,'last_seq',a.last_seq,'hits_confirmed',a.hits_confirmed,'shield',greatest(0,extract(epoch from a.shield_until-tm)),'respawn',greatest(0,coalesce(extract(epoch from a.dead_until-tm),0)));
  if r.host=me then select coalesce(jsonb_agg(to_jsonb(h) order by h.id),'[]') into hits from public.cod_v10_bot_hits h; else hits:='[]'; end if;
  return jsonb_build_object('id',me,'host',r.host=me,'me',my_state,'players',all_players,'bots',case when was_host and r.host=me then '[]'::jsonb else r.bots end,'hits',hits,'scores',r.scores);
end;
$$;
revoke all on function public.cod_v10_tick(jsonb) from public,anon;
grant execute on function public.cod_v10_tick(jsonb) to anon, authenticated;
notify pgrst, 'reload schema';
commit;
