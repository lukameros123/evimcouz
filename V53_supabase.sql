-- CoD Normandie V52 - shared map selection and 30-second start tables and RPC. Run the entire file in Supabase SQL Editor.
-- No Supabase Auth required. Each client uses a private random 256-bit session secret.
-- Dedicated tables/functions; no changes to other applications' tables.
begin;
create table if not exists public.cod_v22_room (
  id integer primary key check (id=1), host uuid, bots jsonb not null default '[]',
  scores integer[] not null default array[0,0], touched timestamptz not null default now()
);
insert into public.cod_v22_room(id) values(1) on conflict do nothing;
create table if not exists public.cod_v22_players (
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
create table if not exists public.cod_v22_bot_hits (
  id bigint generated always as identity primary key,
  attacker uuid not null, team integer not null, bot text not null, life integer not null,
  damage integer not null, created timestamptz not null default now()
);
alter table public.cod_v22_bot_hits add column if not exists npc boolean not null default false;
alter table public.cod_v22_bot_hits add column if not exists neutral boolean not null default false;
alter table public.cod_v22_room add column if not exists intro_until bigint not null default 0;
alter table public.cod_v22_room add column if not exists map_name text not null default 'carentan';
alter table public.cod_v22_room add column if not exists map_pending_until timestamptz not null default '-infinity';
create or replace function public.cod_v43_map() returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.cod_v22_room%rowtype; tm timestamptz;
begin
  select * into r from public.cod_v22_room where id=1 for update;
  tm:=clock_timestamp();
  if not exists(select 1 from public.cod_v22_players where seen>tm-interval '12 seconds') and r.map_pending_until<=tm then
    update public.cod_v22_room set map_name=case when random()<0.5 then 'carentan' else 'normandie' end,
      map_pending_until=tm+interval '5 minutes' where id=1 returning * into r;
  end if;
  return jsonb_build_object('map_name',r.map_name);
end; $$;
revoke all on function public.cod_v43_map() from public,anon;
grant execute on function public.cod_v43_map() to anon,authenticated;
alter table public.cod_v22_players add column if not exists intro_slot integer;
alter table public.cod_v22_room add column if not exists mines jsonb not null default '[]'::jsonb;
alter table public.cod_v22_room add column if not exists airraid jsonb;
alter table public.cod_v22_room add column if not exists craters jsonb not null default '[]'::jsonb;
alter table public.cod_v22_room add column if not exists next_raid bigint not null default 0;
alter table public.cod_v22_room add column if not exists mortar_ready jsonb not null default '{}'::jsonb;
alter table public.cod_v22_room add column if not exists grenades jsonb not null default '[]'::jsonb;
alter table public.cod_v22_players add column if not exists grenades integer not null default 2;
alter table public.cod_v22_room add column if not exists vehicles jsonb not null default '{}'::jsonb;
-- Extend timers for already destroyed tanks once, preserving the original death time.
update public.cod_v22_room r set vehicles=(
  select coalesce(jsonb_object_agg(e.key,case
    when e.key in ('tiger','panzer','tiger2','tiger3') and coalesce((e.value->>'dead')::boolean,false)
      and e.value->>'respawn_until' is not null and e.value->>'destroyed_at' is null
    then e.value||jsonb_build_object('destroyed_at',(e.value->>'respawn_until')::timestamptz-interval '30 seconds',
      'respawn_until',(e.value->>'respawn_until')::timestamptz+interval '270 seconds')
    else e.value end),'{}'::jsonb) from jsonb_each(r.vehicles) e
) where r.id=1;

alter table public.cod_v22_players add column if not exists crouch double precision not null default 0;
alter table public.cod_v22_players add column if not exists vehicle text;
alter table public.cod_v22_players add column if not exists pose jsonb not null default '{}'::jsonb;
alter table public.cod_v22_players add column if not exists loadout text;
alter table public.cod_v22_players add column if not exists hits_confirmed bigint not null default 0;
alter table public.cod_v22_room enable row level security;
alter table public.cod_v22_players enable row level security;
alter table public.cod_v22_bot_hits enable row level security;
revoke all on public.cod_v22_room,public.cod_v22_players,public.cod_v22_bot_hits from anon, authenticated;
create index if not exists cod_v22_players_seen_idx on public.cod_v22_players(seen);
create index if not exists cod_v22_bot_hits_created_idx on public.cod_v22_bot_hits(created);
-- Only this RPC exposes the game state. Enemy names are redacted on the server.
alter table public.cod_v22_players add column if not exists damage_source jsonb not null default '{}'::jsonb;
create or replace function public.cod_v22_tick(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  me uuid; session_secret text; tm timestamptz := clock_timestamp();
  r public.cod_v22_room%rowtype; a public.cod_v22_players%rowtype; victim public.cod_v22_players%rowtype;
  ev jsonb; k text; seq bigint; amt integer; tid uuid; bt integer; was_host boolean; px double precision; py double precision;
  all_players jsonb; my_state jsonb; hits jsonb; bstate jsonb; lastseq bigint;
  g jsonb; mine_row jsonb; mine_x double precision; mine_y double precision; gid text; gx double precision; gy double precision; tx double precision; ty double precision; source_bot jsonb; blast_at bigint; now_ms bigint; victim_row record; bot_row jsonb; fire_interval interval; chosen_loadout text; vid text; vv jsonb; incoming jsonb; action text; elapsed double precision; nx double precision; ny double precision;
begin
  if p is null or octet_length(p::text)>450000 then raise exception 'Invalid packet'; end if;
  if coalesce(p->>'protocol','')<>'53' then raise exception 'Aktualizuj hru na V53'; end if;
  session_secret := p->>'session';
  if session_secret is null or session_secret !~ '^[0-9a-f]{64}$' then raise exception 'Invalid session'; end if;
  -- The public player ID is derived from the secret, never accepted from the client.
  me := substr(encode(sha256(convert_to(session_secret,'UTF8')),'hex'),1,32)::uuid;
  select * into r from public.cod_v22_room where id=1 for update;
  tm:=clock_timestamp();
  now_ms:=floor(extract(epoch from tm)*1000)::bigint;
  if coalesce(p->>'map','')<>r.map_name then raise exception 'Mapa bitvy se změnila. Připoj se znovu.'; end if;
  -- Reset an abandoned match. All active players use the same fixed map seed.
  if not exists(select 1 from public.cod_v22_players where seen>tm-interval '12 seconds') then
    -- Only reset stale players after verifying there are no active players.
    delete from public.cod_v22_players where seen <= tm - interval '12 seconds';
    -- Clear pending hits belonging to the abandoned match.
    delete from public.cod_v22_bot_hits where id is not null;
    update public.cod_v22_room set host=null,bots='[]',vehicles='{}',grenades='[]',mines='[]',airraid=null,craters='[]',intro_until=now_ms+(case when map_name='normandie' then 33000 else 30000 end),next_raid=now_ms+(case when map_name='normandie' then 333000 else 330000 end),map_pending_until='-infinity',mortar_ready='{}',scores=array[0,0] where id=1 returning * into r;
  end if;
  delete from public.cod_v22_players where seen < tm - interval '30 minutes';
  select * into a from public.cod_v22_players where id=me;
  px:=greatest(case when r.map_name='normandie' and coalesce(p->'pose'->>'boat','false')='true' then -16800 else -11980 end,least(11980,coalesce((p->>'x')::double precision,0)));
  py:=greatest(-11980,least(11980,coalesce((p->>'y')::double precision,0)));
  if a.id is null then
    if length(trim(coalesce(p->>'nick',''))) not between 1 and 20 or coalesce((p->>'team')::integer,-1) not in (0,1) then raise exception 'Invalid nickname or team'; end if;
    if (select count(*) from public.cod_v22_players where seen>tm-interval '8 seconds')>=40 then raise exception 'Server is full'; end if;
    insert into public.cod_v22_players(id,nick,team,x,y,seen) values(me,trim(p->>'nick'),(p->>'team')::integer,px,py,tm) returning * into a;
  end if;
  if now_ms<r.intro_until then
    if a.intro_slot is null then
      select slots.n into bt from generate_series(0,39) as slots(n) where not exists(
        select 1 from public.cod_v22_players v where v.team=a.team and v.intro_slot=slots.n and v.id<>me and v.seen>tm-interval '12 seconds') order by slots.n limit 1;
      if bt is null then raise exception 'Formation full'; end if;
      update public.cod_v22_players set intro_slot=bt where id=me returning * into a;
    end if;
    if r.map_name='normandie' and a.team=0 then
      elapsed:=greatest(0,33000-(r.intro_until-now_ms));
      if elapsed<30000 or coalesce(p->'pose'->>'boat','false')='true' then
        px:=-16300+4520*least(1.0,elapsed/30000.0)+(case when (5+a.intro_slot/10)/3=0 then -225 when (5+a.intro_slot/10)/3=1 then 0 else 225 end);
        py:=(mod(a.intro_slot,10)-4.5)*1000+(mod(5+a.intro_slot/10,3)-1)*55;
      end if;
    elsif r.map_name='normandie' then
      px:=-9200+(a.intro_slot/20)*95;py:=(mod(a.intro_slot,20)-9.5)*420;
    else
      px:=(case when a.team=0 then -1 else 1 end)*(10450+(a.intro_slot/3)*80);
      py:=(mod(a.intro_slot,3)+7-4.5)*85;
    end if;
    update public.cod_v22_players set shield_until=greatest(shield_until,to_timestamp(r.intro_until/1000.0)+interval '2 seconds') where id=me returning * into a;
  end if;
  if a.loadout is null then
    chosen_loadout:=p->'pose'->>'weapon';
    if a.team=1 and (chosen_loadout is null or chosen_loadout not in ('mp40','kar98','mp44')) then chosen_loadout:='mp40'; end if;
    if a.team=0 and (chosen_loadout is null or chosen_loadout not in ('mosin','thompson','garand','bar','springfield')) then chosen_loadout:='mosin'; end if;
    update public.cod_v22_players set loadout=chosen_loadout where id=me returning * into a;
  end if;
  was_host:=coalesce(r.host=me,false);
  if r.host is null or not exists(select 1 from public.cod_v22_players where id=r.host and seen>tm-interval '5 seconds') then
    r.host:=me;
    update public.cod_v22_room set host=me where id=1;
  end if;
  -- Respawn is decided by server time, not by the target client.
  if a.hp=0 and a.dead_until<=tm then
    update public.cod_v22_players set hp=100,life=life+1,grenades=2,vehicle=null,crouch=0,pose='{}'::jsonb,damage_source='{}'::jsonb,dead_until=null,shield_until=tm+interval '2 seconds',seen=tm where id=me returning * into a;
  end if;
  update public.cod_v22_players set seen=tm,
    x=case when hp>0 then px else x end, y=case when hp>0 then py else y end,
    crouch=greatest(0,least(1,coalesce((p->>'crouch')::double precision,0))),
    pose=(case when jsonb_typeof(p->'pose')='object' and octet_length((p->'pose')::text)<2400 then p->'pose' else '{}'::jsonb end)||jsonb_build_object('weapon',a.loadout),
    z=greatest(0,least(110,coalesce((p->>'z')::double precision,0))),
    yaw=coalesce((p->>'yaw')::double precision,0),pitch=greatest(-1.42,least(1.42,coalesce((p->>'pitch')::double precision,0))),
    moving=greatest(0,least(1,coalesce((p->>'moving')::double precision,0))),firing=greatest(firing,coalesce((p->>'firing')::bigint,0))
    where id=me returning * into a;
  if r.map_name='normandie' then r.vehicles:=r.vehicles-'tiger'-'panzer'-'tiger2'-'tiger3'-'flak1'-'flak2'-'flak3'; end if;
  -- Host updates the shared bot simulation. On takeover it first receives the last snapshot.
  if was_host and r.host=me and jsonb_typeof(p->'bots')='array' and jsonb_array_length(p->'bots')=(case when r.map_name='carentan' then 115 else 100 end)
     and (select count(distinct value->>'key') from jsonb_array_elements(p->'bots') where (value->>'key') ~ '^[01]:([0-9]|[1-4][0-9])$' or (r.map_name='carentan' and (value->>'key') ~ '^1:(5[0-9]|6[0-4])$'))=(case when r.map_name='carentan' then 115 else 100 end) then
    r.bots:=p->'bots';
    if jsonb_typeof(p->'acks')='array' then
      delete from public.cod_v22_bot_hits where id in (select value::text::bigint from jsonb_array_elements(p->'acks'));
    end if;
  end if;
  -- One shared virtual mine layout per match; no client can re-arm spent mines.
  if was_host and r.host=me and jsonb_array_length(r.mines)=0 and jsonb_typeof(p->'mines')='array' and jsonb_array_length(p->'mines') between 1 and 36 then
    select coalesce(jsonb_agg(jsonb_build_object('id',v->>'id','x',(v->>'x')::double precision,'y',(v->>'y')::double precision,'spent',false)),'[]'::jsonb) into r.mines
    from jsonb_array_elements(p->'mines') v where v->>'id' ~ '^m([0-9]|[12][0-9]|3[0-5])$' and jsonb_typeof(v->'x')='number' and jsonb_typeof(v->'y')='number' and abs((v->>'x')::double precision)<=7600 and abs((v->>'y')::double precision)<=10000;
  end if;
  -- Clear expired car claims; host owns only tank simulation.
  for vid,vv in select key,value from jsonb_each(r.vehicles) loop
    if vv->>'owner' is not null and not exists(select 1 from public.cod_v22_players where id=(vv->>'owner')::uuid and hp>0 and seen>tm-interval '5 seconds') then
      r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('owner',null,'speed',0));
      update public.cod_v22_players set vehicle=null where vehicle=vid;
    end if;
    if vv->>'charge_until' is not null and (vv->>'charge_until')::timestamptz<=tm and not coalesce((vv->>'dead')::boolean,false) then
      r.vehicles:=jsonb_set(r.vehicles,array[vid],r.vehicles->vid||jsonb_build_object('dead',true,'speed',0,'charge_until',null,'destroyed_at',tm,'respawn_until',tm+interval '5 minutes'));
    end if;
  end loop;
  if r.host=me and jsonb_typeof(p->'vehicles')='object' then
    for vid in select unnest(case when r.map_name='normandie' then array['car1','car2','car3','car4'] else array['car1','car2','car3','car4','tiger','panzer','tiger2','tiger3','flak1','flak2','flak3'] end) loop
      incoming:=p->'vehicles'->vid;
      if incoming is null or jsonb_typeof(incoming)<>'object' then continue; end if;
      vv:=r.vehicles->vid;
      if vv is null then
        r.vehicles:=jsonb_set(r.vehicles,array[vid],incoming||jsonb_build_object('owner',null,'dead',false,'charge_until',null,'life',1,'destroyed_at',null,'respawn_until',null));
      elsif vid in ('flak1','flak2','flak3') and was_host and vv->>'owner' is null then
        r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('turret',incoming->'turret'));
      elsif vid in ('tiger','panzer','tiger2','tiger3') and was_host and coalesce((vv->>'dead')::boolean,false)
        and (vv->>'respawn_until')::timestamptz<=tm and jsonb_typeof(incoming->'revive')='object' then
        r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('x',greatest(-11700,least(11700,(incoming->'revive'->>'x')::double precision)),'y',greatest(-11700,least(11700,(incoming->'revive'->>'y')::double precision)),'angle',incoming->'revive'->'angle','turret',0,'turretMoving',false,'speed',0,'roll',0,'shot',0,'shotSeq',0,'lastTrace',null,'mgSeq',0,'hullSeq',0,'mgTrace',null,'hullTrace',null,'dead',false,'charge_until',null,'respawn_until',null,'destroyed_at',null,'life',coalesce((vv->>'life')::integer,1)+1));
      elsif vid in ('tiger','panzer','tiger2','tiger3') and was_host and not coalesce((vv->>'dead')::boolean,false) then
        if now_ms>=r.intro_until and coalesce((incoming->>'shotSeq')::bigint,0)>coalesce((vv->>'shotSeq')::bigint,0) and jsonb_typeof(incoming->'lastTrace')='array' and jsonb_array_length(incoming->'lastTrace')=3 then
          tx:=greatest(-11900,least(11900,(incoming->'lastTrace'->>0)::double precision)); ty:=greatest(-11900,least(11900,(incoming->'lastTrace'->>1)::double precision));
          r.grenades:=r.grenades||jsonb_build_array(jsonb_build_object('id','c:'||vid||':'||(vv->>'life')||':'||(incoming->>'shotSeq'),'x',(incoming->>'x')::double precision,'y',(incoming->>'y')::double precision,'tx',tx,'ty',ty,'team',1,'owner',me,'npc',true,'kind','cannon','created',now_ms,'explode',now_ms+greatest(180,least(900,round(sqrt((tx-(incoming->>'x')::double precision)^2+(ty-(incoming->>'y')::double precision)^2)/1600*1000)::integer)),'done',false));
        end if;
        r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('x',greatest(-11900,least(11900,(incoming->>'x')::double precision)),'y',greatest(-11900,least(11900,(incoming->>'y')::double precision)),'angle',incoming->'angle','turret',incoming->'turret','turretMoving',coalesce(incoming->'turretMoving','false'::jsonb),'speed',incoming->'speed','roll',incoming->'roll','shot',incoming->'shot','shotSeq',incoming->'shotSeq','lastTrace',incoming->'lastTrace','mgSeq',incoming->'mgSeq','hullSeq',incoming->'hullSeq','mgTrace',incoming->'mgTrace','hullTrace',incoming->'hullTrace'));
      end if;
    end loop;
  end if;
  if now_ms>=r.intro_until and jsonb_typeof(p->'vehicle')='object' then
    incoming:=p->'vehicle';vid:=incoming->>'id';action:=incoming->>'action';vv:=r.vehicles->vid;
    if (vid in ('car1','car2','car3','car4') or (vid in ('flak1','flak2','flak3') and r.map_name='carentan' and a.team=1)) and vv is not null and a.hp>0 then
      if action='enter' and vv->>'owner' is null and a.vehicle is null and (a.x-(vv->>'x')::double precision)^2+(a.y-(vv->>'y')::double precision)^2<=(case when vid like 'flak%' then 195 else 145 end)^2 then
        r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('owner',me));
        update public.cod_v22_players set vehicle=vid,crouch=0 where id=me returning * into a;
      elsif vv->>'owner'=me::text and a.vehicle=vid then
        if action='exit' then
          r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('owner',null,'speed',0));
          update public.cod_v22_players set vehicle=null where id=me returning * into a;
        elsif action='drive' and vid like 'flak%' then
          r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('turret',coalesce(incoming->'turret',vv->'turret')));
          update public.cod_v22_players set x=(vv->>'x')::double precision,y=(vv->>'y')::double precision,crouch=0 where id=me returning * into a;
        elsif action='drive' then
          nx:=greatest(-11900,least(11900,coalesce((incoming->>'x')::double precision,(vv->>'x')::double precision)));
          ny:=greatest(-11900,least(11900,coalesce((incoming->>'y')::double precision,(vv->>'y')::double precision)));
          if (nx-(vv->>'x')::double precision)^2+(ny-(vv->>'y')::double precision)^2<350^2 then
            r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('x',nx,'y',ny,'angle',incoming->'angle','steer',greatest(-1,least(1,(incoming->>'steer')::double precision)),'speed',greatest(-105,least(310,(incoming->>'speed')::double precision)),'roll',incoming->'roll'));
            update public.cod_v22_players set x=nx,y=ny,crouch=0 where id=me returning * into a;
          end if;
        end if;
      end if;
    end if;
  end if;
  -- Fictional game objective: one button activates a timed tank disable.
  vid:=p->>'charge';vv:=r.vehicles->vid;
  if now_ms>=r.intro_until and vid in ('tiger','panzer','tiger2','tiger3') and vv is not null and a.team=0 and a.hp>0 and a.vehicle is null and vv->>'charge_until' is null and not coalesce((vv->>'dead')::boolean,false) and (a.x-(vv->>'x')::double precision)^2+(a.y-(vv->>'y')::double precision)^2<210^2 then
    r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('charge_until',tm+interval '4 seconds'));
  end if;
  lastseq:=a.last_seq;
  for ev in select value from jsonb_array_elements(coalesce(p->'events','[]'::jsonb)) limit 120 loop
    seq:=(ev->>'seq')::bigint;
    if seq<=lastseq then continue; end if;
    lastseq:=seq; k:=ev->>'type';
    if now_ms<r.intro_until then continue; end if;
    if k in ('flak','npcflak') then
      vid:=ev->>'gun';vv:=r.vehicles->vid;
      if r.map_name<>'carentan' or vid is null or vid not in ('flak1','flak2','flak3') or vv is null or jsonb_array_length(r.grenades)>=100 then continue; end if;
      if k='flak' then
        if a.hp<=0 or a.team<>1 or a.vehicle is distinct from vid or vv->>'owner' is distinct from me::text or coalesce((ev->>'life')::integer,-1)<>a.life then continue; end if;
      elsif not was_host or r.host<>me or vv->>'owner' is not null then continue; end if;
      -- V53: synchronized NPC gun crew. The player replaces only the gunner.
      if not exists(select 1 from jsonb_array_elements(r.bots) b where b->>'key'='1:'||(51+5*(right(vid,1)::integer-1))::text and coalesce((b->>'hp')::integer,0)>0 and coalesce((b->>'crewReady')::boolean,false)) then continue; end if;
      if k='npcflak' and not exists(select 1 from jsonb_array_elements(r.bots) b where b->>'key'='1:'||(50+5*(right(vid,1)::integer-1))::text and coalesce((b->>'hp')::integer,0)>0 and coalesce((b->>'crewReady')::boolean,false)) then continue; end if;
      gid:='flakready:'||vid;
      if coalesce((r.mortar_ready->>gid)::bigint,0)>now_ms then continue; end if;
      if jsonb_typeof(ev->'tx') is distinct from 'number' or jsonb_typeof(ev->'ty') is distinct from 'number' then continue; end if;
      gx:=(vv->>'x')::double precision;gy:=(vv->>'y')::double precision;
      tx:=greatest(-11600,least(11600,(ev->>'tx')::double precision));ty:=greatest(-11600,least(11600,(ev->>'ty')::double precision));
      if (tx-gx)^2+(ty-gy)^2>11200^2 or (tx-gx)^2+(ty-gy)^2<500^2 then continue; end if;
      -- Extra living helpers shorten the game reload to the original five-second baseline.
      r.mortar_ready:=jsonb_set(r.mortar_ready,array[gid],to_jsonb(now_ms+5000+1000*(3-(select count(*) from jsonb_array_elements(r.bots) b where b->>'key' in ('1:'||(52+5*(right(vid,1)::integer-1))::text,'1:'||(53+5*(right(vid,1)::integer-1))::text,'1:'||(54+5*(right(vid,1)::integer-1))::text) and coalesce((b->>'hp')::integer,0)>0 and coalesce((b->>'crewReady')::boolean,false)))),true);
      r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('reloadUntil',r.mortar_ready->gid,'lastFireAt',now_ms));
      r.grenades:=r.grenades||jsonb_build_array(jsonb_build_object('id',me::text||':'||seq::text,'x',gx,'y',gy,'tx',tx,'ty',ty,'team',1,'owner',me,'npc',k='npcflak','kind','flak','created',now_ms,'explode',now_ms+greatest(2200,least(6200,round(1500+sqrt((tx-gx)^2+(ty-gy)^2)*0.43)::integer)),'done',false));
      continue;
    end if;
    if k in ('npccharge','npcrocket') then
      if not was_host or r.host<>me then continue; end if;
      select value into source_bot from jsonb_array_elements(r.bots) where value->>'key'=ev->>'bot' limit 1;
      if source_bot is null or split_part(source_bot->>'key',':',1)<>'0' or (source_bot->>'hp')::integer<=0 or (source_bot->>'life')::integer<>coalesce((ev->>'life')::integer,-1) then continue; end if;
      if k='npcrocket' and mod(split_part(source_bot->>'key',':',2)::integer,10)<>3 then continue; end if;
      if k='npccharge' and (mod(split_part(source_bot->>'key',':',2)::integer,8)<>0 or mod(split_part(source_bot->>'key',':',2)::integer,10)=3) then continue; end if;
      vid:=ev->>'tank'; vv:=r.vehicles->vid;
      if vid is null or vid not in ('tiger','panzer','tiger2','tiger3') or vv is null or coalesce((vv->>'dead')::boolean,false) or vv->>'charge_until' is not null or (vv->>'life')::integer<>coalesce((ev->>'tankLife')::integer,-1) then continue; end if;
      gid:='at:'||(ev->>'bot');
      if coalesce((r.mortar_ready->>gid)::integer,-1)=(source_bot->>'life')::integer then continue; end if;
      gx:=(source_bot->>'x')::double precision; gy:=(source_bot->>'y')::double precision; tx:=(vv->>'x')::double precision; ty:=(vv->>'y')::double precision;
      if k='npccharge' then
        if (gx-tx)^2+(gy-ty)^2>210^2 then continue; end if;
        r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('charge_until',tm+interval '4 seconds'));
      else
        if (gx-tx)^2+(gy-ty)^2>1050^2 or jsonb_array_length(r.grenades)>=100 then continue; end if;
        r.grenades:=r.grenades||jsonb_build_array(jsonb_build_object('id',me::text||':'||seq::text,'x',gx,'y',gy,'tx',tx,'ty',ty,'team',0,'owner',me,'npc',true,'kind','rocket','tank',vid,'tankLife',vv->'life','created',now_ms,'explode',now_ms+700,'done',false));
      end if;
      r.mortar_ready:=jsonb_set(r.mortar_ready,array[gid],to_jsonb((source_bot->>'life')::integer),true);
      continue;
    end if;
    if k in ('grenade','npcgrenade','mortar') then
      if jsonb_array_length(r.grenades)>=100 then continue; end if;
      if k='grenade' then
        if a.hp<=0 or a.vehicle is not null or a.grenades<=0 or coalesce((ev->>'life')::integer,-1)<>a.life then continue; end if;
        gx:=a.x; gy:=a.y; bt:=a.team;
      else
        if not was_host or r.host<>me then continue; end if;
        select value into source_bot from jsonb_array_elements(r.bots) where value->>'key'=ev->>'bot' limit 1;
        if source_bot is null or (source_bot->>'hp')::integer<=0 or (source_bot->>'life')::integer<>coalesce((ev->>'life')::integer,-1) then continue; end if;
        gx:=(source_bot->>'x')::double precision; gy:=(source_bot->>'y')::double precision; bt:=split_part(source_bot->>'key',':',1)::integer;
      end if;
      tx:=greatest(-11970,least(11970,(ev->>'tx')::double precision)); ty:=greatest(-11970,least(11970,(ev->>'ty')::double precision));
      if ev->>'tx' is null or ev->>'ty' is null then continue; end if;
      if k='mortar' then
        if bt<>1 or ev->>'bot' not in ('1:6','1:16') or (tx-gx)^2+(ty-gy)^2 not between 400^2 and 1800^2 or coalesce((r.mortar_ready->>(ev->>'bot'))::bigint,0)>now_ms then continue; end if;
        r.mortar_ready:=jsonb_set(r.mortar_ready,array[ev->>'bot'],to_jsonb(now_ms+14000),true);
      elsif (tx-gx)^2+(ty-gy)^2>480^2 then continue; end if;
      if k='grenade' then update public.cod_v22_players set grenades=grenades-1 where id=me returning * into a; end if;
      gid:=me::text||':'||seq::text;
      r.grenades:=r.grenades||jsonb_build_array(jsonb_build_object('id',gid,'x',gx,'y',gy,'tx',tx,'ty',ty,'team',bt,'owner',me,'npc',k<>'grenade','kind',k,'bot',ev->>'bot','created',now_ms,'explode',now_ms+(case when k='mortar' then 2600 else 1800 end),'done',false));
      continue;
    elsif k in ('pvp','hitbot') then
      if a.hp<=0 or a.vehicle is not null or coalesce((ev->>'life')::integer,-1)<>a.life then continue; end if;
      -- Basic fire-rate gate, with a small allowance for network batching.
      chosen_loadout:=a.loadout;
      if a.team=1 then
        if chosen_loadout not in ('mp40','kar98','mp44') or chosen_loadout is null then chosen_loadout:='mp40'; end if;
      else
        if chosen_loadout not in ('mosin','thompson','garand','bar','springfield') or chosen_loadout is null then chosen_loadout:='mosin'; end if;
      end if;
      fire_interval:=interval '1.20 seconds';
      if chosen_loadout='mp40' then fire_interval:=interval '0.105 seconds';
      elsif chosen_loadout='thompson' then fire_interval:=interval '0.095 seconds';
      elsif chosen_loadout='bar' then fire_interval:=interval '0.14 seconds';
      elsif chosen_loadout='garand' then fire_interval:=interval '0.30 seconds';
      elsif chosen_loadout='kar98' then fire_interval:=interval '1.30 seconds'; elsif chosen_loadout='mp44' then fire_interval:=interval '0.11 seconds'; elsif chosen_loadout='springfield' then fire_interval:=interval '1.40 seconds'; end if;
      if (a.last_fire > tm - interval '5 seconds')
         and (a.last_fire + fire_interval > tm + interval '0.45 seconds') then
        continue;
      end if;
      a.last_fire := greatest(a.last_fire + fire_interval, tm - interval '0.15 seconds');
      if chosen_loadout in ('mosin','kar98','springfield') then amt:=75;
      elsif chosen_loadout='garand' then amt:=55;
      elsif chosen_loadout='bar' then amt:=48;
      else amt:=45; end if;
      if coalesce((ev->>'head')::boolean,false) then amt:=least(100,amt*2); end if;
      if k='hitbot' then
        if (ev->>'bot') !~ '^[01]:([0-9]|[1-4][0-9])$' and not (r.map_name='carentan' and (ev->>'bot') ~ '^1:(5[0-9]|6[0-4])$') then continue; end if;
        bt:=split_part(ev->>'bot',':',1)::integer;
        if bt=a.team then continue; end if;
        select value into bstate from jsonb_array_elements(r.bots) where value->>'key'=ev->>'bot' limit 1;
        if bstate is null or (bstate->>'hp')::integer<=0 or (bstate->>'life')::integer<>(ev->>'targetLife')::integer or coalesce((bstate->>'shield')::double precision,0)>0 then continue; end if;
        if (a.x-(bstate->>'x')::double precision)^2+(a.y-(bstate->>'y')::double precision)^2>4000^2 then continue; end if;
        insert into public.cod_v22_bot_hits(attacker,team,bot,life,damage) values(me,a.team,ev->>'bot',(ev->>'targetLife')::integer,amt);
        continue;
      end if;
      tid:=(ev->>'target')::uuid;
      select * into victim from public.cod_v22_players where id=tid;
      if not found or victim.team=a.team or victim.seen<tm-interval '8 seconds' or victim.hp<=0 or victim.life<>(ev->>'targetLife')::integer or victim.shield_until>tm then continue; end if;
      if (a.x-victim.x)^2+(a.y-victim.y)^2>4000^2 then continue; end if;
      bt:=a.team;
    elsif k='botplayer' and was_host and r.host=me then
      tid:=(ev->>'target')::uuid; bt:=(ev->>'team')::integer;
      select * into victim from public.cod_v22_players where id=tid;
      if not found or bt not in (0,1) or victim.team=bt or victim.hp<=0 or victim.life<>(ev->>'targetLife')::integer or victim.shield_until>tm then continue; end if;
      amt:=greatest(1,least(20,(ev->>'damage')::integer));
    elsif k='botkill' and was_host and r.host=me then
      bt:=(ev->>'team')::integer;
      if bt not in (0,1) then continue; end if;
      r.scores[bt+1]:=r.scores[bt+1]+1;
      if ev->>'attacker' is not null then
        update public.cod_v22_players set kills=kills+1 where id=(ev->>'attacker')::uuid and team=bt;
      end if;
      continue;
    else continue;
    end if;
    update public.cod_v22_players set hp=greatest(0,hp-amt),
      damage_source=jsonb_build_object('x',case when k='pvp' then a.x else coalesce((ev->>'sx')::double precision,victim.x) end,'y',case when k='pvp' then a.y else coalesce((ev->>'sy')::double precision,victim.y) end,'at',now_ms),
      deaths=deaths+case when hp<=amt then 1 else 0 end,
      dead_until=case when hp<=amt then tm+interval '10 seconds' else dead_until end where id=tid returning * into victim;
    if k='pvp' then update public.cod_v22_players set hits_confirmed=hits_confirmed+1 where id=me; end if;
    if victim.hp=0 then
      r.scores[bt+1]:=r.scores[bt+1]+1;
      if k='pvp' then update public.cod_v22_players set kills=kills+1 where id=me; end if;
    end if;
  end loop;
  -- V21 scheduled fictional flyover, once per five minutes of active room time.
  if r.next_raid=0 then r.next_raid:=now_ms+300000; end if;
  if r.next_raid<=now_ms then
    tx:=case when random()<0.5 then -8200 else 8200 end;
    ty:=floor(random()*18000)-9000;
    r.airraid:=jsonb_build_object('id',now_ms::text,'start',now_ms,'impact',now_ms+9000,'x',tx,'y',ty,'direction',case when random()<0.5 then 1 else -1 end,'done',false);
    r.next_raid:=now_ms+300000;
  end if;
  if r.airraid is not null and (r.airraid->>'impact')::bigint<=now_ms and not coalesce((r.airraid->>'done')::boolean,false) then
    tx:=(r.airraid->>'x')::double precision; ty:=(r.airraid->>'y')::double precision;
    for victim_row in select id,hp,team from public.cod_v22_players where hp>0 and shield_until<=tm and seen>tm-interval '8 seconds' and (x-tx)^2+(y-ty)^2<=320^2 loop
      update public.cod_v22_players set hp=0,damage_source=jsonb_build_object('x',tx,'y',ty,'at',now_ms),deaths=deaths+1,dead_until=tm+interval '10 seconds' where id=victim_row.id;
      r.scores[2-victim_row.team]:=r.scores[2-victim_row.team]+1;
    end loop;
    for bot_row in select value from jsonb_array_elements(r.bots) where (value->>'hp')::integer>0 and coalesce((value->>'shield')::double precision,0)<=0 and ((value->>'x')::double precision-tx)^2+((value->>'y')::double precision-ty)^2<=320^2 loop
      bt:=1-split_part(bot_row->>'key',':',1)::integer;
      insert into public.cod_v22_bot_hits(attacker,team,bot,life,damage,npc) values(me,bt,bot_row->>'key',(bot_row->>'life')::integer,100,true);
    end loop;
    r.craters:=r.craters||jsonb_build_array(jsonb_build_object('id',r.airraid->>'id','x',tx,'y',ty,'radius',360,'depth',78));
    
    r.airraid:=r.airraid||jsonb_build_object('done',true);
  end if;
  -- Virtual pressure-triggered game hazards, neutral to both teams.
  if r.host=me and now_ms>=r.intro_until then
  for mine_row in select value from jsonb_array_elements(r.mines) where not coalesce((value->>'spent')::boolean,false) loop
    mine_x:=(mine_row->>'x')::double precision; mine_y:=(mine_row->>'y')::double precision;
    if exists(select 1 from public.cod_v22_players where hp>0 and z<12 and shield_until<=tm and seen>tm-interval '8 seconds' and (x-mine_x)^2+(y-mine_y)^2<=28^2)
       or exists(select 1 from jsonb_array_elements(r.bots) where (value->>'hp')::integer>0 and coalesce((value->>'shield')::double precision,0)<=0 and ((value->>'x')::double precision-mine_x)^2+((value->>'y')::double precision-mine_y)^2<=28^2) then
      r.grenades:=r.grenades||jsonb_build_array(jsonb_build_object('id','mine:'||(mine_row->>'id'),'x',mine_x,'y',mine_y,'tx',mine_x,'ty',mine_y,'team',0,'owner',me,'npc',true,'kind','mine','created',now_ms,'explode',now_ms,'done',false));
      select coalesce(jsonb_agg(case when value->>'id'=mine_row->>'id' then value||jsonb_build_object('spent',true) else value end),'[]'::jsonb) into r.mines from jsonb_array_elements(r.mines);
    end if;
  end loop;
  end if;
  -- Resolve fictional game effects once under the room lock.
  for g in select value from jsonb_array_elements(r.grenades) loop
    blast_at:=(g->>'explode')::bigint;
    if blast_at>now_ms or coalesce((g->>'done')::boolean,false) then continue; end if;
    tx:=(g->>'tx')::double precision; ty:=(g->>'ty')::double precision; bt:=(g->>'team')::integer; amt:=case when g->>'kind'='flak' then 85 when g->>'kind'='mortar' then 90 when g->>'kind'='cannon' then 20 when g->>'kind'='mine' then 100 else 70 end;
    if g->>'kind'='rocket' then
      vid:=g->>'tank'; vv:=r.vehicles->vid;
      if vid in ('tiger','panzer','tiger2','tiger3') and vv is not null and not coalesce((vv->>'dead')::boolean,false) and (vv->>'life')::integer=(g->>'tankLife')::integer and ((vv->>'x')::double precision-tx)^2+((vv->>'y')::double precision-ty)^2<=190^2 then
        r.vehicles:=jsonb_set(r.vehicles,array[vid],vv||jsonb_build_object('dead',true,'speed',0,'charge_until',null,'destroyed_at',tm,'respawn_until',tm+interval '5 minutes'));
      end if;
    end if;
    for victim_row in select id,hp from public.cod_v22_players where (team<>bt or g->>'kind'='mine') and hp>0 and shield_until<=tm and seen>tm-interval '8 seconds' and (x-tx)^2+(y-ty)^2<=(case when g->>'kind'='flak' then 220 when g->>'kind'='mortar' then 180 when g->>'kind'='cannon' then 125 else 135 end)^2 loop
      update public.cod_v22_players set hp=greatest(0,hp-amt),damage_source=jsonb_build_object('x',tx,'y',ty,'at',now_ms),deaths=deaths+(case when hp<=amt then 1 else 0 end),dead_until=case when hp<=amt then tm+interval '10 seconds' else dead_until end where id=victim_row.id;
      if victim_row.hp<=amt and g->>'kind'<>'mine' then
        r.scores[bt+1]:=r.scores[bt+1]+1;
        if not (g->>'npc')::boolean then update public.cod_v22_players set kills=kills+1 where id=(g->>'owner')::uuid; end if;
      end if;
    end loop;
    for bot_row in select value from jsonb_array_elements(r.bots) where (split_part(value->>'key',':',1)::integer<>bt or g->>'kind'='mine') and (value->>'hp')::integer>0 and coalesce((value->>'shield')::double precision,0)<=0 and ((value->>'x')::double precision-tx)^2+((value->>'y')::double precision-ty)^2<=(case when g->>'kind'='flak' then 220 when g->>'kind'='mortar' then 180 when g->>'kind'='cannon' then 125 else 135 end)^2 loop
      insert into public.cod_v22_bot_hits(attacker,team,bot,life,damage,npc,neutral) values((g->>'owner')::uuid,bt,bot_row->>'key',(bot_row->>'life')::integer,amt,(g->>'npc')::boolean,g->>'kind'='mine');
    end loop;
    r.craters:=r.craters||jsonb_build_array(jsonb_build_object('id','g:'||(g->>'id'),'x',tx,'y',ty,'radius',case when g->>'kind'='flak' then 300 when g->>'kind'='cannon' then 250 when g->>'kind'='mortar' then 220 when g->>'kind'='rocket' then 215 else 170 end,'depth',case when g->>'kind'='flak' then 50 when g->>'kind'='cannon' then 44 when g->>'kind'='mortar' then 38 when g->>'kind'='rocket' then 34 else 25 end));
    select coalesce(jsonb_agg(case when value->>'id'=g->>'id' then value||jsonb_build_object('done',true) else value end),'[]'::jsonb) into r.grenades from jsonb_array_elements(r.grenades);
  end loop;
  select coalesce(jsonb_agg(value),'[]'::jsonb) into r.grenades from jsonb_array_elements(r.grenades) where (value->>'explode')::bigint>now_ms-5000;
  update public.cod_v22_players set last_seq=lastseq,last_fire=a.last_fire where id=me returning * into a;
  while jsonb_array_length(r.craters)>128 loop r.craters:=r.craters-0; end loop;
  update public.cod_v22_room set bots=r.bots,scores=r.scores,vehicles=r.vehicles,grenades=r.grenades,mines=r.mines,airraid=r.airraid,craters=r.craters,next_raid=r.next_raid,mortar_ready=r.mortar_ready,touched=tm where id=1;
  delete from public.cod_v22_bot_hits where created<tm-interval '15 seconds';
  select coalesce(jsonb_agg(jsonb_build_object('id',v.id,'intro_slot',v.intro_slot,'nick',case when v.team=a.team then v.nick else null end,'team',v.team,'x',v.x,'y',v.y,'z',v.z,'yaw',v.yaw,'pitch',v.pitch,'moving',v.moving,'pose',v.pose,'crouch',v.crouch,'vehicle',v.vehicle,'firing',v.firing,'hp',v.hp,'kills',v.kills,'deaths',v.deaths,'life',v.life,'shield',greatest(0,extract(epoch from v.shield_until-tm)))),'[]') into all_players from public.cod_v22_players v where v.seen>tm-interval '8 seconds';
  my_state:=jsonb_build_object('intro_slot',a.intro_slot,'damage_source',a.damage_source,'grenades',a.grenades,'hp',a.hp,'life',a.life,'kills',a.kills,'deaths',a.deaths,'last_seq',a.last_seq,'hits_confirmed',a.hits_confirmed,'shield',greatest(0,extract(epoch from a.shield_until-tm)),'respawn',greatest(0,coalesce(extract(epoch from a.dead_until-tm),0)));
  if r.host=me then select coalesce(jsonb_agg(to_jsonb(h) order by h.id),'[]') into hits from public.cod_v22_bot_hits h; else hits:='[]'; end if;
  return jsonb_build_object('map_name',r.map_name,'intro_until',r.intro_until,'server_ms',extract(epoch from tm)*1000,'id',me,'host',r.host=me,'me',my_state,'players',all_players,'bots',case when was_host and r.host=me then '[]'::jsonb else r.bots end,'hits',hits,'scores',r.scores,'vehicles',r.vehicles,'grenades',r.grenades,'mines',r.mines,'airraid',r.airraid,'craters',r.craters);
end;
$$;
revoke all on function public.cod_v22_tick(jsonb) from public,anon;
grant execute on function public.cod_v22_tick(jsonb) to anon, authenticated;
notify pgrst, 'reload schema';
commit;
