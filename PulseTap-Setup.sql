-- PULSE TAP | Supabase 프로젝트의 SQL Editor에서 전체를 한 번 실행하세요.
-- 기존 게임 기록은 유지됩니다.
begin;

create table if not exists public.pulse_tap_rounds (
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  round_id uuid not null,
  duration smallint not null check (duration in (30, 60)),
  score integer not null check (score >= 0),
  hits integer not null check (hits between 0 and 10000),
  avg_ms integer,
  played_at timestamptz not null,
  primary key (user_id, round_id),
  check (score between hits and hits * 1000),
  check ((hits = 0 and avg_ms is null) or
         (hits > 0 and avg_ms is not null and avg_ms between 0 and 1450))
);

create index if not exists pulse_tap_history
  on public.pulse_tap_rounds (user_id, duration, played_at desc, round_id desc);
create index if not exists pulse_tap_scores
  on public.pulse_tap_rounds (user_id, duration, score desc);

alter table public.pulse_tap_rounds enable row level security;
revoke all on public.pulse_tap_rounds from public, anon, authenticated;
grant select, insert on public.pulse_tap_rounds to authenticated;

drop policy if exists pulse_tap_read_own on public.pulse_tap_rounds;
create policy pulse_tap_read_own on public.pulse_tap_rounds
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists pulse_tap_save_own on public.pulse_tap_rounds;
create policy pulse_tap_save_own on public.pulse_tap_rounds
  for insert to authenticated with check (user_id = (select auth.uid()));

-- 각 모드의 최근 5회와 최고 점수를 한 번에 읽습니다.
create or replace function public.pulse_tap_stats()
returns table (
  round_id uuid, duration smallint, score integer, avg_ms integer,
  played_at timestamptz, best integer
)
language sql stable security invoker set search_path = ''
as $$
  select recent.round_id, recent.duration, recent.score, recent.avg_ms, recent.played_at,
         (select max(s.score) from public.pulse_tap_rounds s
           where s.user_id = (select auth.uid()) and s.duration = modes.seconds)
  from (values (30), (60)) modes(seconds)
  cross join lateral (
    select r.* from public.pulse_tap_rounds r
    where r.user_id = (select auth.uid()) and r.duration = modes.seconds
    order by r.played_at desc, r.round_id desc limit 5
  ) recent
  order by recent.played_at desc, recent.round_id desc;
$$;

revoke all on function public.pulse_tap_stats() from public, anon, authenticated;
grant execute on function public.pulse_tap_stats() to authenticated;

-- 리더보드. 모드별로 각 회원의 최고 기록 한 판만 비교합니다.
create schema if not exists pulse_tap_private;
revoke all on schema pulse_tap_private from public, anon;
grant usage on schema pulse_tap_private to anon, authenticated;

-- 비공개 로그인 아이디는 서버 함수에서만 조회합니다.
create table if not exists public.pulse_tap_logins (
  login_id text primary key check (login_id ~ '^[가-힣a-z0-9_]{3,20}$'),
  user_id uuid not null unique references auth.users(id) on delete cascade
);
alter table public.pulse_tap_logins enable row level security;
revoke all on public.pulse_tap_logins from public, anon, authenticated;
grant select, insert on public.pulse_tap_logins to service_role;

-- 서버가 지정한 앱 메타데이터만 사용해 새 계정과 아이디를 함께 저장합니다.
create or replace function pulse_tap_private.register_login()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.pulse_tap_logins (login_id, user_id)
    values (new.raw_app_meta_data ->> 'pulse_tap_id', new.id)
    on conflict (user_id) do nothing;
  return new;
end;
$$;
revoke all on function pulse_tap_private.register_login() from public, anon, authenticated;
drop trigger if exists pulse_tap_register on auth.users;
create trigger pulse_tap_register
  after insert or update of raw_app_meta_data on auth.users
  for each row when (new.raw_app_meta_data ->> 'pulse_tap_id' is not null)
  execute function pulse_tap_private.register_login();

create index if not exists pulse_tap_leaders
  on public.pulse_tap_rounds (duration, user_id, score desc, avg_ms, played_at, round_id)
  where score > 0;

create or replace function pulse_tap_private.best_rounds(p_duration integer)
returns table (
  place bigint, nickname text, score integer, avg_ms integer, is_me boolean
)
language sql stable security definer set search_path = ''
as $$
  with personal as (
    select distinct on (r.user_id)
      r.user_id, r.score, r.avg_ms, r.played_at, r.round_id
    from public.pulse_tap_rounds r
    where p_duration in (30,60)
      and r.duration = p_duration and r.score > 0
    order by r.user_id, r.score desc, r.avg_ms, r.played_at, r.round_id
  ), ranked as (
    select row_number() over (
      order by p.score desc, p.avg_ms, p.played_at, p.round_id, p.user_id
    ) as place, p.user_id, p.score, p.avg_ms,
      coalesce(p.user_id = (select auth.uid()),false) as is_me
    from personal p
  )
  select b.place,
    case when (u.raw_user_meta_data ->> 'nickname') ~ '^[가-힣ㄱ-ㅎㅏ-ㅣa-zA-Z0-9_]{1,12}$'
         then u.raw_user_meta_data ->> 'nickname' else '플레이어' end,
    b.score, b.avg_ms, b.is_me
  from ranked b join auth.users u on u.id = b.user_id
  where b.place <= 100 or b.is_me
  order by b.place;
$$;
revoke all on function pulse_tap_private.best_rounds(integer) from public, anon;
grant execute on function pulse_tap_private.best_rounds(integer) to anon, authenticated;

create or replace function public.pulse_tap_leaderboard(p_duration integer)
returns table (
  place bigint, nickname text, score integer, avg_ms integer, is_me boolean
)
language sql stable security invoker set search_path = ''
as $$
  select * from pulse_tap_private.best_rounds(p_duration) order by place;
$$;
revoke all on function public.pulse_tap_leaderboard(integer) from public, anon;
grant execute on function public.pulse_tap_leaderboard(integer) to anon, authenticated;

-- 1대1 방. PIN은 입장에만 쓰고 각 참가자는 별도의 임의 키를 사용합니다.
create table if not exists pulse_tap_private.duels (
  pin text primary key,
  host_key uuid not null unique,
  guest_key uuid unique,
  seconds smallint not null check (seconds in (30,60)),
  seed integer not null default (1 + floor(random()*2147483646))::integer,
  created_at timestamptz not null default clock_timestamp(),
  host_seen timestamptz not null default clock_timestamp(),
  start_at timestamptz,
  host_score integer not null default 0,
  guest_score integer not null default 0,
  host_done boolean not null default false,
  guest_done boolean not null default false,
  outcome text check (outcome in ('host','guest','draw','cancelled'))
);
revoke all on pulse_tap_private.duels from public, anon, authenticated;
alter table pulse_tap_private.duels enable row level security;
create index if not exists pulse_tap_duel_created on pulse_tap_private.duels(created_at);

create or replace function pulse_tap_private.duel_request(
  p_action text, p_key uuid, p_pin text, p_seconds integer, p_score integer
) returns jsonb
language plpgsql volatile security definer set search_path = ''
as $$
declare
  room pulse_tap_private.duels%rowtype;
  t timestamptz := clock_timestamp();
  deadline timestamptz;
  is_host boolean;
  new_pin text;
begin
  if p_key is null or p_action is null or p_action not in ('create','join','status','finish','leave') then
    return jsonb_build_object('error','invalid');
  end if;
  if p_action = 'create' then
    if p_seconds is null or p_seconds not in (30,60) then
      return jsonb_build_object('error','invalid');
    end if;
    delete from pulse_tap_private.duels where created_at < t - interval '10 minutes';
    select * into room from pulse_tap_private.duels where host_key=p_key for update;
    if not found then
      for attempt in 1..10 loop
        new_pin := lpad(floor(random()*1000000)::integer::text,6,'0');
        insert into pulse_tap_private.duels(pin, host_key, seconds)
          values(new_pin, p_key, p_seconds) on conflict do nothing returning * into room;
        exit when found;
        select * into room from pulse_tap_private.duels where host_key=p_key for update;
        exit when found;
      end loop;
      if room.pin is null then return jsonb_build_object('error','busy'); end if;
    end if;
  else
    select * into room from pulse_tap_private.duels where pin=p_pin for update;
    if not found then return jsonb_build_object('error','missing'); end if;
  end if;
  t := clock_timestamp();
  is_host := room.host_key = p_key;
  if p_action='join' and room.guest_key is distinct from p_key then
    if is_host or room.guest_key is not null then return jsonb_build_object('error','full'); end if;
    if room.outcome is not null or room.host_seen < t - interval '12 seconds'
       or room.created_at < t - interval '5 minutes' then
      return jsonb_build_object('error','missing');
    end if;
    room.guest_key := p_key;
  end if;
  if not is_host and room.guest_key is distinct from p_key then
    return jsonb_build_object('error','missing');
  end if;
  if room.outcome is null then
    if p_action='leave' then
      room.outcome := case when room.start_at is null or t < room.start_at then 'cancelled'
                           when is_host then 'guest' else 'host' end;
    elsif room.start_at is null then
      if room.created_at < t - interval '5 minutes' or room.host_seen < t - interval '12 seconds' then
        room.outcome := 'cancelled';
      elsif is_host and room.guest_key is not null and p_action='status' then
        -- 양쪽이 접속한 뒤 방장이 입장을 확인한 시점을 기준으로 출발합니다.
        room.start_at := t + interval '4500 milliseconds';
      end if;
      if is_host then room.host_seen := t; end if;
    elsif t >= room.start_at then
      deadline := room.start_at + make_interval(secs => room.seconds);
      if t >= deadline + interval '12 seconds' then
        room.outcome := case when room.host_done then 'host' when room.guest_done then 'guest' else 'cancelled' end;
      elsif p_score between 0 and 10000000 and p_action in ('status','finish') then
        if is_host and not room.host_done then
          room.host_score := greatest(room.host_score,p_score);
          room.host_done := p_action='finish' and t>=deadline;
        elsif not is_host and not room.guest_done then
          room.guest_score := greatest(room.guest_score,p_score);
          room.guest_done := p_action='finish' and t>=deadline;
        end if;
        if room.host_done and room.guest_done then
          room.outcome := case when room.host_score>room.guest_score then 'host'
                               when room.host_score<room.guest_score then 'guest' else 'draw' end;
        end if;
      end if;
    end if;
    update pulse_tap_private.duels
       set guest_key=room.guest_key, host_seen=room.host_seen, start_at=room.start_at,
           host_score=room.host_score, guest_score=room.guest_score,
           host_done=room.host_done, guest_done=room.guest_done, outcome=room.outcome
     where pin=room.pin;
  end if;
  return jsonb_build_object(
    'pin',room.pin,'seconds',room.seconds,'seed',room.seed,'host',is_host,
    'start_ms',extract(epoch from room.start_at)*1000,
    'server_ms',extract(epoch from clock_timestamp())*1000,
    'opponent',case when is_host then room.guest_score else room.host_score end,
    'score',case when is_host then room.host_score else room.guest_score end,
    'outcome',room.outcome
  );
end;
$$;
revoke all on function pulse_tap_private.duel_request(text,uuid,text,integer,integer) from public;
grant execute on function pulse_tap_private.duel_request(text,uuid,text,integer,integer) to anon, authenticated;

create or replace function public.pulse_tap_duel(
  p_action text, p_key uuid, p_pin text, p_seconds integer, p_score integer
) returns jsonb language sql volatile security invoker set search_path = ''
as $$
  select pulse_tap_private.duel_request(p_action,p_key,p_pin,p_seconds,p_score);
$$;
revoke all on function public.pulse_tap_duel(text,uuid,text,integer,integer) from public;
grant execute on function public.pulse_tap_duel(text,uuid,text,integer,integer) to anon, authenticated;
notify pgrst, 'reload schema';
commit;
