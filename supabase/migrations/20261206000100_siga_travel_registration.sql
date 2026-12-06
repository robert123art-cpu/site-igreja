create table if not exists public.siga_travel_registration_codes (
  id uuid primary key default gen_random_uuid(),
  member_id bigint not null unique references public.members(id) on delete cascade,
  code_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  used_by_auth_user_id uuid references auth.users(id) on delete set null,
  created_by uuid not null references auth.users(id),
  created_at timestamptz not null default now()
);

alter table public.siga_travel_registration_codes enable row level security;
revoke all on table public.siga_travel_registration_codes from public, anon, authenticated;
grant all on table public.siga_travel_registration_codes to service_role;

create index if not exists siga_travel_registration_codes_used_by_idx
  on public.siga_travel_registration_codes (used_by_auth_user_id);
create index if not exists siga_travel_registration_codes_created_by_idx
  on public.siga_travel_registration_codes (created_by);

create table if not exists public.siga_travel_registration_rate_limits (
  ip_hash text not null check (ip_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null,
  attempts integer not null default 1 check (attempts > 0),
  primary key (ip_hash, window_started_at)
);

create index if not exists siga_travel_registration_rate_limits_window_idx
  on public.siga_travel_registration_rate_limits (window_started_at);

alter table public.siga_travel_registration_rate_limits enable row level security;
revoke all on table public.siga_travel_registration_rate_limits from public, anon, authenticated;
grant all on table public.siga_travel_registration_rate_limits to service_role;

create or replace function public.siga_travel_consume_registration_attempt(
  p_ip_hash text,
  p_window_started_at timestamptz,
  p_max_attempts integer
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  attempt_count integer;
begin
  if p_ip_hash !~ '^[0-9a-f]{64}$' or p_max_attempts < 1 then
    return false;
  end if;

  insert into public.siga_travel_registration_rate_limits as rate_limit
    (ip_hash, window_started_at, attempts)
  values (p_ip_hash, p_window_started_at, 1)
  on conflict (ip_hash, window_started_at)
  do update set attempts = rate_limit.attempts + 1
  returning attempts into attempt_count;

  delete from public.siga_travel_registration_rate_limits
  where window_started_at < now() - interval '1 day';

  return attempt_count <= p_max_attempts;
end;
$$;

revoke all on function public.siga_travel_consume_registration_attempt(text, timestamptz, integer)
  from public, anon, authenticated;
grant execute on function public.siga_travel_consume_registration_attempt(text, timestamptz, integer)
  to service_role;

