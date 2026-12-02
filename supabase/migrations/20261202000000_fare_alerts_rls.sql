-- RLS for public.fare_alerts (Fares Terminal fare-alert signup form).
-- Visitors (anon key) may only INSERT route + email. Nobody using the
-- publishable key can read, update or delete rows. Read signups from the
-- Supabase dashboard or with the service_role key on a server.

alter table public.fare_alerts enable row level security;

-- Start from zero for the browser roles, then grant only what the form needs.
revoke all on table public.fare_alerts from anon, authenticated;
grant insert (route, email) on table public.fare_alerts to anon, authenticated;

drop policy if exists "Public can submit fare alerts" on public.fare_alerts;
create policy "Public can submit fare alerts"
  on public.fare_alerts
  for insert
  to anon, authenticated
  with check (
    char_length(route::text) between 1 and 100
    and char_length(email::text) between 3 and 254
    and email::text ~* '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
  );

-- No SELECT / UPDATE / DELETE policies on purpose: with RLS on, those are denied.
