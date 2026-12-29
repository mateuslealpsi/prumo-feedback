-- Espaço do liderado (aplicado em 07/12/2026 como lid_share + lid_share_protege_resposta).
create table public.lid_share (
  id uuid primary key default gen_random_uuid(),
  lider_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  lider_nome text not null default '' check (length(lider_nome) <= 80),
  lid_ref text not null check (length(lid_ref) <= 60),
  lid_nome text not null default '' check (length(lid_nome) <= 80),
  email text not null check (email = lower(email) and length(email) between 3 and 160),
  tipo text not null check (tipo in ('resumo','pdi','reun','rec')),
  item_id text not null check (length(item_id) <= 60),
  dados jsonb not null default '{}'::jsonb check (pg_column_size(dados) < 60000),
  resposta jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  unique (lider_id, tipo, item_id)
);
create index lid_share_email on public.lid_share(email);
alter table public.lid_share enable row level security;

create function public.meu_email_confirmado() returns text language sql stable security definer set search_path = '' as $$
  select lower(u.email) from auth.users u where u.id = auth.uid() and u.email_confirmed_at is not null and u.confirmation_sent_at is not null
$$;
revoke execute on function public.meu_email_confirmado() from public, anon;
grant execute on function public.meu_email_confirmado() to authenticated;

create policy share_lider_sel on public.lid_share for select to authenticated using (lider_id = (select auth.uid()));
create policy share_lider_ins on public.lid_share for insert to authenticated with check (lider_id = (select auth.uid()));
create policy share_lider_upd on public.lid_share for update to authenticated using (lider_id = (select auth.uid())) with check (lider_id = (select auth.uid()));
create policy share_lider_del on public.lid_share for delete to authenticated using (lider_id = (select auth.uid()));
create policy share_liderado_sel on public.lid_share for select to authenticated using (email = (select public.meu_email_confirmado()));

create function public.lid_share_guard() returns trigger language plpgsql set search_path = '' as $$
begin
  if tg_op = 'INSERT' then
    new.resposta := '{}'::jsonb;
  elsif new.resposta is distinct from old.resposta and coalesce(current_setting('prumo.resp', true), '') <> '1' then
    new.resposta := old.resposta;
  end if;
  if tg_op = 'UPDATE' and (new.lider_id <> old.lider_id) then raise exception 'nao_permitido'; end if;
  if tg_op = 'UPDATE' and new.email <> old.email then new.resposta := '{}'::jsonb; end if;
  new.updated_at := now();
  return new;
end $$;
create trigger lid_share_guard before insert or update on public.lid_share for each row execute function public.lid_share_guard();
revoke execute on function public.lid_share_guard() from public, anon, authenticated;

create function public.responder_share(p_id uuid, p_resp jsonb) returns jsonb language plpgsql security definer set search_path = '' as $$
declare r public.lid_share%rowtype; em text := public.meu_email_confirmado(); nova jsonb;
begin
  if em is null then raise exception 'email_nao_confirmado'; end if;
  select * into r from public.lid_share where id = p_id and email = em for update;
  if r.id is null then raise exception 'sem_acesso'; end if;
  nova := r.resposta;
  if p_resp ? 'ciencia' then nova := nova || jsonb_build_object('ciencia', to_char(now() at time zone 'America/Sao_Paulo','YYYY-MM-DD HH24:MI')); end if;
  if p_resp ? 'comentario' then nova := nova || jsonb_build_object('comentario', left(p_resp->>'comentario', 2000), 'comentario_em', to_char(now() at time zone 'America/Sao_Paulo','YYYY-MM-DD HH24:MI')); end if;
  if p_resp ? 'feitas' and jsonb_typeof(p_resp->'feitas') = 'array' then nova := nova || jsonb_build_object('feitas', (select coalesce(jsonb_agg(left(x,60)),'[]'::jsonb) from (select jsonb_array_elements_text(p_resp->'feitas') x limit 100) s)); end if;
  if p_resp ? 'pauta' and jsonb_typeof(p_resp->'pauta') = 'array' then nova := nova || jsonb_build_object('pauta', (select coalesce(jsonb_agg(left(x,300)),'[]'::jsonb) from (select jsonb_array_elements_text(p_resp->'pauta') x limit 20) s)); end if;
  nova := nova || jsonb_build_object('visto', to_char(now() at time zone 'America/Sao_Paulo','YYYY-MM-DD HH24:MI'));
  perform set_config('prumo.resp', '1', true);
  update public.lid_share set resposta = nova where id = p_id;
  perform set_config('prumo.resp', '', true);
  return nova;
end $$;
revoke execute on function public.responder_share(uuid, jsonb) from public, anon;
grant execute on function public.responder_share(uuid, jsonb) to authenticated;
grant select, insert, update, delete on public.lid_share to authenticated;
