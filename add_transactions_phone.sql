-- Add phone to transaction history for refund tracking.
-- Run this once in Supabase SQL Editor.

alter table public.transactions
  add column if not exists phone text;

create index if not exists idx_transactions_phone
  on public.transactions(phone);

-- If your transactions table has a status CHECK constraint, replace it so
-- refund rows can be inserted. Existing rows are not revalidated.
do $$
declare
  status_constraint text;
begin
  select conname
    into status_constraint
  from pg_constraint
  where conrelid = 'public.transactions'::regclass
    and contype = 'c'
    and pg_get_constraintdef(oid) ilike '%status%'
  limit 1;

  if status_constraint is not null then
    execute format('alter table public.transactions drop constraint %I', status_constraint);
  end if;
end $$;

alter table public.transactions
  add constraint transactions_status_check
  check (status in ('success', 'play', 'failed', 'pending', 'topup', 'buycard', 'refund'))
  not valid;
