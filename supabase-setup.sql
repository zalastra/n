-- ZALASTRA Login Setup — Supabase SQL Editor me ye poora chalao (ek baar)
create extension if not exists pgcrypto;

create table if not exists public.users (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  email text unique not null,
  password_hash text not null,
  email_verified boolean not null default false,
  otp_hash text,
  otp_purpose text,
  otp_expires timestamptz,
  otp_sent_at timestamptz,
  otp_attempts int not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.purchases (
  id uuid primary key default gen_random_uuid(),
  email text not null,
  order_id text,
  payment_id text unique,
  amount_paise int,
  items jsonb,
  created_at timestamptz not null default now()
);

-- Bahar wala koi data na padh sake; server ki service_role key hi chalegi
alter table public.users enable row level security;
alter table public.purchases enable row level security;

-- ZALASTRAA live products: admin panel changes sab visitors ko dikhte hain
create table if not exists public.products (
  id text primary key,
  title text not null unique,
  price int not null check (price > 0),
  description text,
  category text,
  image text,
  download_url text,
  updated_at timestamptz not null default now()
);
alter table public.products enable row level security;

-- Refund/chargeback par download band karne ke liye (ek baar chalao)
alter table public.purchases add column if not exists status text not null default 'paid';
