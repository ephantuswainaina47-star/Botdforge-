// Same as db/schema.sql. Tables are created automatically on first use.
export default `
create table if not exists users (
  id uuid primary key default gen_random_uuid(),
  email text unique,
  password_hash text,
  google_id text unique,
  email_verified boolean not null default false,
  full_name text,
  referral_code text,
  role text not null default 'user',
  failed_logins int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now()
);
create table if not exists sessions (
  session_hash text primary key,
  user_id uuid not null references users(id) on delete cascade,
  expires_at timestamptz not null
);
create table if not exists deriv_connections (
  user_id uuid primary key references users(id) on delete cascade,
  deriv_account_id text not null unique,
  account_type text,
  connected boolean not null default true,
  updated_at timestamptz not null default now()
);
create table if not exists deriv_tokens (
  user_id uuid primary key references users(id) on delete cascade,
  access_token_encrypted text not null,
  expires_at timestamptz not null,
  updated_at timestamptz not null default now()
);
create table if not exists ai_access (
  user_id uuid primary key references users(id) on delete cascade,
  unlocked boolean not null default false
);
create table if not exists sites (
  id text primary key,
  user_id uuid not null references users(id) on delete cascade,
  subdomain text not null unique,
  data text not null
);
create table if not exists commissions (
  site_id text not null references sites(id) on delete cascade,
  month text not null,
  total_cents bigint not null check (total_cents >= 0),
  paid boolean not null default false,
  primary key (site_id, month)
);
`;
