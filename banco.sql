-- Banco Futuro: dados em schema fechado; a página só alcança a função public.banco.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema banco;
revoke all on schema banco from public;
create table banco.meta(k text primary key, v text not null);
create table banco.kids(id text primary key, ord int unique not null, data jsonb not null, pin text, photo text);
create table banco.tx(id text primary key, kid text not null references banco.kids(id), data jsonb not null);
create index tx_kid on banco.tx(kid);
-- dinheiro que fica com a criança, fora do banco: ela anota, edita e apaga sozinha
create table banco.bolso(id text primary key, kid text not null references banco.kids(id), data jsonb not null);
create index bolso_kid on banco.bolso(kid);
alter table banco.bolso enable row level security;
create table banco.devices(h text primary key, at timestamptz not null default now());
create table banco.sessions(h text primary key, dev text not null references banco.devices(h) on delete cascade, role text not null, kid text references banco.kids(id), exp timestamptz not null);
create index sessions_dev on banco.sessions(dev);
create index sessions_kid on banco.sessions(kid);
create table banco.tries(k text primary key, n int not null default 0, locks int not null default 0, until timestamptz not null default '-infinity');
alter table banco.meta enable row level security;
alter table banco.kids enable row level security;
alter table banco.tx enable row level security;
alter table banco.devices enable row level security;
alter table banco.sessions enable row level security;
alter table banco.tries enable row level security;

create function banco.token(n int) returns text language sql set search_path='' as $$ select rtrim(translate(encode(extensions.gen_random_bytes(n),'base64'),E'+/\n','-_'),'=') $$;
create function banco.h(s text) returns text language sql immutable set search_path='' as $$ select encode(extensions.digest(s,'sha256'),'hex') $$;
create function banco.hash(s text) returns text language sql set search_path='' as $$ select extensions.crypt(s,extensions.gen_salt('bf',10)) $$;
create function banco.meta(x text) returns text language sql stable set search_path='' as $$ select v from banco.meta where k=x $$;
create function banco.no(msg text, code int default 400) returns void language plpgsql set search_path='' as $$ begin raise exception '%',msg using errcode='BS001',detail=code::text; end $$;
create function banco.ms() returns bigint language sql set search_path='' as $$ select floor(extract(epoch from clock_timestamp())*1000)::bigint $$;
-- inteiro JSON dentro do intervalo, ou null
create function banco.num(j jsonb, lo numeric, hi numeric) returns bigint language plpgsql immutable set search_path='' as $$
declare n numeric; begin if j is null or jsonb_typeof(j)<>'number' then return null; end if; n:=(j#>>'{}')::numeric; if n<>trunc(n) or n<lo or n>hi then return null; end if; return n::bigint; end $$;
-- trava a chave durante a transação: tentativas em paralelo entram em fila
create function banco.gate(x text) returns void language plpgsql set search_path='' as $$
declare u timestamptz; begin perform pg_advisory_xact_lock(hashtext('banco:'||x)); select until into u from banco.tries where k=x;
 if u>clock_timestamp() then perform banco.no('Muitas tentativas. Espere '||ceil(extract(epoch from u-clock_timestamp())/60)||' min ou fale com o gerente.',429); end if; end $$;
create function banco.fail(x text, msg text, lim int default 5) returns jsonb language plpgsql set search_path='' as $$
begin insert into banco.tries(k,n) values(x,1) on conflict(k) do update set n=banco.tries.n+1;
 update banco.tries set n=0,locks=locks+1,until=clock_timestamp()+interval '15 min'*power(2,least(6,locks)) where k=x and n>=lim;
 return jsonb_build_object('erro',msg,'code',403); end $$;
create function banco.login(dv text, r text, kd text) returns text language plpgsql set search_path='' as $$
declare t text:=banco.token(24); begin insert into banco.sessions values(banco.h(t),dv,r,kd,now()+interval '30 min'); return t; end $$;

create function banco.write(m text, path text, d jsonb, me text, mgr boolean, sh text) returns void language plpgsql set search_path='' as $$
declare col text:=split_part(path,'/',1); i text:=substr(path,length(split_part(path,'/',1))+2); kd text; ty text; am bigint; t jsonb; r record; x jsonb; ok boolean;
begin
 if col='tx' and m='set' then
  kd:=case when mgr then d->>'kid' else me end; if not exists(select 1 from banco.kids where id=kd) then perform banco.no('Conta inválida.'); end if;
  ty:=d->>'type'; am:=banco.num(d->'amount',1,10000000);
  if am is null or ty is null or ty not in('dep','plant','use') then perform banco.no('Valor inválido.'); end if;
  if not mgr then
   perform pg_advisory_xact_lock(hashtext('banco:tx:'||kd));
   if (select count(*) from banco.tx where kid=kd and data->>'status'='wait')>=20 then perform banco.no('Já há muitos pedidos esperando o gerente.',409); end if;
   if (select count(*) from banco.tx where kid=kd and (data->>'at')::bigint>banco.ms()-86400000)>=200 then perform banco.no('Muitos lançamentos hoje. Tente amanhã.',429); end if;
  end if;
  t:=jsonb_build_object('kid',kd,'type',ty,'amount',am,'at',banco.ms(),'status',case when ty='plant' or (mgr and ty='dep') then 'ok' else 'wait' end);
  if ty='dep' then t:=t||jsonb_build_object('to',case when d->>'to'='wallet' then 'wallet' else 'garden' end); if d->'bolso'='true' then t:=t||'{"bolso":true}'; end if; end if;
  if ty='use' then if coalesce(d->>'why','') not in('preciso','quero','presentear','doar','sonho') then perform banco.no('Escolha o motivo.'); end if;
   t:=t||jsonb_build_object('why',d->>'why','note',left(btrim(coalesce(d->>'note','')),40)); end if;
  insert into banco.tx values(banco.token(12),kd,t);
 elsif col='tx' then
  select * into r from banco.tx where id=i for update;
  if not found or (not mgr and (r.kid<>me or r.data->>'status'<>'wait' or m<>'delete')) then perform banco.no('Não permitido.',403); end if;
  if m='delete' then delete from banco.tx where id=i;
  elsif m='update' then t:=r.data;
   if d->>'status'='ok' and t->>'status'='wait' then t:=t||jsonb_build_object('status','ok','at',banco.ms()); end if;
   if d->>'why' in('preciso','quero') and t->>'type'='use' then t:=t||jsonb_build_object('why',d->>'why'); end if;
   update banco.tx set data=t where id=i;
  else perform banco.no('Pedido inválido.'); end if;
 elsif col='bolso' then
  if m='set' then kd:=case when mgr then d->>'kid' else me end; if not exists(select 1 from banco.kids where id=kd) then perform banco.no('Conta inválida.'); end if;
   perform pg_advisory_xact_lock(hashtext('banco:bolso:'||kd));
   if (select count(*) from banco.bolso where kid=kd)>=5000 or (select count(*) from banco.bolso where kid=kd and (data->>'at')::bigint>banco.ms()-86400000)>=200 then perform banco.no('Muitas anotações hoje. Tente amanhã.',429); end if;
   ty:=d->>'type'; if ty is null or ty not in('in','out','ok') then perform banco.no('Pedido inválido.'); end if;
   t:=jsonb_build_object('kid',kd,'type',ty,'at',banco.ms());
  else select * into r from banco.bolso where id=i for update;
   if not found or (not mgr and r.kid<>me) then perform banco.no('Não permitido.',403); end if; t:=r.data; ty:=t->>'type'; kd:=r.kid;
  end if;
  if m='delete' then delete from banco.bolso where id=i;
  elsif m in('set','update') then
   if ty='ok' then t:=t||'{"amount":0}';
   else am:=banco.num(d->'amount',1,10000000); if am is null then perform banco.no('Valor inválido.'); end if;
    if coalesce(d->>'cat','') !~ '^[a-z]{2,12}$' then perform banco.no('Escolha uma categoria.'); end if;
    t:=t||jsonb_build_object('amount',am,'cat',d->>'cat','note',left(btrim(coalesce(d->>'note','')),40)); end if;
   if m='set' then insert into banco.bolso values(banco.token(12),kd,t); else update banco.bolso set data=t where id=i; end if;
  else perform banco.no('Pedido inválido.'); end if;
 elsif col='kids' and m='update' then
  if not mgr and i<>me then perform banco.no('Não permitido.',403); end if;
  select * into r from banco.kids where id=i for update; if not found then perform banco.no('Conta inválida.'); end if; t:=r.data;
  if d ? 'goal' then x:=d->'goal';
   if jsonb_typeof(x)='null' then t:=t||'{"goal":null}';
   else am:=banco.num(x->'price',1,100000000); if am is null then perform banco.no('Valor inválido.'); end if;
    t:=t||jsonb_build_object('goal',jsonb_build_object('icon',case when x->>'icon' in('bola','bici','livro','urso','pres') then x->>'icon' else 'pres' end,'name',coalesce(nullif(left(btrim(x->>'name'),30),''),'Sonho'),'price',am)); end if;
  end if;
  if banco.num(d->'seen',0,9e15) is not null then t:=t||jsonb_build_object('seen',banco.num(d->'seen',0,9e15)); end if;
  if banco.num(d->'seenUse',0,9e15) is not null then t:=t||jsonb_build_object('seenUse',banco.num(d->'seenUse',0,9e15)); end if;
  if mgr then
   if d ? 'name' then t:=t||jsonb_build_object('name',coalesce(nullif(left(btrim(d->>'name'),30),''),t->>'name')); end if;
   if d ? 'mode' then t:=t||jsonb_build_object('mode',case when d->>'mode'='numeros' then 'numeros' else 'visual' end); end if;
   if d ? 'rules' then x:=d->'rules'; if jsonb_typeof(x)<>'array' or jsonb_array_length(x) not between 1 and 500 then perform banco.no('Regra inválida.'); end if;
    for x in select * from jsonb_array_elements(d->'rules') loop
     ok:=jsonb_typeof(x)='object' and banco.num(x->'from',0,9e15) is not null and banco.num(x->'cap',0,1e9) is not null and coalesce(jsonb_typeof(x->'cpd'),'')='number';
     if ok then ok:=(x->>'cpd')::numeric between 0 and 100; end if; if not ok then perform banco.no('Regra inválida.'); end if; end loop;
    t:=t||jsonb_build_object('rules',(select jsonb_agg(jsonb_build_object('from',e->'from','cpd',e->'cpd','cap',e->'cap') order by o) from jsonb_array_elements(d->'rules') with ordinality q(e,o))); end if;
   if d ? 'photo' then if jsonb_typeof(d->'photo')='null' then update banco.kids set photo=null where id=i;
    else if length(d->>'photo')>200000 or d->>'photo' !~ '^data:image/jpeg;base64,[A-Za-z0-9+/=]+$' then perform banco.no('Foto inválida.'); end if; update banco.kids set photo=d->>'photo' where id=i; end if; end if;
   if d ? 'pin' then if coalesce(d->>'pin','') !~ '^[0-9]{4}$' then perform banco.no('A senha precisa ter 4 números.'); end if;
    update banco.kids set pin=banco.hash(d->>'pin') where id=i; delete from banco.tries where k='acc:'||i; delete from banco.sessions where kid=i; end if;
  end if;
  update banco.kids set data=t where id=i;
 elsif mgr and col='kids' and m='set' then
  select coalesce(max(ord),-1)+1 into am from banco.kids; if am>19 then perform banco.no('Limite de contas.'); end if;
  insert into banco.kids(id,ord,data) values('k'||banco.token(6),am,'{"name":"Nova conta","mode":"visual","rules":[{"from":0,"cpd":2,"cap":0}],"goal":null,"seen":0,"seenUse":0}');
 elsif mgr and col='config' and m='update' then
  if octet_length(coalesce(d->>'code','')) not between 8 and 72 then perform banco.no('Use de 8 a 72 caracteres.'); end if;
  update banco.meta set v=banco.hash(d->>'code') where k='gerente'; delete from banco.sessions where role='mgr' and h<>sh;
 else perform banco.no('Não permitido.',403); end if;
 update banco.meta set v=(v::bigint+1)::text where k='rev';
end $$;

create function public.banco(a text, d jsonb default '{}', dev text default '', ses text default '') returns jsonb
language plpgsql security definer set search_path='' as $$
declare dh text:=banco.h(coalesce(dev,'')); sh text:=banco.h(coalesce(ses,'')); setup boolean:=banco.meta('gerente') is null; okd boolean; s record; mgr boolean; k record; t text; c int; det text; rv bigint;
begin
 if length(d::text)>400000 or jsonb_typeof(d)<>'object' then return '{"erro":"Pedido inválido.","code":400}'; end if;
 okd:=not setup and exists(select 1 from banco.devices where h=dh);
 delete from banco.sessions where exp<now();
 select role,kid into s from banco.sessions where h=sh and banco.sessions.dev=dh and okd;
 mgr:=coalesce(s.role='mgr',false);
 if a='status' then return jsonb_build_object('setup',setup,'device',okd,'ses',case when s.role is not null then jsonb_build_object('role',s.role,'kid',s.kid) end);
 elsif a='setup' then
  perform pg_advisory_xact_lock(hashtext('banco:setup'));
  if banco.meta('gerente') is not null then perform banco.no('O banco já foi aberto.',409); end if;
  if banco.meta('abertura') is distinct from banco.h(coalesce(d->>'token','')) then perform banco.no('Link de abertura inválido.',403); end if;
  if octet_length(coalesce(d->>'pw','')) not between 8 and 72 then perform banco.no('A senha do gerente precisa ter de 8 a 72 caracteres.'); end if;
  insert into banco.meta values('gerente',banco.hash(d->>'pw')),('convite',banco.token(18)),('rev','1'); delete from banco.meta where banco.meta.k='abertura';
  t:=banco.token(24); insert into banco.devices(h) values(banco.h(t)); return jsonb_build_object('dev',t,'ses',banco.login(banco.h(t),'mgr',null));
 elsif a='invite' then
  if setup then perform banco.no('O banco ainda não foi aberto.',409); end if;
  if banco.h(coalesce(d->>'code',''))<>banco.h(banco.meta('convite')) then perform banco.no('Convite inválido. Peça um novo ao gerente.',403); end if;
  if (select count(*) from banco.devices)>=50 then delete from banco.devices where h=(select h from banco.devices order by at limit 1); end if;
  t:=banco.token(24); insert into banco.devices(h) values(banco.h(t)); return jsonb_build_object('dev',t);
 end if;
 if not okd then perform banco.no('Aparelho sem convite.',401); end if;
 if a='who' or a='login' then
  if coalesce(d->>'acc','') ~ '^[0-9]{1,4}$' then select * into k from banco.kids where ord=(d->>'acc')::int-1; else select * into k from banco.kids where false; end if;
  if a='who' then if k.id is null then perform banco.no('Conta não encontrada. Confira o número.',404); end if;
   return jsonb_build_object('first',split_part(k.data->>'name',' ',1),'photo',k.photo,'order',k.ord,'pin',k.pin is not null); end if;
  if k.id is null or k.pin is null then perform banco.no('Fale com o gerente para criar sua senha.',403); end if;
  perform banco.gate('acc:'||k.id);
  if extensions.crypt(coalesce(d->>'pin',''),k.pin)<>k.pin then return banco.fail('acc:'||k.id,'Senha errada. Tente de novo.'); end if;
  delete from banco.tries where banco.tries.k='acc:'||k.id; delete from banco.sessions where h=sh;
  return jsonb_build_object('kid',k.id,'ses',banco.login(dh,'kid',k.id));
 elsif a='mlogin' then
  perform banco.gate('mgr'); t:=banco.meta('gerente');
  if octet_length(coalesce(d->>'pw',''))>72 or extensions.crypt(coalesce(d->>'pw',''),t)<>t then return banco.fail('mgr','Senha do gerente errada.'); end if;
  delete from banco.tries where banco.tries.k='mgr'; delete from banco.sessions where h=sh; return jsonb_build_object('ses',banco.login(dh,'mgr',null));
 elsif a='logout' then delete from banco.sessions where h=sh; return '{"ok":1}';
 end if;
 if s.role is null then perform banco.no('Entre na conta de novo.',401); end if;
 update banco.sessions set exp=now()+interval '30 min' where h=sh;
 if a='state' then rv:=banco.meta('rev')::bigint;
  if banco.num(d->'rev',0,9e15)=rv then return '{"same":1}'; end if;
  return jsonb_build_object('rev',rv,'convite',case when mgr then banco.meta('convite') end,
   'kids',(select coalesce(jsonb_agg(q.data||jsonb_build_object('id',q.id,'order',q.ord,'pin',q.pin is not null,'photo',q.photo) order by q.ord),'[]') from banco.kids q where mgr or q.id=s.kid),
   'bolso',(select coalesce(jsonb_agg(q.data||jsonb_build_object('id',q.id)),'[]') from banco.bolso q where mgr or q.kid=s.kid),
   'tx',(select coalesce(jsonb_agg(q.data||jsonb_build_object('id',q.id)),'[]') from banco.tx q where mgr or q.kid=s.kid));
 elsif a='convite' then if not mgr then perform banco.no('Só o gerente.',403); end if;
  update banco.meta set v=banco.token(18) where banco.meta.k='convite'; delete from banco.devices where h<>dh; update banco.meta set v=(v::bigint+1)::text where banco.meta.k='rev'; return '{"ok":1}';
 elsif a='write' then perform banco.write(d->>'m',coalesce(d->>'path',''),case when jsonb_typeof(d->'d')='object' then d->'d' else '{}' end,s.kid,mgr,sh); return '{"ok":1}';
 end if;
 return '{"erro":"Pedido inválido.","code":400}';
exception when sqlstate 'BS001' then get stacked diagnostics det=pg_exception_detail; return jsonb_build_object('erro',sqlerrm,'code',det::int);
end $$;
revoke all on all functions in schema banco from public;
revoke all on function public.banco(text,jsonb,text,text) from public, authenticated;
grant execute on function public.banco(text,jsonb,text,text) to anon;
