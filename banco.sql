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
-- meu negócio: empréstimos (emp), contas a pagar (conta), produtos (prod) e encomendas (enc); as vendas ficam em bolso
create table banco.neg(id text primary key, kid text not null references banco.kids(id), data jsonb not null);
create index neg_kid on banco.neg(kid);
alter table banco.neg enable row level security;
create table banco.rot(kid text primary key references banco.kids(id), data jsonb not null);
alter table banco.rot enable row level security;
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

-- data AAAA-MM-DD válida, ou null
create function banco.dt(s text) returns text language plpgsql immutable set search_path='' as $$
begin if s is null or s !~ '^20[0-9]{2}-[0-9]{2}-[0-9]{2}$' then return null; end if; perform make_date(substr(s,1,4)::int,substr(s,6,2)::int,substr(s,9,2)::int); return s; exception when others then return null; end $$;
create function banco.wneg(m text, i text, d jsonb, me text, mgr boolean) returns void language plpgsql set search_path='' as $$
declare kd text; ty text; t jsonb; r record; op text:=coalesce(d->>'op',''); p bigint; a bigint; b bigint; c bigint; nm text:=left(btrim(coalesce(d->>'nome','')),40); pg jsonb;
begin
 if m='set' then kd:=case when mgr then d->>'kid' else me end; ty:=d->>'tipo';
 else select * into r from banco.neg where id=i for update; if not found or (not mgr and r.kid<>me) then perform banco.no('Não permitido.',403); end if; kd:=r.kid; t:=r.data; ty:=t->>'tipo'; end if;
 if not exists(select 1 from banco.kids where id=kd and (mgr or data->'neg'='true')) then perform banco.no('Não permitido.',403); end if;
 if ty is null or ty not in('emp','conta','prod','enc') then perform banco.no('Pedido inválido.'); end if;
 if m='set' then
  if ty='emp' and not mgr then perform banco.no('Só o gerente.',403); end if;
  perform pg_advisory_xact_lock(hashtext('banco:neg:'||kd));
  if (select count(*) from banco.neg where kid=kd)>=1000 or (select count(*) from banco.neg where kid=kd and (data->>'at')::bigint>banco.ms()-86400000)>=100 then perform banco.no('Muitos registros hoje. Tente amanhã.',429); end if;
  t:=jsonb_build_object('tipo',ty,'kid',kd,'at',banco.ms()); op:='edita';
 elsif m='delete' then if ty='emp' and not mgr then perform banco.no('Só o gerente.',403); end if; delete from banco.neg where id=i; return;
 elsif m<>'update' then perform banco.no('Pedido inválido.'); end if;
 if op='edita' then
  if nm='' then perform banco.no('Escreva o nome.'); end if; t:=t||jsonb_build_object('nome',nm);
  if ty='emp' then if not mgr then perform banco.no('Só o gerente.',403); end if; if t->>'st'='ok' then perform banco.no('Esse combinado já foi aceito.',409); end if;
   a:=banco.num(d->'val',1,10000000); b:=banco.num(d->'custo',0,10000000); c:=banco.num(d->'n',1,60);
   if a is null or b is null or c is null or a+b<c or banco.dt(d->>'venc') is null then perform banco.no('Confira os valores e a data.'); end if;
   t:=t||jsonb_build_object('val',a,'custo',b,'n',c,'venc',d->>'venc','st','prop','pg','{}'::jsonb);
  elsif ty='conta' then if t ? 'pago' then perform banco.no('Essa conta já foi paga.',409); end if;
   a:=banco.num(d->'amount',1,10000000); if a is null or banco.dt(d->>'venc') is null then perform banco.no('Confira o valor e a data.'); end if;
   t:=t||jsonb_build_object('amount',a,'venc',d->>'venc','quem',left(btrim(coalesce(d->>'quem','')),30),'cat',case when d->>'cat' ~ '^[a-z]{2,12}$' then d->>'cat' else 'outra' end);
  elsif ty='enc' then if t->>'st' in('entregue','canc') then perform banco.no('Essa encomenda já foi encerrada.',409); end if;
   a:=banco.num(d->'q',1,1000); b:=banco.num(d->'u',1,10000000); c:=banco.num(d->'c',0,10000000); p:=case when m='set' then banco.num(d->'pago',0,a*b) else (select coalesce(sum((e->>'v')::bigint),0) from jsonb_array_elements(t->'pgs') e) end;
   if a is null or b is null or c is null or a*b>10000000 or p is null or p>a*b or btrim(coalesce(d->>'pn',''))='' or banco.dt(d->>'venc') is null then perform banco.no('Confira os valores e a data.'); end if;
   t:=t||jsonb_build_object('q',a,'u',b,'c',c,'pn',left(btrim(d->>'pn'),40),'pi',left(coalesce(d->>'pi',''),12),'pp',left(coalesce(d->>'pp',''),40),'det',left(btrim(coalesce(d->>'det','')),80),'venc',d->>'venc');
   if m='set' then t:=t||jsonb_build_object('st','fazer','pgs',case when p>0 then jsonb_build_array(jsonb_build_object('v',p,'at',banco.ms())) else '[]'::jsonb end); end if;
  else a:=banco.num(d->'preco',1,10000000); b:=banco.num(d->'custo',0,10000000); if a is null or b is null then perform banco.no('Confira os valores.'); end if;
   t:=t||jsonb_build_object('preco',a,'custo',b,'ic',case when d->>'ic' ~ '^[a-z]{2,12}$' then d->>'ic' else 'outro' end); end if;
 elsif ty='enc' and op in('etapa','recebe','tira','cancela','volta') then
  p:=(t->>'q')::bigint*(t->>'u')::bigint; c:=(select coalesce(sum((e->>'v')::bigint),0) from jsonb_array_elements(t->'pgs') e);
  if op='volta' then if t->>'st'<>'canc' then perform banco.no('Pedido inválido.'); end if; t:=(t-'dev')||'{"st":"fazer"}';
  elsif t->>'st'='canc' then perform banco.no('Essa encomenda foi cancelada.',409);
  elsif op='etapa' then if coalesce(d->>'st','') not in('fazer','pronta','entregue') then perform banco.no('Pedido inválido.'); end if; t:=(t-'ent')||jsonb_build_object('st',d->>'st'); if d->>'st'='entregue' then t:=t||jsonb_build_object('ent',banco.ms()); end if;
  elsif op='recebe' then a:=banco.num(d->'v',1,p-c); if a is null or jsonb_array_length(t->'pgs')>=50 then perform banco.no('Confira o valor recebido.'); end if; t:=jsonb_set(t,'{pgs}',(t->'pgs')||jsonb_build_object('v',a,'at',banco.ms()));
  elsif op='tira' then if jsonb_array_length(t->'pgs')=0 then perform banco.no('Nada para desfazer.',409); end if; t:=jsonb_set(t,'{pgs}',(t->'pgs')-(-1));
  else if t->>'st'='entregue' then perform banco.no('Essa encomenda já foi entregue.',409); end if; a:=banco.num(d->'v',0,c); if a is null then perform banco.no('Confira o valor devolvido.'); end if; t:=t||jsonb_build_object('st','canc','dev',jsonb_build_object('v',a,'at',banco.ms())); end if;
 elsif ty='conta' and op='paga' then if t ? 'pago' then perform banco.no('Essa conta já foi paga.',409); end if; t:=t||jsonb_build_object('pago',banco.ms(),'bolso',coalesce(d->'bolso'='true',false));
 elsif ty='conta' and op='desfaz' then t:=t-'pago'-'bolso';
 elsif ty='emp' and op in('aceita','conversa') then if mgr or t->>'st'='ok' then perform banco.no('Não permitido.',403); end if; t:=t||jsonb_build_object('st',case when op='aceita' then 'ok' else 'conv' end,'ac',banco.ms());
 elsif ty='emp' and op in('paga','confirma','desfaz') then
  p:=banco.num(d->'p',1,(t->>'n')::numeric); if p is null or t->>'st'<>'ok' then perform banco.no('Pedido inválido.'); end if; pg:=t#>array['pg',p::text];
  if op='paga' then if pg is not null then perform banco.no('Essa parcela já foi paga.',409); end if; pg:=jsonb_build_object('at',banco.ms(),'bolso',coalesce(d->'bolso'='true',false)); if mgr then pg:=pg||jsonb_build_object('ok',banco.ms()); end if;
  elsif op='confirma' then if not mgr then perform banco.no('Só o gerente.',403); end if; if pg is null or pg ? 'ok' then perform banco.no('Nada para confirmar.',409); end if; pg:=pg||jsonb_build_object('ok',banco.ms());
  else if pg is null or (pg ? 'ok' and not mgr) then perform banco.no('Não permitido.',403); end if; pg:=null; end if;
  t:=jsonb_set(t,'{pg}',case when pg is null then (t->'pg')-(p::text) else (t->'pg')||jsonb_build_object(p::text,pg) end);
 else perform banco.no('Pedido inválido.'); end if;
 if m='set' then insert into banco.neg values(banco.token(12),kd,t); else update banco.neg set data=t where id=i; end if;
end $$;

create function banco.hm(s text) returns text language sql immutable set search_path='' as $$ select case when s ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' then s end $$;
-- rotina: confere uma atividade (x) e devolve só os campos aceitos
create function banco.rat(x jsonb, hj text) returns jsonb language plpgsql set search_path='' as $$
declare nm text:=left(btrim(coalesce(x->>'n','')),30); ds jsonb;
begin
 if jsonb_typeof(x->'ds')='array' then select jsonb_agg(v order by v) into ds from (select distinct (e#>>'{}')::int v from jsonb_array_elements(x->'ds') e where e#>>'{}' ~ '^[0-6]$') q; end if;
 if nm='' or ds is null or coalesce(x->>'t','') not in('estudo','dever','curso','casa','loja','lazer','comer','banho','dormir') or coalesce(x->>'ph','') not in('f','a') or banco.hm(x->>'h') is null or banco.hm(x->>'f') is null or x->>'f'<x->>'h' or (x->>'f'=x->>'h' and x->>'t'<>'dormir') then perform banco.no('Confira o nome, o horário e os dias.'); end if;
 return jsonb_build_object('id',banco.token(6),'t',x->>'t','n',nm,'ph',x->>'ph','hi',jsonb_build_array(jsonb_build_object('de',hj,'h',x->>'h','f',x->>'f','ds',ds)));
end $$;
create function banco.wrot(m text, i text, d jsonb, me text, mgr boolean) returns void language plpgsql set search_path='' as $$
declare kd text:=case when mgr then i else me end; op text:=coalesce(d->>'op',''); hj text:=banco.dt(d->>'hj'); t jsonb; a jsonb; x jsonb; h jsonb; n int; k int; y jsonb; lim text;
begin
 if m<>'update' or not exists(select 1 from banco.kids where id=kd and (mgr or data->'rot'='true')) then perform banco.no('Não permitido.',403); end if;
 perform pg_advisory_xact_lock(hashtext('banco:rot:'||kd));
 select data into t from banco.rot where kid=kd;
 t:=coalesce(t,'{"at":[],"dia":{},"aula":{},"cfg":{"mf":60,"ma":60,"dorme":"21:30","loja":120,"fds":false}}'::jsonb);
 if op in('at','tira','feito','modelo') and (hj is null or abs(hj::date-current_date)>1) then perform banco.no('Confira a data do aparelho.'); end if;
 if op in('at','tira','feito') and d ? 'id' then select e.ordinality-1,e.value into k,a from jsonb_array_elements(t->'at') with ordinality e where e.value->>'id'=d->>'id'; if a is null or (a ? 'fim' and op<>'feito') then perform banco.no('Essa atividade não existe mais.',409); end if; end if;
 if op='at' then
  if a is null then
   if jsonb_array_length(t->'at')>=200 or (select count(*) from jsonb_array_elements(t->'at') e where not e ? 'fim')>=50 then perform banco.no('A rotina já tem atividades demais.',429); end if;
   t:=jsonb_set(t,'{at}',(t->'at')||banco.rat(d,hj));
  else x:=banco.rat(d||jsonb_build_object('t',a->'t','ph',a->'ph'),hj); y:=x#>'{hi,0}'; h:=a->'hi'; n:=jsonb_array_length(h);
   if (h->(n-1))-'de'<>y-'de' then if h->(n-1)->>'de'>=hj then h:=h-(n-1); end if; h:=h||y; if jsonb_array_length(h)>40 then h:=h-0; end if; end if;
   t:=jsonb_set(t,array['at',k::text],a||jsonb_build_object('n',x->'n','hi',h)); end if;
 elsif op='tira' then if a is null then perform banco.no('Pedido inválido.'); end if;
  if a#>>'{hi,0,de}'>=hj then t:=jsonb_set(t,'{at}',(t->'at')-k); else t:=jsonb_set(t,array['at',k::text],a||jsonb_build_object('fim',hj)); end if;
 elsif op='modelo' then x:=d->'ats';
  if jsonb_typeof(x)<>'array' or jsonb_array_length(x) not between 1 and 15 or exists(select 1 from jsonb_array_elements(t->'at') e where not e ? 'fim' and e->>'ph'=x#>>'{0,ph}') then perform banco.no('Você já tem uma rotina.',409); end if;
  select jsonb_agg(banco.rat(e,hj)) into y from jsonb_array_elements(x) e; t:=jsonb_set(t,'{at}',(t->'at')||y);
 elsif op='feito' then if a is null then perform banco.no('Pedido inválido.'); end if;
  x:=coalesce(t#>array['dia',hj],'{}'); h:=coalesce(x->'f','{}');
  if d->'v'='true' then if banco.hm(d->>'hr') is null then perform banco.no('Pedido inválido.'); end if; h:=h||jsonb_build_object(a->>'id',d->>'hr'); else h:=h-(a->>'id'); end if;
  x:=jsonb_build_object('f',h); if d->'ok'='true' then x:=x||'{"ok":1}'; end if; lim:=(hj::date-100)::text;
  select coalesce(jsonb_object_agg(e.key,case when e.key<lim then '{"ok":1}'::jsonb else e.value end),'{}') into y from jsonb_each((t->'dia')||jsonb_build_object(hj,x)) e where e.key>=lim or e.value ? 'ok';
  t:=jsonb_set(t,'{dia}',y);
 elsif op='aula' then
  if (d->>'ini' is not null and banco.dt(d->>'ini') is null) or (d->>'fim' is not null and banco.dt(d->>'fim') is null) or banco.hm(d->>'sai') is null or jsonb_typeof(d->'hor')<>'array' or jsonb_typeof(d->'gr')<>'array' then perform banco.no('Confira as datas e os horários.'); end if;
  n:=jsonb_array_length(d->'hor'); if n not between 1 and 10 or jsonb_array_length(d->'gr')<>n or exists(select 1 from jsonb_array_elements_text(d->'hor') e where banco.hm(e) is null) or exists(select 1 from jsonb_array_elements(d->'gr') e where case when jsonb_typeof(e)='array' then jsonb_array_length(e)<>5 else true end) then perform banco.no('Confira os horários das aulas.'); end if;
  select jsonb_agg((select jsonb_agg(left(btrim(coalesce(c,'')),12) order by p) from jsonb_array_elements_text(e.value) with ordinality z(c,p)) order by e.ordinality) into y from jsonb_array_elements(d->'gr') with ordinality e;
  t:=jsonb_set(t,'{aula}',jsonb_build_object('ini',d->>'ini','fim',d->>'fim','sai',d->>'sai','hor',d->'hor','gr',y));
 elsif op='visto' then if t ? 'rec' then t:=jsonb_set(t,'{rec,v}','true'); end if;
 elsif op='cfg' and mgr then
  if banco.num(d->'mf',0,300) is null or banco.num(d->'ma',0,300) is null or banco.num(d->'loja',15,600) is null or banco.hm(d->>'dorme') is null then perform banco.no('Confira os limites.'); end if;
  t:=jsonb_set(t,'{cfg}',jsonb_build_object('mf',banco.num(d->'mf',0,300),'ma',banco.num(d->'ma',0,300),'loja',banco.num(d->'loja',15,600),'dorme',d->>'dorme','fds',coalesce(d->'fds'='true',false)));
 elsif op='zera' and mgr then t:=t||'{"at":[],"dia":{}}'::jsonb;
 elsif op='recado' and mgr and coalesce(d->>'r','') in('parabens','continue','orgulho') then t:=t||jsonb_build_object('rec',jsonb_build_object('r',d->>'r','at',banco.ms()));
 else perform banco.no('Pedido inválido.'); end if;
 insert into banco.rot values(kd,t) on conflict(kid) do update set data=excluded.data;
end $$;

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
 elsif col='neg' then perform banco.wneg(m,i,d,me,mgr);
 elsif col='rot' then perform banco.wrot(m,i,d,me,mgr);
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
    t:=t||jsonb_build_object('amount',am,'cat',d->>'cat','note',left(btrim(coalesce(d->>'note','')),40));
    x:=d->'venda'; if ty='in' and jsonb_typeof(x)='object' then
     if banco.num(x->'q',1,1000) is null or banco.num(x->'c',0,10000000) is null or btrim(coalesce(x->>'n',''))='' then perform banco.no('Venda inválida.'); end if;
     t:=t||jsonb_build_object('venda',jsonb_build_object('q',banco.num(x->'q',1,1000),'c',banco.num(x->'c',0,10000000),'n',left(btrim(x->>'n'),40),'i',left(coalesce(x->>'i',''),12),'p',left(coalesce(x->>'p',''),40))); end if; end if;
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
  if banco.num(d->'seenNeg',0,9e15) is not null then t:=t||jsonb_build_object('seenNeg',banco.num(d->'seenNeg',0,9e15)); end if;
  if mgr then
   if jsonb_typeof(d->'neg')='boolean' then t:=t||jsonb_build_object('neg',d->'neg'); end if;
   if jsonb_typeof(d->'rot')='boolean' then t:=t||jsonb_build_object('rot',d->'rot'); end if;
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
   'rot',(select coalesce(jsonb_agg(q.data||jsonb_build_object('kid',q.kid)),'[]') from banco.rot q where mgr or q.kid=s.kid),
   'neg',(select coalesce(jsonb_agg(q.data||jsonb_build_object('id',q.id)),'[]') from banco.neg q where mgr or q.kid=s.kid),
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
