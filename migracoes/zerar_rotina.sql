do $mig$
declare w text:=pg_get_functiondef('banco.wrot(text,text,jsonb,text,boolean)'::regprocedure);
begin
 w:=replace(w,$a$ elsif op='recado' and mgr and$a$,$b$ elsif op='zera' and mgr then t:=t||'{"at":[],"dia":{}}'::jsonb;
 elsif op='recado' and mgr and$b$);
 execute w; revoke all on all functions in schema banco from public;
 if (select md5(prosrc) from pg_proc where oid='banco.wrot(text,text,jsonb,text,boolean)'::regprocedure)<>'c6947ff0a29d9aea581331d640b7bae9' then raise exception 'codigo diferente do testado'; end if;
end $mig$;
