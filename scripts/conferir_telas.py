"""Abre todas as telas do GTR (sem parâmetros) como Administrador e aponta as que dão erro.

Uso (na pasta do GTR, com o .env da unidade), depois de atualizar o banco:
    venv/bin/python scripts/conferir_telas.py
No Docker:
    docker compose exec web python scripts/conferir_telas.py

Só faz leituras (GET), sem passar pelo navegador e sem alterar dados.
Telas que dependem de serviço externo (Salutem) ou que encerram a sessão são puladas.
"""
import os
import sys
import time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
os.chdir(RAIZ)

import app as A  # noqa: E402

PULAR = ('logout', 'salutem', 'static', 'ping')

with A.app.app_context():
    cur = A.mysql.connection.cursor()
    cur.execute("""SELECT u.id, u.usuario, p.id FROM usuarios u JOIN perfis p ON p.id = u.perfil_id
                   WHERE p.chave = 'admin' ORDER BY u.id LIMIT 1""")
    adm = cur.fetchone()
    cur.close()
if not adm:
    print('Nenhum usuário Administrador encontrado (rode antes scripts/atualizar_banco.py).')
    sys.exit(1)

c = A.app.test_client()
with c.session_transaction() as s:
    s.update({'usuario_id': adm[0], 'usuario_nome': adm[1], 'usuario_perfil': 'admin', 'perfil_id': adm[2],
              'ult': time.time()})

rotas = sorted({r.rule for r in A.app.url_map.iter_rules()
                if 'GET' in r.methods and not r.arguments and not any(p in r.endpoint for p in PULAR)})
erros = []
for rota in rotas:
    try:
        st = c.get(rota).status_code
    except Exception as e:
        st = f'exceção: {e}'
    if not isinstance(st, int) or st >= 500:
        erros.append((rota, st))
        print(f'  ERRO  {rota} -> {st}')

print(f'\n{len(rotas) - len(erros)} de {len(rotas)} telas abriram sem erro (usuário {adm[1]}).')
sys.exit(1 if erros else 0)
