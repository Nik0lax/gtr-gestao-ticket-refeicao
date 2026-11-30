"""Atualiza o banco de uma unidade para a versão atual do GTR, de uma vez só.

Uso (na pasta do GTR, com o .env da unidade):
    venv/bin/python scripts/atualizar_banco.py --verificar   # só confere; não altera nada
    venv/bin/python scripts/atualizar_banco.py               # aplica as mudanças de estrutura

No Docker:
    docker compose exec web python scripts/atualizar_banco.py --verificar

O que faz:
  * confere servidor de banco (precisa ser MariaDB 10.3+), permissões, dependências e pastas;
  * conta as linhas de todas as tabelas ANTES;
  * cria/ajusta tabelas e colunas novas (as mesmas rotinas init_* que o GTR roda sozinho, mas todas de uma vez,
    na ordem certa, antes de alguém usar o sistema);
  * conta DEPOIS e para com erro se alguma tabela que já existia perdeu linhas;
  * registra a versão aplicada na tabela gtr_versao.
Pode rodar mais de uma vez: tudo é idempotente.
"""
import os
import shutil
import subprocess
import sys
from datetime import datetime

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
sys.path.insert(0, RAIZ)
os.chdir(RAIZ)

VERIFICAR = '--verificar' in sys.argv

# ordem: tabelas-base antes das que dependem delas (fase2 depende de dispensa_tables; perfis converte usuarios.perfil)
ROTINAS = ['init_seguranca', 'init_politica_senha', 'init_auditoria', 'init_backups', 'init_perfis',
           'init_grupos_table', 'init_custos_historico_table', 'init_visitante_limites',
           'init_escalas', 'init_escala_extra', 'init_extra_declarado', 'init_cardapio_catalogo',
           'init_dispensa_tables', 'init_dispensa_fase2', 'init_dispensa_etiquetas',
           'init_dispensa_correcoes', 'init_dispensa_fechamentos']

problemas, avisos = [], []


def ok(msg):
    print(f'  ok    {msg}')


def aviso(msg):
    avisos.append(msg)
    print(f'  AVISO {msg}')


def erro(msg):
    problemas.append(msg)
    print(f'  ERRO  {msg}')


def versao_codigo():
    try:
        r = subprocess.run(['git', 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            return r.stdout.strip()
    except Exception:
        pass
    return 'desconhecida'


def contagens(cur):
    cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() "
                "AND table_type = 'BASE TABLE'")
    out = {}
    for (t,) in cur.fetchall():
        cur.execute(f'SELECT COUNT(*) FROM `{t}`')
        out[t] = cur.fetchone()[0]
    return out


print(f'GTR — atualização do banco ({"SÓ VERIFICAÇÃO" if VERIFICAR else "APLICAR"}) · código {versao_codigo()}\n')

# ── 1. Ambiente ──
print('1. Ambiente')
if sys.version_info < (3, 10):
    erro(f'Python {sys.version.split()[0]}: a versão nova precisa do Python 3.10 ou mais novo (Ubuntu 22.04+ ou Docker)')
else:
    ok(f'Python {sys.version.split()[0]}')
if not os.path.exists(os.path.join(RAIZ, '.env')) and not os.environ.get('MYSQL_PASSWORD'):
    erro('sem .env e sem MYSQL_PASSWORD no ambiente (copie .env.example para .env e preencha)')
for mod, nome in (('weasyprint', 'WeasyPrint (PDF)'), ('pypdf', 'pypdf (PDF grande)'), ('MySQLdb', 'mysqlclient')):
    try:
        __import__(mod)
        ok(nome)
    except Exception as e:
        erro(f'{nome} não carrega: {e}. Rode: venv/bin/pip install -r requirements.txt (e as libs pango/harfbuzz)')
if shutil.which('wkhtmltopdf'):
    ok('wkhtmltopdf')
else:
    erro('wkhtmltopdf não instalado (relatórios grandes em PDF)')
for pasta in ('instance', 'uploads', 'logs', 'backups', 'static/uploads'):
    p = os.path.join(RAIZ, pasta)
    try:
        os.makedirs(p, exist_ok=True)
        if os.access(p, os.W_OK):
            ok(f'pasta {pasta}/ gravável')
        else:
            erro(f'pasta {pasta}/ sem permissão de escrita para o usuário {os.getenv("USER", "?")}')
    except Exception as e:
        erro(f'pasta {pasta}/: {e}')
livre = shutil.disk_usage(RAIZ).free / 1024 ** 3
(ok if livre >= 2 else aviso)(f'{livre:.1f} GB livres no disco')

if problemas:
    print('\nCorrija os erros acima antes de continuar.')
    sys.exit(1)

# ── 2. Banco ──
print('\n2. Banco de dados')
import app as A  # noqa: E402  (lê o .env)

with A.app.app_context():
    cur = A.mysql.connection.cursor()
    cur.execute('SELECT VERSION(), DATABASE(), @@time_zone, @@system_time_zone')
    ver, banco, tz, tz_sis = cur.fetchone()
    ok(f'conectado ao banco "{banco}" ({ver})')
    if 'mariadb' not in ver.lower():
        erro(f'o servidor é MySQL ({ver}); o GTR usa comandos que só existem no MariaDB 10.3+')
    else:
        num = tuple(int(x) for x in ver.split('-')[0].split('.')[:2])
        if num < (10, 3):
            erro(f'MariaDB {ver} é antigo demais; precisa 10.3 ou mais novo')
    cur.execute('SHOW GRANTS')
    grants = ' '.join(r[0] for r in cur.fetchall()).upper()
    if 'ALL PRIVILEGES' in grants or all(p in grants for p in ('CREATE', 'ALTER', 'INDEX', 'DROP')):
        ok('usuário do banco pode criar e alterar tabelas')
    else:
        erro('o usuário do banco não tem CREATE/ALTER/INDEX/DROP: peça ao DBA um GRANT ALL no banco do GTR')
    for t in ('usuarios', 'colaboradores', 'emissoes_senha', 'configuracoes_sistema'):
        cur.execute('SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = %s', (t,))
        if not cur.fetchone()[0]:
            erro(f'tabela {t} não existe: este não parece ser o banco do GTR (confira MYSQL_DB no .env)')
    antes = contagens(cur)
    # banco vazio = provavelmente o banco errado (ex.: no Docker, volume novo criado por engano ao mudar de pasta)
    if not problemas and antes.get('emissoes_senha', 0) == 0 and antes.get('usuarios', 0) <= 1:
        erro('o banco está praticamente VAZIO (nenhuma senha emitida). Confira se é o banco certo da unidade '
             '(no Docker: rode o compose na MESMA pasta de antes, para usar o mesmo volume do banco)')
    ok(f'{len(antes)} tabelas, ' + f'{sum(antes.values()):,}'.replace(',', '.') + ' linhas')
    cur.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'gtr_versao'")
    if cur.fetchone()[0]:
        cur.execute('SELECT versao, aplicado_em FROM gtr_versao ORDER BY id DESC LIMIT 1')
        r = cur.fetchone()
        ok(f'última atualização registrada: {r[0]} em {r[1]:%d/%m/%Y %H:%M}' if r else 'nenhuma atualização registrada')
    else:
        ok('banco ainda na versão antiga (sem registro de versão)')
    cur.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'pratos'")
    tem_catalogo = cur.fetchone()[0]
    cur.close()

    if problemas:
        print('\nCorrija os erros acima antes de continuar.')
        sys.exit(1)
    if VERIFICAR:
        print('\nVerificação OK: nada foi alterado.' + (f' ({len(avisos)} aviso(s))' if avisos else ''))
        if not tem_catalogo:
            print('Depois de aplicar, converta o cardápio: scripts/migrar_cardapio_catalogo.py')
        sys.exit(0)

    # ── 3. Estrutura ──
    print('\n3. Atualizando a estrutura')
    for nome in ROTINAS:
        try:
            getattr(A, nome)()
            ok(nome)
        except Exception as e:
            erro(f'{nome}: {e}')
            break

    cur = A.mysql.connection.cursor()
    depois = contagens(cur)
    print('\n4. Conferência dos dados')
    perdeu = [(t, n, depois.get(t)) for t, n in antes.items() if depois.get(t, -1) < n]
    for t, n, d in perdeu:
        erro(f'tabela {t}: tinha {n} linhas, agora {d if d is not None else "NÃO EXISTE"}')
    if not perdeu:
        ok(f'nenhuma tabela perdeu linhas ({len(antes)} tabelas antigas conferidas)')
    novas = sorted(set(depois) - set(antes))
    if novas:
        ok(f'{len(novas)} tabela(s) nova(s): {", ".join(novas)}')

    if not problemas:
        cur.execute("""CREATE TABLE IF NOT EXISTS gtr_versao (
                           id INT AUTO_INCREMENT PRIMARY KEY,
                           versao VARCHAR(40) NOT NULL,
                           aplicado_em DATETIME NOT NULL,
                           observacao VARCHAR(255) DEFAULT NULL
                       ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
        cur.execute('INSERT INTO gtr_versao (versao, aplicado_em, observacao) VALUES (%s, %s, %s)',
                    (versao_codigo(), datetime.now(), f'{len(novas)} tabela(s) nova(s)'))
        A.mysql.connection.commit()
    cur.close()

if problemas:
    print(f'\nFALHOU ({len(problemas)} erro(s)). Não suba o GTR: restaure o backup feito antes e chame o suporte.')
    sys.exit(1)
print('\nBanco atualizado.' + ('' if tem_catalogo else ' Próximo passo: scripts/migrar_cardapio_catalogo.py (simulação e depois --aplicar).'))
