# Atualização de uma unidade do GTR antigo (v1) para a versão nova

Roteiro testado. Use o mesmo processo que atualizou a produção do Hospital em 11/11/2026, agora com comandos prontos.
Escolha a parte **A (nativa)** ou **B (Docker)** conforme a instalação da unidade. Os passos 0 e 4 valem para as duas.

**Regra de ouro:** só siga para o próximo passo se o anterior terminar sem erro. Se algo falhar **antes** de subir a
versão nova, a versão antiga continua intacta: basta religá-la.

---

## 0. Levantamento (antes do dia da troca)

Preencha para a unidade:

| Item | Como descobrir | Valor |
|---|---|---|
| Tipo de instalação | `systemctl status gtr` (nativa) ou `docker ps` (Docker) | |
| Pasta do GTR antigo | `systemctl cat gtr` (WorkingDirectory) ou pasta do `docker-compose.yml` | |
| Usuário do serviço | `systemctl cat gtr` (User=) | |
| Banco, usuário e senha | `grep -n "MYSQL_" <pasta antiga>/app.py` (nativa) ou `docker-compose.yml` antigo (Docker) | |
| Servidor de banco | `mysql -V` (precisa ser **MariaDB 10.3+**; MySQL não serve) | |
| Python do servidor | `python3 --version` (precisa ser **3.10+**; Ubuntu 20.04 tem 3.8 → usar Docker ou instalar Python 3.10+) | |
| Portas em uso | `ss -ltnp` (GTR antigo e a porta HTTPS que vai usar) | |
| Endereço da Salutem da unidade | com a TI da unidade (opcional; só para a dispensa de pacientes) | |
| Espaço em disco | `df -h` (pelo menos 2 GB livres) | |

Combine um horário de **pouco movimento no refeitório** (a troca leva cerca de 15 minutos com o GTR parado).
Avise que todos vão precisar **entrar de novo** e que senhas fracas serão trocadas no primeiro acesso
(inclusive dos usuários de totem: dá para desligar em Configurações › Segurança).

---

## A. Instalação nativa (systemd)

A versão nova é montada numa **pasta nova**, ao lado da antiga. A antiga não é alterada e serve de volta.

Nos comandos abaixo, troque: `ANTIGA` = pasta do GTR antigo, `NOVA` = pasta nova (ex.: `/var/www/html/gtr_prod`),
`BANCO` = nome do banco, `USUARIO` = usuário do serviço (ex.: `www-data`).

### A1. Preparar a pasta nova (com o GTR antigo ainda funcionando)

```bash
sudo apt install python3-venv wkhtmltopdf libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b default-libmysqlclient-dev pkg-config
git clone https://github.com/Nik0lax/gtr-gestao-ticket-refeicao.git NOVA   # ou copie a pasta do código
cd NOVA
python3 -m venv venv && venv/bin/pip install -r requirements.txt
cp .env.example .env && chmod 600 .env       # preencha MYSQL_* com os dados do levantamento
mkdir -p static/uploads instance uploads logs backups
cp -a ANTIGA/static/uploads/. static/uploads/    # fotos do cardápio
sudo chown -R USUARIO: NOVA
```

### A2. Verificação (não altera nada)

```bash
sudo -u USUARIO venv/bin/python scripts/atualizar_banco.py --verificar
```

Tem que terminar com **"Verificação OK"**. Ele confere Python, bibliotecas, wkhtmltopdf, pastas, servidor de banco,
permissões do usuário do banco e se é mesmo o banco do GTR.

### A3. Backup (com o GTR antigo ainda funcionando)

```bash
BK=~/backups_gtr/$(date +%Y%m%d)_pre_v2 && mkdir -p $BK
mysqldump -u USUARIO_BANCO -p --single-transaction --routines --triggers --no-tablespaces BANCO | gzip > $BK/banco_antes.sql.gz
tar czf $BK/codigo_e_fotos_antigo.tar.gz -C "$(dirname ANTIGA)" "$(basename ANTIGA)"
sudo cp /etc/systemd/system/gtr.service $BK/gtr.service.antigo
```

### A4. Ensaio com cópia do banco (recomendado)

Só se o usuário do banco puder criar outro banco (ou peça ao DBA um banco `gtr_ensaio`):

```bash
mysql -u USUARIO_BANCO -p -e "CREATE DATABASE gtr_ensaio CHARACTER SET utf8mb4"
zcat $BK/banco_antes.sql.gz | mysql -u USUARIO_BANCO -p gtr_ensaio
MYSQL_DB=gtr_ensaio venv/bin/python scripts/atualizar_banco.py
MYSQL_DB=gtr_ensaio venv/bin/python scripts/migrar_cardapio_catalogo.py --aplicar
MYSQL_DB=gtr_ensaio venv/bin/python scripts/conferir_telas.py
mysql -u USUARIO_BANCO -p -e "DROP DATABASE gtr_ensaio"     # tem dados reais: apague depois
```

Tudo tem que passar. No ensaio desta unidade: 17 rotinas ok, nenhuma tabela perdeu linhas, 21 tabelas novas,
32 pratos migrados, 54 telas abertas sem erro (as outras só redirecionam).

### A5. Troca (GTR parado)

```bash
sudo systemctl stop gtr
mysqldump -u USUARIO_BANCO -p --single-transaction --routines --triggers --no-tablespaces BANCO | gzip > $BK/banco_FINAL.sql.gz
zcat $BK/banco_FINAL.sql.gz | tail -1        # tem que mostrar "Dump completed"

cd NOVA
sudo -u USUARIO venv/bin/python scripts/atualizar_banco.py                       # termina com "Banco atualizado."
sudo -u USUARIO venv/bin/python scripts/migrar_cardapio_catalogo.py              # simulação
sudo -u USUARIO venv/bin/python scripts/migrar_cardapio_catalogo.py --aplicar
```

Edite `/etc/systemd/system/gtr.service`: `WorkingDirectory=NOVA` e
`ExecStart=NOVA/venv/bin/python -m gunicorn -w 2 --timeout 120 -b 0.0.0.0:PORTA app:app`
(mesma porta de antes, para os totens não precisarem de mudança). Depois:

```bash
sudo systemctl daemon-reload && sudo systemctl start gtr
sudo -u USUARIO venv/bin/python scripts/conferir_telas.py
```

Siga para o passo 4 (conferência).

### A6. Voltar para a versão antiga (se precisar)

```bash
sudo systemctl stop gtr
zcat $BK/banco_FINAL.sql.gz | mysql -u USUARIO_BANCO -p BANCO
sudo cp $BK/gtr.service.antigo /etc/systemd/system/gtr.service
sudo systemctl daemon-reload && sudo systemctl start gtr
```

O que foi registrado na versão nova depois da troca se perde. Por isso, decida na primeira hora.

---

## B. Instalação Docker

**Atenção a dois pontos que fazem perder dados no Docker:**

1. **Rode tudo na MESMA pasta do GTR antigo.** O banco fica no volume `<pasta>_db_data`. Em outra pasta, o Docker
   cria um banco novo e vazio (o `scripts/atualizar_banco.py` detecta e para).
2. **Na versão antiga, as fotos do cardápio ficam DENTRO do container.** Copie antes de reconstruir (passo B2).

Também: a senha do `.env` (`MYSQL_PASSWORD`) tem que ser **a mesma do banco atual**. No Docker, ela só é aplicada
quando o banco é criado; trocar ali não muda a senha, só faz o GTR deixar de conectar.

### B1. Levantamento no Docker

```bash
cd PASTA_DO_GTR
docker compose ps                       # nomes: gtr_app e gtr_db
docker volume ls | grep db_data         # anote o nome do volume (ex.: gtr_db_data)
cp docker-compose.yml docker-compose.yml.antigo
git status                              # alterações locais (ex.: portas) precisam ser refeitas no arquivo novo
```

### B2. Backup (com o GTR antigo funcionando)

```bash
BK=~/backups_gtr/$(date +%Y%m%d)_pre_v2 && mkdir -p $BK
docker exec gtr_db mysqldump -u gtruser -pSENHA_ATUAL --single-transaction --routines --triggers gtr | gzip > $BK/banco_antes.sql.gz
zcat $BK/banco_antes.sql.gz | tail -1                    # "Dump completed"
mkdir -p static/uploads && docker cp gtr_app:/app/static/uploads/. static/uploads/    # FOTOS do cardápio
ls static/uploads/cardapio | wc -l                       # confira a quantidade
tar czf $BK/pasta_antiga.tar.gz --exclude=.git .
```

### B3. Código novo e `.env`

```bash
git pull           # ou copie os arquivos novos por cima (sem apagar static/uploads, uploads e instance)
cp .env.example .env && chmod 600 .env
```

No `.env`: `MYSQL_PASSWORD` = senha atual do banco (a do `docker-compose.yml.antigo`, normalmente a do `gtruser`),
`MYSQL_ROOT_PASSWORD` = a atual do root (no arquivo antigo, normalmente `root`), `MYSQL_DB=gtr`.
Se a unidade tinha mudado portas no compose antigo, refaça a mudança no `docker-compose.yml` novo.

### B4. Troca

```bash
docker compose stop web
docker exec gtr_db mysqldump -u gtruser -pSENHA_ATUAL --single-transaction --routines --triggers gtr | gzip > $BK/banco_FINAL.sql.gz
docker compose up -d --build
docker volume ls | grep db_data          # tem que ser o MESMO volume anotado no B1 (nenhum volume novo)
docker compose exec web python scripts/atualizar_banco.py --verificar
docker compose exec web python scripts/atualizar_banco.py
docker compose exec web python scripts/migrar_cardapio_catalogo.py --aplicar
docker compose restart web
docker compose exec web python scripts/conferir_telas.py
```

### B5. Voltar para a versão antiga (se precisar)

```bash
docker compose down                       # NÃO use "down -v" (apagaria o volume do banco)
tar xzf $BK/pasta_antiga.tar.gz            # volta o código e o docker-compose.yml antigos
docker compose up -d --build
zcat $BK/banco_FINAL.sql.gz | docker exec -i gtr_db mysql -u gtruser -pSENHA_ATUAL gtr
```

---

## 4. Conferência depois da troca (as duas instalações)

- [ ] Login do administrador funciona (pede troca de senha se ela for fraca).
- [ ] **Totem do refeitório:** emitir uma senha de teste de colaborador e conferir a impressão.
- [ ] Dashboard mostra as senhas de hoje e do mês, iguais às de antes.
- [ ] Cardápio do dia aparece com as fotos (Cardápio › Montar e página pública).
- [ ] Relatório em PDF de um mês abre (cabeçalho e rodapé novos).
- [ ] **Configurações › Backup:** fazer um backup manual e conferir que terminou.
- [ ] Cadastro › Perfis: os perfis antigos existem e os usuários estão vinculados.
- [ ] Totens (desktop e tablet) entram de novo com seus usuários.
- [ ] Anote no histórico da unidade: data, versão (`git rev-parse --short HEAD`), pasta do backup.

## 5. Depois, com calma (não precisa ser no dia)

- Cadastrar as **escalas** dos colaboradores (até lá vale a regra antiga de refeições por dia).
- **HTTPS** (só se a unidade for usar o totem de dispensa com câmera): certificado e serviço HTTPS, ver README.
- **Dispensa de pacientes:** valores dos tipos de refeição, integração Salutem e etiquetas (só se a unidade usar).
- Apagar a pasta antiga e os backups da troca depois de algumas semanas estável.
