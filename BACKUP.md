# Backup e restauração — EXPOZ

Guia completo e simples. Dois scripts:

- **`backup.sh`** — cria um backup (um arquivo `.tar.gz`).
- **`restore.sh`** — restaura **tudo** ou só **partes** (grupos) que você escolher.

---

## 0. Começo rápido (passo a passo do zero)

> **Você NÃO precisa criar nenhuma pasta na mão.** O `backup.sh` cria a pasta
> `backups/` sozinho na primeira vez. Só siga os passos abaixo.

**Passo 1 — Entre na pasta do projeto** (a mesma de onde você rodou o `deploy.sh`):

```bash
cd ~/analise_vulnerabilidade
```

Não lembra o caminho? Ache com:

```bash
find ~ -name docker-compose.yml -path '*analise_vulnerabilidade*' 2>/dev/null
```

**Passo 2 — Gere o backup:**

```bash
sudo bash backup.sh
```

**Passo 3 — Veja o arquivo que foi criado** (fica dentro de `backups/`):

```bash
ls -lh backups/
```

Você verá algo como `expoz-backup-20261229-140501.tar.gz`. **Pronto, esse arquivo é o seu backup.**

**Passo 4 — Para restaurar depois**, aponte para esse arquivo:

```bash
sudo bash restore.sh backups/expoz-backup-20261229-140501.tar.gz
```

Ou rode `sudo bash restore.sh` sem nada, que ele **lista os backups** e você escolhe pelo número.

---

## 0.1. Onde o arquivo é salvo e quais pastas existem

| Pasta | Para que serve | Quem cria |
|---|---|---|
| `analise_vulnerabilidade/` | O projeto (onde ficam os scripts). | Você, no `git clone` (INSTALL.md). |
| `analise_vulnerabilidade/backups/` | **Onde os backups são salvos.** | **O `backup.sh` cria sozinho.** |

- O backup **sempre** cai em `backups/`, dentro da pasta do projeto. O caminho
  completo é, por exemplo: `/home/SEU_USUARIO/analise_vulnerabilidade/backups/expoz-backup-DATA.tar.gz`.
- Para ver o caminho completo da pasta de backups a qualquer momento:

  ```bash
  cd ~/analise_vulnerabilidade && echo "$(pwd)/backups"
  ```

### Quero salvar os backups em OUTRO lugar (HD externo, pen drive, pasta de rede)

Aí sim você cria a pasta de destino e aponta com `--saida`. Exemplo com um disco
montado em `/mnt/backup`:

```bash
# 1) cria a pasta de destino (só na primeira vez)
sudo mkdir -p /mnt/backup/expoz

# 2) gera o backup já com uma cópia nesse disco
sudo bash backup.sh --saida /mnt/backup/expoz
```

O backup fica nos **dois lugares**: em `backups/` e em `/mnt/backup/expoz/`.

> Dica: `mkdir -p` cria a pasta e os pais que faltarem, e não dá erro se já existir.

### Levar o backup para fora da VM (recomendado)

Para proteção de verdade, copie o arquivo para outra máquina. Do **seu computador**:

```bash
scp SEU_USUARIO@IP_DA_VM:~/analise_vulnerabilidade/backups/expoz-backup-DATA.tar.gz .
```

---

## 1. O que entra no backup

Tudo do sistema mora no **PostgreSQL**, então o backup é basicamente o banco + a
configuração. Cada backup é **um arquivo** `backups/expoz-backup-AAAAMMDD-HHMMSS.tar.gz`
contendo:

| Arquivo | O que é |
|---|---|
| `db.dump` | Cópia **completa** do banco (formato comprimido do Postgres). Contém usuários, integrações, clientes, scans, achados, **evidências**, base de CVE, config e auditoria. |
| `env.backup` | Cópia do `.env` — **segredos**: senha do banco, `JWT_SECRET`, chaves de API. |
| `manifest.txt` | Data/hora, commit do git e a contagem de linhas por tabela. |

> **Não precisa de backup:** Redis (só fila) e os containers (recriados pelo Docker).
> As evidências ficam **dentro** do banco, então já entram no `db.dump`.

> ⚠️ **O backup é sensível** (tem segredos). Guarde num lugar seguro e com acesso
> restrito. Os scripts já criam os arquivos com permissão `600` (só o dono lê).

---

## 2. Fazer um backup

```bash
sudo bash backup.sh
```

Opções úteis:

```bash
sudo bash backup.sh --manter 7          # mantém só os 7 backups mais novos
sudo bash backup.sh --saida /mnt/backup # grava uma cópia também noutro disco/pasta
```

### Agendar backup automático (recomendado)

Todo dia às 2h da manhã, mantendo 14 dias. Edite o crontab da VM com `crontab -e` e
adicione **uma linha** (troque o caminho):

```bash
0 2 * * *  cd /caminho/analise_vulnerabilidade && sudo bash backup.sh --manter 14 >> backups/backup.log 2>&1
```

---

## 3. Restaurar

```bash
sudo bash restore.sh
```

O modo guiado faz três perguntas: **qual arquivo**, **tudo ou parcial**, e (se parcial)
**quais grupos**. No fim pede uma confirmação digitando `restaurar`.

> **Como apontar o arquivo:** o caminho pode ser de `backups/` ou de qualquer outro
> lugar — um disco externo, por exemplo: `sudo bash restore.sh /mnt/backup/expoz/expoz-backup-DATA.tar.gz`.
> Se não passar nenhum caminho, o script lista os backups de `backups/` e você escolhe pelo número.

### 3.1. Restauração TOTAL

Volta o banco inteiro exatamente como no backup. Serve para recuperar o sistema
depois de um problema ou numa máquina nova.

```bash
sudo bash restore.sh backups/expoz-backup-AAAAMMDD-HHMMSS.tar.gz --tudo
```

### 3.2. Restauração PARCIAL (escolher o que volta)

Você escolhe **grupos**. Cada grupo é independente — restaurar um **não altera** os
outros. Por exemplo, voltar só usuários e integrações:

```bash
sudo bash restore.sh backups/expoz-...tar.gz --grupos usuarios,integracoes
```

**Grupos disponíveis:**

| Grupo | O que restaura |
|---|---|
| `usuarios` | Contas de acesso — login, senha, perfil |
| `integracoes` | Chaves de API e integrações — NVD, Claude, Google CSE, HIBP e integrações customizadas |
| `config` | Configuração da plataforma — logo do relatório, agenda de atualização de CVE |
| `cve` | Base local de CVE / remediação |
| `credenciais` | Listas de credenciais / wordlists |
| `engajamentos` | Clientes + scans + achados + evidências + snapshots + valores de ativo |
| `auditoria` | Trilha de auditoria (audit log) |

Exemplos:

```bash
# Só a base de CVE
sudo bash restore.sh ARQ --grupos cve

# Clientes e seus scans, sem mexer em usuários nem chaves
sudo bash restore.sh ARQ --grupos engajamentos

# Vários de uma vez
sudo bash restore.sh ARQ --grupos usuarios,integracoes,config
```

> **Observação:** a restauração **parcial** funciona melhor entre versões compatíveis
> do sistema. A restauração **total** é a mais robusta entre versões diferentes, porque
> o script reinicia a API e o boot reaplica as migrações do banco automaticamente.

---

## 4. Recuperação de desastre (instalar do zero e restaurar tudo)

Cenário: VM nova, ou perdeu tudo, e você quer voltar o sistema **inteiro**, inclusive
os segredos (`JWT_SECRET`, chaves no `.env`, senha do banco).

A ordem importa — o segredo da senha do banco precisa existir **antes** do primeiro boot:

```bash
# 1) Baixe o projeto (veja INSTALL.md para o token do GitHub)
git clone https://github.com/tiagocelidonio-cell/analise_vulnerabilidade.git
cd analise_vulnerabilidade

# 2) Recupere o .env do backup ANTES de subir (para o banco nascer com a senha certa)
tar -xzf /caminho/expoz-backup-AAAAMMDD-HHMMSS.tar.gz env.backup
mv env.backup .env
chmod 600 .env

# 3) Suba o sistema (cria o banco vazio já com os segredos do .env)
sudo bash deploy.sh

# 4) Restaure todos os dados
sudo bash restore.sh /caminho/expoz-backup-AAAAMMDD-HHMMSS.tar.gz --tudo
```

Pronto — sistema idêntico ao do backup.

> Se você rodar o `deploy.sh` **antes** de recuperar o `.env`, o banco nasce com uma
> senha nova. Nesse caso use o `.env` novo e restaure só os dados (`--tudo`); as chaves
> de API continuam vindo do backup porque também ficam no banco (grupo `integracoes`).

---

## 5. Perguntas rápidas

**Onde ficam os backups?** Na pasta `backups/` do projeto (ignorada pelo git, pois
contém segredos). Copie para fora da VM para segurança real.

**A restauração apaga o que está lá?** Sim, nos grupos escolhidos (ou em tudo, no modo
total). É irreversível — por isso o script pede confirmação.

**Preciso parar o sistema para fazer backup?** Não. O backup roda com o sistema no ar.

**Posso restaurar num horário com gente usando?** Evite — a restauração sobrescreve
dados e reinicia a API/worker. Faça numa janela sem uso.

**O backup inclui as evidências (prints, saídas)?** Sim — elas ficam no banco, dentro
do `db.dump`.
