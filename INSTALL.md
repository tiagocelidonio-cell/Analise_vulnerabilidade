# Guia de instalação — passo a passo (para iniciantes)

## ⚡ Atalho — deploy em 1 comando (recomendado)

Numa VM **Ubuntu 22.04/24.04 LTS** limpa, com internet:

```bash
# 1) Baixe o projeto (repositório privado — precisa de um token do GitHub)
git clone https://github.com/tiagocelidonio-cell/Analise_vulnerabilidade.git
cd Analise_vulnerabilidade

# 2) Rode o instalador único (faz TUDO: Docker, ferramentas, banco, subida)
sudo bash deploy.sh
```

O `deploy.sh` instala os pré-requisitos, baixa a versão mais nova, pergunta o
que precisa decidir (modo de deploy, e-mail/senha do admin, chave de IA) e sobe
tudo. **Para atualizar depois, rode o mesmo comando de novo:** `sudo bash deploy.sh`.
O passo a passo detalhado (incluindo como gerar o token do GitHub) está abaixo.

---

Este guia leva você do zero até o sistema rodando, mesmo sem experiência.
Siga as etapas na ordem.

> Resumo do que vai acontecer: você baixa o projeto e roda **um comando**
> (`deploy.sh`). Ele instala o Docker, configura, pergunta o que precisa decidir e
> sobe tudo — banco, serviços e painel. Você não instala nada disso manualmente.

---

## Etapa 0 — Qual sistema operacional usar?

Escolha **uma** das opções abaixo. Todas funcionam.

| Opção | Para quem | Recomendado |
|-------|-----------|-------------|
| **Ubuntu 24.04 LTS** (ou 22.04) | Quem quer um servidor/produto estável | ✅ **Sim** |
| **Windows 10/11** | Quem já usa Windows no dia a dia | OK (via Docker Desktop) |
| **macOS** | Quem usa Mac | OK (via Docker Desktop) |

**Recomendação:** se for usar em clientes de verdade, instale numa máquina ou
VM com **Ubuntu 24.04 LTS**. É o caminho mais simples e estável. Pode ser:
- o seu desktop com Ubuntu,
- uma máquina virtual (VirtualBox/VMware),
- ou um servidor na nuvem (AWS EC2, DigitalOcean, Hetzner...).

> ⚠️ **Importante:** este sistema faz varredura de rede. Rode-o numa máquina
> **sua** (ou da sua empresa). Serviços de hospedagem "serverless" (Vercel,
> Netlify, Lovable, etc.) **não** servem para o motor de scan.

---

## Premissas (o que o servidor precisa)

O sistema usa ferramentas consagradas por baixo: **nmap** (portas/hosts/serviços),
**nuclei** (vulnerabilidades/CVEs) e **subfinder** (subdomínios). Elas são
instaladas **dentro do Docker** automaticamente — você não instala na mão. Mas o
servidor precisa de:

1. **Internet durante o `build`** — para baixar o nmap, os binários do
   nuclei/subfinder e os **templates do nuclei**. (Se o build estiver offline,
   o nuclei baixa os templates na 1ª execução — mas aí precisa de internet nesse
   momento.)
2. **Internet durante os scans** — o subfinder e o nuclei consultam fontes/CVEs
   externos. O nmap não precisa (funciona só na rede local).
3. **Recursos**: veja a tabela de **dimensionamento da VM** na seção abaixo.
4. **Privilégios de rede**: nenhum especial. O nmap roda em modo TCP connect
   (`-sT -Pn`), que **não exige root nem capabilities** — por isso acha hosts com
   porta aberta **mesmo que não respondam a ping**, sem configuração extra.
5. **Autorização**: continua obrigatória (escopo autorizado por cliente).

> Se uma ferramenta não estiver disponível, o sistema **não quebra**: o nmap e o
> subfinder caem no scanner Python próprio (mais simples), e o nuclei
> simplesmente não roda. Mas, para funcionar "muito bem", mantenha as premissas
> acima.

---

## Dimensionamento da máquina virtual

A plataforma sobe seis cargas num mesmo host: banco PostgreSQL, fila Redis, API,
worker e painel. O worker é o mais pesado: ele executa nmap, nuclei, subfinder e
o Chromium para a captura de tela, às vezes em paralelo. Dimensione pelo worker.

| Perfil | vCPU | RAM | Disco | Para que serve |
|--------|------|-----|-------|----------------|
| **Mínimo** | 2 | 4 GB | 20 GB | Testar a plataforma, escopos pequenos, poucos hosts. Chromium e nuclei ficam apertados. |
| **Recomendado** | 4 | 8 GB | 40 GB | Uso real em consultoria. Engajamentos típicos, varredura web com captura de tela e vulnerabilidades com folga. |
| **Robusto** | 8 | 16 GB | 80 GB+ | Ranges grandes, vários scans simultâneos e a base completa de CVE importada localmente. |

Notas de dimensionamento:

- **RAM** é o recurso mais sensível. Chromium headless e o nuclei consomem
  memória; com 4 GB e vários hosts web, o worker pode ficar no limite. Para uso
  profissional, 8 GB é o ponto confortável.
- **Disco.** As imagens Docker, os binários e os templates do nuclei somam cerca
  de 3 GB. A **base completa de CVE**, se você importá-la pelo painel, cresce
  vários GB no banco. Por isso 40 GB é o recomendado e 20 GB o mínimo absoluto.
  O worker avisa e libera espaço sozinho quando aperta, mas disco curto trava
  scans longos.
- **CPU.** nmap e nuclei paralelizam. Com 2 vCPU os scans rodam, porém mais
  devagar. 4 vCPU melhora bem a vazão.
- **Sistema de arquivos.** Prefira SSD. A importação de CVE e o Postgres gostam
  de IOPS.

**Sistema operacional:** Ubuntu 24.04 LTS, 64 bits. **Arquitetura:** x86-64. Em
ARM, como as instâncias Graviton da AWS, o build funciona, mas confirme que os
binários de nmap, nuclei e subfinder têm versão ARM — por garantia, comece em
x86-64.

**Rede e portas.** A VM precisa de saída para a internet no build e nos scans.
O painel é acessado de outro computador na mesma rede, pelo **IP da VM**, não por
localhost. Só **uma** porta precisa ser liberada:

| Porta | Serviço | Liberar para a rede? |
|-------|---------|----------------------|
| **5173/tcp** | Painel web | **Sim.** É por onde você acessa. |
| 8000/tcp | API | Não. Fica atrás do proxy `/api` na 5173. |
| 5432/tcp, 6379/tcp | Banco e fila | Não. Restritas ao localhost da VM. |

O `deploy.sh` **detecta o IP da VM e libera a 5173 no firewall** `ufw`
automaticamente, e mostra no final o endereço de acesso, por exemplo
`http://IP_DA_VM:5173`. Em nuvem, libere a **5173/tcp** no Grupo de
Segurança da instância.

---

## Etapa 1 — Baixar o projeto

> ⚠️ **Este repositório é PRIVADO.** Para baixá-lo é preciso estar autenticado
> na sua conta do GitHub (que tem acesso a ele). Escolha **uma** das 3 formas
> abaixo. Não é preciso tornar o repositório público.

### Forma A — Baixar o ZIP (mais fácil, sem comandos)

1. No navegador, **logado na sua conta GitHub**, abra o repositório.
2. Clique no botão verde **`Code`** → **`Download ZIP`**.
3. Extraia a pasta e abra o Terminal **dentro** dela.

> Limitação: o ZIP **não** inclui o histórico do Git, então o `update.sh`
> (atualização automática) não funciona. Para atualizar, baixe o ZIP de novo.
> Se quiser atualização com um comando, use a Forma B ou C.

### Forma B — GitHub CLI (recomendada) — atualização fácil

Faça login uma vez e clone:

```bash
gh auth login
gh repo clone tiagocelidonio-cell/Analise_vulnerabilidade
cd Analise_vulnerabilidade
```

> O `gh` **não** vem por padrão no Ubuntu. Instale antes de clonar com:
> `sudo apt update && sudo apt install -y gh` (ou veja https://cli.github.com).
> Se preferir não instalar o `gh`, use a **Forma A** (ZIP) ou a **Forma C** (token).

### Forma C — Token de acesso pessoal (PAT)

1. No GitHub: **Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token**.
2. Dê acesso a este repositório, com permissão de leitura em **Contents**.
3. Copie o token e clone:

```bash
git clone https://github.com/tiagocelidonio-cell/Analise_vulnerabilidade.git
cd Analise_vulnerabilidade
# Usuário: seu login do GitHub
# Senha:   cole o TOKEN (não a sua senha da conta)
```

---

> **Windows:** abra o "Terminal" ou o "PowerShell". Se não tiver o Git, baixe em
> https://git-scm.com/download/win e instale com as opções padrão.

Ao final de qualquer das formas, você estará **dentro da pasta do projeto**.
Todos os comandos seguintes são rodados aqui.

---

## Etapa 2 — Docker

**No Ubuntu/Debian você pode PULAR esta etapa:** o `deploy.sh` da Etapa 3 instala
o Docker sozinho. Vá direto para a Etapa 3.

Faça esta etapa só se estiver no **Windows/macOS**, ou se quiser instalar o Docker
separadamente:

### Ubuntu/Debian — instalar só os pré-requisitos (opcional)

```bash
sudo bash install.sh
```

Instala Docker + Docker Compose + Git. Depois, **faça logout e login** uma vez
para usar o Docker sem `sudo`.

### Windows ou macOS

Os scripts são para Linux. No Windows/Mac:

1. Baixe o **Docker Desktop**: https://www.docker.com/products/docker-desktop/
2. Instale com as opções padrão (no Windows aceite ativar o WSL2).
3. **Abra o Docker Desktop** e espere o ícone ficar verde ("Engine running").
4. Na pasta do projeto, crie a configuração e suba:
   ```bash
   cp .env.example .env     # edite APP_MODE=empresa se for o caso
   docker compose up -d --build
   ```

---

## Etapa 3 — Subir o sistema (um comando)

Ainda dentro da pasta do projeto, rode **o `deploy.sh`** — é ele que faz tudo e
**faz as perguntas** de configuração:

```bash
sudo bash deploy.sh
```

O que ele faz sozinho:
1. Confere/instala o Docker e confere se está rodando.
2. Cria o `.env` e **gera um `JWT_SECRET` aleatório**.
3. **Pergunta o que você precisa decidir:**
   - **Modo de deploy:** `consultoria` ou `empresa`.
   - **Admin inicial:** e-mail e senha — ENTER gera uma senha forte.
   - **Chave de IA (Claude):** opcional — ENTER pula e roda em modo básico.
4. Baixa e sobe **tudo**: banco, fila, API, worker e o painel.

> ⚠️ Não use o `start.sh` para a primeira instalação: ele é um atalho antigo que
> **não pergunta o modo** (sobe sempre em `consultoria`). O `deploy.sh` é o
> caminho completo.

> Na **primeira vez** o build demora alguns minutos (baixa imagens e monta as
> ferramentas). Nas próximas é rápido — fica em cache.

Quando terminar, aparece algo como:

```
 ✅ EXPOZ ESTÁ NO AR!
   Acesse de outro computador na mesma rede:  http://IP_DA_VM:5173
   Nesta própria VM:                          http://localhost:5173
 PRIMEIRO ACESSO:  admin@expoz.local / changeme
```

---

## Etapa 4 — Acessar e usar

1. Abra o navegador. De outro computador na mesma rede, use o **IP da VM**:
   `http://IP_DA_VM:5173` — o `deploy.sh` mostra o endereço exato no final. Na
   própria VM, `http://localhost:5173`.
2. **Faça login** com as credenciais iniciais:
   - E-mail: `admin@expoz.local`
   - Senha: `changeme`
   > ⚠️ **Troque a senha no painel, em Administração, logo após o primeiro
   > acesso.** O `JWT_SECRET` já é gerado aleatoriamente pelo `deploy.sh`.
3. Clique em **Novo cliente** e preencha:
   - **Cliente** e **Nome do trabalho**
   - **Escopo**: um alvo por linha, por exemplo `scanme.nmap.org`, `127.0.0.1`,
     `10.0.0.0/24`
   - Marque a **autorização do escopo**, sem ela o scan é bloqueado
4. Selecione o cliente e abra **Nova varredura**. Escolha a ferramenta, informe
   o alvo e inicie.
5. Acompanhe os **achados** na aba Achados. Clique num achado para ver detalhes.
6. Gere o **relatório** em PDF ou HTML pela própria tela do cliente.

> **Primeiro teste seguro:** use `scanme.nmap.org` — é um alvo público
> disponibilizado justamente para testar scanners.

---

## Modo de implantação: consultoria ou empresa

A ferramenta atende dois modelos. **O `deploy.sh` pergunta qual usar durante a
instalação** — você escolhe na hora, não precisa editar arquivo nenhum:

```
Modo de deploy:
  1) consultoria  — cada consultor vê só os clientes que cadastrou (admin vê todos)
  2) empresa      — tenant único: todos os analistas veem todos os engajamentos
Escolha [1-2] (padrão 1):
```

| Modo | Para quem | Como funciona |
|---|---|---|
| `consultoria` (padrão) | Consultorias que atendem vários clientes | O admin vê **todos** os clientes; cada consultor vê **só os clientes que cadastrou**. A barra lateral agrupa por consultor. |
| `empresa` | Uma empresa cuidando da própria segurança | Um **gestor** (admin) administra usuários e integrações; os **analistas** veem e editam **todos** os engagements da empresa. Lista única, sem consultores. |

> **Mudar de ideia depois?** Rode `sudo bash deploy.sh --reconfigurar` — ele
> refaz as perguntas (modo, admin, chave de IA) e reinicia. O modo é uma decisão
> de instalação: alternar em produção muda quem enxerga quais dados. O padrão
> `consultoria` nunca expõe clientes entre consultores por acidente.

---

## Etapa 5 — Parar, atualizar e manutenção

| Ação | Comando |
|------|---------|
| **Parar** o sistema (mantém os dados) | `sudo bash stop.sh` |
| **Subir** de novo | `sudo bash deploy.sh` |
| **Atualizar** para a versão mais nova | `sudo bash deploy.sh` |
| **Trocar o modo** (consultoria/empresa) ou a chave de IA | `sudo bash deploy.sh --reconfigurar` |
| **Fazer backup** | `sudo bash backup.sh` |
| **Restaurar backup** | `sudo bash restore.sh` |
| **Ver o que está acontecendo** (logs) | `docker compose logs -f` |
| **Apagar tudo, inclusive os dados** | `docker compose down -v` |

---

## Solução de problemas (as 4 dúvidas mais comuns)

**"Cannot connect to the Docker daemon" / "Docker nao esta em execucao"**
→ O Docker não está ligado. No Linux: `sudo systemctl start docker`. No
Windows/Mac: abra o Docker Desktop e espere ficar verde.

**"permission denied" ao usar docker (Linux)**
→ Você ainda não relogou depois de instalar o Docker. Faça logout/login ou
reinicie. Como alternativa rápida, use `sudo` antes do comando (os scripts já
são rodados com `sudo`).

**O painel não abre em http://localhost:5173**
→ Espere 1 minuto (na 1ª vez os serviços demoram a iniciar) e recarregue. Para
investigar: `docker compose logs -f web`.

**A porta já está em uso**
→ Outro programa ocupa a porta 5173 ou 8000. Feche-o, ou edite as portas no
arquivo `docker-compose.yml`.

---

## Aviso legal

Use **apenas** em alvos que você tem **autorização por escrito** para testar.
Escanear sistemas de terceiros sem permissão é crime. O campo de autorização no
painel é uma trava técnica — não substitui o contrato com o cliente.
