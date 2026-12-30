# REQ-08 e REQ-09: revisão do plano pelo PO

Revisão de 30/12/2026 sobre o plano do Desenvolvedor, conferida por leitura do código
da `main` em `04d4848`.

**Aprovado pelo Tiago em 30/12/2026**, para programação na S2. Ele confirmou que relatórios
abrem só pelo painel, sem link direto.

**Parecer final:** o Desenvolvedor aceitou todos os ajustes A1 a A6 e B1 a B9 na versão 2
do plano. O PO recomenda a aprovação. Aprovar o plano não autoriza mexer na VM: isso só
ocorre depois da validação em cópia (seção F) e de um OK próprio do Tiago.

## A. Ajustes para não perder as integrações

| Nº | Lacuna no plano | Critério de aceite |
|---|---|---|
| A1 | Só cita as 4 chaves fixas. O segredo das integrações personalizadas também está legível (`custom_integrations.secret`) | Backup, cifra e volta incluem as 4 chaves, o identificador do Google e todas as integrações personalizadas |
| A2 | A atualização da VM é `git pull` e `docker compose up -d --build`. Migração no boot cifraria antes do backup | Atualizar não cifra nada. O sistema lê valor cifrado e legível. A cifra é um comando à parte, que exige o backup feito e confere cada valor antes de gravar |
| A3 | Não diz o que ocorre sem a chave mestra, ou com a chave errada | A API continua no ar, o painel avisa, e nada é apagado nem regravado. O valor cifrado nunca é enviado a um serviço externo. O sistema não cria outra chave mestra se já houver dado cifrado |
| A4 | Voltar o código com o banco cifrado faria a versão antiga enviar o texto cifrado como chave | A volta tem ordem fixa: decifrar, conferir e só então voltar o código. O roteiro é testado em cópia do banco |
| A5 | Não cita `backup.sh` e `restore.sh` | O backup não leva a chave mestra e avisa isso. Restaurar backup antigo, com valor legível, funciona, e o painel pede nova cifra. Restaurar backup cifrado sem a chave certa é recusado antes de apagar dados |
| A6 | A API e o worker usam as chaves, em processos separados | Os dois leem a mesma chave mestra. O teste cobre uma consulta de cada integração, no painel e em um scan |

O arquivo do passo 0 fica legível só para o administrador da VM, fora do repositório e da
pasta `backups/`. O Tiago copia e apaga da VM. Backups antigos e o `.env` ainda podem ter
chaves legíveis: o comando avisa, sem apagar nada.

**Se a chave mestra se perder:** repor a cópia guardada pelo Tiago. Sem a cópia, os
valores cifrados não voltam: um comando na VM cria outra chave mestra, depois de
confirmação, e as integrações são recadastradas a partir do arquivo do passo 0 ou do
site de cada serviço. O login com senha não depende da chave mestra. Quem usa segundo
fator entra pelo comando de recuperação. Esse caso também é testado.

**Atualização sem passo escondido:** depois de atualizar, o sistema funciona como antes.
Enquanto as chaves não estiverem cifradas, o painel mostra ao admin um aviso com o
próximo passo.

## B. Ajustes no login

| Nº | Lacuna no plano | Critério de aceite |
|---|---|---|
| B1 | "Sucesso zera tudo": com a senha certa, o segundo fator poderia ser tentado sem limite | O contador só zera depois do login completo. Código errado conta como falha |
| B2 | A espera crescente não tem valores nem teste | Três falhas sem espera; da 4ª à 9ª, espera de 5, 10, 20, 40, 60 e 60 segundos; na 10ª, 30 minutos. Depois do bloqueio, a contagem recomeça |
| B3 | Tentativas simultâneas podem furar o contador | 50 tentativas em paralelo não passam de 10 senhas avaliadas |
| B4 | O bloqueio pode revelar quais e-mails existem | E-mail inexistente recebe a mesma resposta e o mesmo bloqueio. Maiúsculas e minúsculas contam como o mesmo e-mail. As tentativas ficam em tabela própria, porque e-mail inexistente não tem linha em `users`, com limpeza automática das antigas |
| B5 | O painel repassa a requisição, então a API vê o endereço do painel, não o do usuário | A auditoria grava o IP de quem acessou. Cabeçalho de IP só é aceito quando vem do painel |
| B6 | Um código do aplicativo poderia ser usado duas vezes | Cada código vale uma vez |
| B7 | O QR code pode expor o segredo se for gerado fora | QR gerado localmente, sem serviço externo |
| B8 | A recuperação depende da cifra do segundo fator | O comando na VM destrava, desliga o segundo fator e troca a senha mesmo sem a chave mestra |
| B9 | Trocar a senha não encerra acessos abertos, que duram 12 horas | Troca de senha, recuperação e desligamento do segundo fator encerram as sessões daquele usuário |

## C. Relatórios, painel e início do sistema

- **Token fora da URL.** São seis links de relatório e um de documentos. Todos deixam de
  levar o token, e a API passa a recusar `?token=`.
- **Início do sistema.** Recusar o valor padrão do código **e** o do `.env.example`, que
  são diferentes. Não há hoje indicação de "produção", então a regra vale sempre. A
  checagem fica no início do serviço, não na importação. Antes de atualizar a VM, um
  comando confere o `.env` e gera o segredo se preciso; o efeito é só novo login.
- **Senha inicial padrão.** Exigir a troca no primeiro acesso, sem impedir o início.

## D. As quatro perguntas do plano

| Pergunta | Recomendação do PO | Precisa do Tiago? |
|---|---|---|
| Segundo fator: código próprio ou biblioteca | Decisão técnica do Desenvolvedor. Se for próprio, passar nos vetores oficiais da RFC 6238 | Não |
| Chave mestra: arquivo ou secret do Docker | Arquivo na VM, em pasta montada na API e no worker | Não, já decidido |
| Link do relatório | Sempre pelo painel, com o token no cabeçalho. Todos os links atuais já partem do painel | Só confirmar que ninguém usa link direto |
| Origens permitidas (CORS) | Nenhuma por padrão: o painel usa o mesmo endereço. Liberar por configuração só se a API ficar em outro endereço | Não |

Para cifrar, usar a biblioteca `cryptography`, que já é instalada como dependência de
outra. Declarar com versão fixa. Não escrever cifra própria.

## E. Ordem

1. REQ-07: auditoria, para o bloqueio nascer registrado.
2. REQ-08, parte 1: bloqueio, sessões e comando de recuperação.
3. REQ-09: chave mestra, cifra, volta, relatórios e início do sistema.
4. REQ-08, parte 2: segundo fator, que depende da chave mestra.

## F. Antes de levar à VM

O Testador repete em cópia do banco: backup, cifra, uso, volta e restauração. Depois,
o Tiago recebe um roteiro único com os comandos, na ordem, e guarda duas cópias: a do
passo 0 e a da chave mestra.
