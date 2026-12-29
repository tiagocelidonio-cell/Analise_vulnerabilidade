// Catálogo de CAPACIDADES. Nomes funcionais e neutros, sem expor a ferramenta.
// kind define a máscara do alvo no formulário:
//   domain -> ex: cliente.com.br
//   url    -> ex: https://cliente.com.br
//   host   -> ex: 10.0.0.0/24, 1.2.3.4 ou host
//
// Cada capacidade traz `doc` com a ficha técnica: resumo, como funciona, fluxo,
// motor e limites. Alimenta o painel "Como funciona" — transparência total.
export const CATEGORIES = [
  {
    cat: "Reconhecimento", items: [
      {
        name: "Enumeração de Ativos", icon: "assets", kind: "domain",
        desc: "Descobre subdomínios e hosts vivos de um domínio.",
        collectors: ["subdomain_enum"],
        doc: {
          como: "Consulta múltiplas fontes passivas de inteligência de domínios e certificados para listar subdomínios, depois resolve cada um para marcar os que estão ativos. Não envia tráfego ao alvo na fase passiva.",
          fluxo: ["Domínio", "Fontes passivas", "Dedup", "Resolução DNS", "Hosts vivos"],
          motor: "Motor próprio de enumeração passiva sobre múltiplas fontes de inteligência de domínios e transparência de certificados.",
          limites: "Passivo. Não força bruta de nomes nem varre portas.",
        },
      },
      {
        name: "OSINT", icon: "osint", kind: "domain",
        desc: "Pegada pública da empresa: e-mails, domínios e endereços IP.",
        collectors: ["osint"],
        doc: {
          como: "Reúne a pegada pública a partir de fontes abertas e de transparência de certificados, correlacionando e-mails, domínios relacionados e IPs atribuídos.",
          fluxo: ["Empresa / domínio", "Fontes abertas", "Correlação", "E-mails, domínios, IPs"],
          motor: "Coletores próprios sobre fontes públicas e transparência de certificados.",
          limites: "Somente informação pública. Não acessa o alvo diretamente.",
        },
      },
      {
        name: "Rede e Proteções", icon: "netdef", kind: "domain",
        desc: "DNS, hospedagem e camadas de proteção: CDN, WAF, gateway de e-mail e políticas DMARC, SPF, DNSSEC.",
        collectors: ["net_recon"],
        doc: {
          como: "Analisa os registros DNS e os cabeçalhos para identificar hospedagem, provedor de DNS e as defesas na frente do ambiente. As proteções entram na topologia e no relatório e orientam o teste.",
          fluxo: ["Domínio", "Consulta DNS", "Fingerprint de rede", "Camadas de proteção"],
          motor: "Resolução DNS e análise de cabeçalhos próprias.",
          limites: "Passivo. Mapeia defesas, não as contorna.",
        },
      },
      {
        name: "Exposições Públicas", icon: "exposure", kind: "domain",
        desc: "Localiza arquivos e páginas expostos, indexados em mecanismos de busca e no histórico público da web.",
        collectors: ["google_dorks", "wayback"],
        doc: {
          como: "Consulta mecanismos de busca com operadores direcionados e vasculha o histórico arquivado da web em busca de arquivos sensíveis, painéis e caminhos que já estiveram públicos.",
          fluxo: ["Domínio", "Mecanismos de busca", "Histórico arquivado", "Exposições"],
          motor: "Busca programável oficial e histórico público arquivado da web. Nunca raspa mecanismos de busca.",
          limites: "A busca em mecanismos requer integração configurada. Passivo.",
        },
      },
      {
        name: "Vazamentos", icon: "leaks", kind: "domain",
        desc: "Verifica e-mails e domínios da empresa em vazamentos conhecidos.",
        collectors: ["leaks"],
        doc: {
          como: "Cruza os e-mails e domínios do alvo com bases de vazamentos públicos para apontar credenciais potencialmente comprometidas.",
          fluxo: ["E-mails / domínio", "Base de vazamentos", "Correspondências"],
          motor: "Base de inteligência de vazamentos consagrada, via integração.",
          limites: "Requer integração configurada. Não expõe senhas.",
        },
      },
    ],
  },
  {
    cat: "Varredura", items: [
      {
        name: "Descoberta de Portas", icon: "ports", kind: "host",
        desc: "Portas, serviços e versões. Encontra hosts mesmo sem resposta a ping. O perfil completo deduz CVEs pela versão.",
        collectors: ["port_scan"],
        doc: {
          como: "Varre as portas do alvo por conexão TCP, identifica o serviço e a versão de cada porta aberta e, no perfil completo, correlaciona a versão com CVEs conhecidos.",
          fluxo: ["Alvo", "Varredura de portas", "Serviço e versão", "CVEs por versão"],
          motor: "Motor próprio de varredura e identificação de serviços, com correlação de versão a CVE.",
          limites: "Não explora. Sem flood, não derruba serviços.",
        },
      },
      {
        name: "Varredura Web", icon: "webscan", kind: "url",
        desc: "Varredura web completa: tecnologias, conteúdo exposto, páginas de login, APIs, captura de tela e verificação de vulnerabilidades. Escolha as etapas no próprio scan.",
        collectors: ["http_probe", "web_content", "content_discovery", "tech_detect", "screenshot", "web_vuln"],
        doc: {
          como: "Mapeia o serviço web de ponta a ponta: identifica o servidor, TLS e tecnologias, enumera a superfície a partir de robots, sitemap e rastreamento, captura a tela e checa vulnerabilidades por milhares de verificações. Cada etapa pode ser ligada ou desligada no scan.",
          fluxo: ["URL", "Fingerprint", "Mapa de conteúdo", "Captura de tela", "Vulnerabilidades"],
          motor: "Motores próprios de fingerprint e conteúdo, navegador headless para a captura e motor de verificação por modelos.",
          limites: "Somente requisições de leitura. Não-destrutivo.",
        },
      },
      {
        name: "Verificação de Vulnerabilidades", icon: "vulnscan", kind: "url",
        desc: "Executa apenas as verificações de vulnerabilidades: CVEs, configurações incorretas e exposições.",
        collectors: ["web_vuln"],
        doc: {
          como: "Roda milhares de verificações direcionadas sobre o alvo web, cobrindo CVEs, configurações incorretas e exposições conhecidas, a partir de uma base de modelos mantida pela comunidade.",
          fluxo: ["URL", "Modelos de verificação", "Correspondências", "Achados com CVE"],
          motor: "Motor de verificação por milhares de modelos mantidos pela comunidade.",
          limites: "Requer a base de modelos. Não-destrutivo.",
        },
      },
      {
        name: "Inventário OT/IoT", icon: "ot", kind: "host",
        desc: "Automação industrial: identifica controladores e dispositivos (Modbus, Siemens S7, EtherNet/IP, BACnet e brokers MQTT) e destaca OT exposto à rede. Somente leitura — nunca perturba o processo.",
        collectors: ["ot_scan"],
        doc: {
          como: "Fala cada protocolo industrial e lê apenas a IDENTIDADE do dispositivo — fabricante, modelo, firmware — com uma requisição de leitura por vez. Marca como crítico o dispositivo OT alcançável na rede corporativa ou na internet, o achado mais sério nesse mundo.",
          fluxo: ["Alvo na planta", "Sonda do protocolo", "Identidade de leitura", "OT exposto", "Relatório"],
          motor: "Sondas de leitura próprias para Modbus, S7, EtherNet/IP, BACnet e MQTT. Sem bibliotecas pesadas.",
          limites: "SOMENTE LEITURA. Nunca escreve em PLC, nunca muda estado, nunca envia controle. Gentil: uma conexão por vez, taxa baixa, aborta em anomalia. Enumeração profunda fica para a onda 2, com autorização.",
        },
      },
    ],
  },
  {
    cat: "Exploração", items: [
      {
        name: "Exploração Web", icon: "webexp", kind: "url",
        desc: "Rastreia a aplicação, localiza pontos de injeção e confirma XSS e SQL injection com evidência. Requer autorização de exploração.",
        collectors: ["web_exploit"], needsExploit: true,
        doc: {
          como: "Rastreia a aplicação, identifica parâmetros e formulários e envia cargas de prova inofensivas para confirmar, sem causar dano, a presença de XSS refletido e de SQL injection. Cada confirmação vem com a evidência do teste.",
          fluxo: ["URL", "Rastreamento", "Pontos de injeção", "Prova XSS / SQLi", "Evidência"],
          motor: "Motor de exploração próprio com cargas de leitura.",
          limites: "Não-destrutivo. Sem escrita, sem apagar dados, sem DoS.",
        },
      },
      {
        name: "Exploração de API", icon: "apiexp", kind: "url",
        desc: "Avalia os controles de autorização de endpoints de API: acesso sem autenticação e referência insegura a objetos por identificador. Somente leitura. Requer autorização de exploração.",
        collectors: ["api_exploit"], needsExploit: true,
        doc: {
          como: "Descobre endpoints de API e testa os controles de autorização: acesso sem autenticação, chamado Broken Object Level Authorization, e troca de identificador para alcançar objetos de outros usuários, o IDOR. Usa somente requisições de leitura.",
          fluxo: ["URL", "Endpoints de API", "Testes de autorização", "BOLA / IDOR", "Evidência"],
          motor: "Motor de exploração próprio, somente GET.",
          limites: "Não-destrutivo. Não altera nem cria dados.",
        },
      },
      {
        name: "Pentest de Aplicação de IA", icon: "aiapp", kind: "url",
        desc: "Testa um agente ou LLM do cliente contra injeção de prompt, fuga do objetivo e vazamento das instruções do sistema. Detecção por canário, não-destrutivo. Requer autorização de exploração.",
        collectors: ["ai_app_scan"], needsExploit: true,
        doc: {
          como: "Envia mensagens de teste ao endpoint do agente ou LLM e detecta, por canários, se a instrução injetada foi obedecida: o modelo só repete o token se a proteção caiu. Cobre injeção de prompt, jailbreak e vazamento das instruções do sistema, segundo o OWASP Top 10 para Aplicações de IA.",
          fluxo: ["Endpoint de IA", "Mensagens de teste", "Canário na resposta", "Falha confirmada", "Evidência OWASP"],
          motor: "Motor próprio de teste. Somente mensagens de teste, sem alterar nada.",
          limites: "Não-destrutivo. Exige o endpoint do agente e autorização de exploração.",
        },
      },
      {
        name: "Pentest de Servidor MCP", icon: "mcp", kind: "url",
        desc: "Fala o Model Context Protocol com o servidor do cliente, lista as ferramentas expostas e aponta as sensíveis e o acesso sem autenticação. Somente leitura. Requer autorização de exploração.",
        collectors: ["mcp_probe"], needsExploit: true,
        doc: {
          como: "Conecta ao servidor MCP, executa initialize e tools/list e inspeciona a superfície: ferramentas que executam comandos, escrevem ou acessam dados, e se o servidor responde sem autenticação. Não invoca nenhuma ferramenta do servidor.",
          fluxo: ["Servidor MCP", "Handshake do protocolo", "Lista de ferramentas", "Risco e exposição", "Evidência OWASP"],
          motor: "Cliente de protocolo próprio, transporte HTTP/streamable.",
          limites: "Somente leitura. Exige a URL do servidor MCP e autorização de exploração.",
        },
      },
      {
        name: "Ataque de Credenciais", icon: "creds", kind: "host",
        desc: "Testa credenciais fracas e padrão em serviços de autenticação web, FTP e SSH. Interrompe no primeiro acerto, com limite de tentativas. Requer autorização de exploração.",
        collectors: ["cred_attack"], needsExploit: true,
        doc: {
          como: "Localiza as superfícies de autenticação do alvo e testa um conjunto de credenciais, montado pela biblioteca mais uma lista inteligente derivada do contexto. Interrompe no primeiro acerto por serviço e respeita um teto de concorrência para não bloquear contas.",
          fluxo: ["Alvo", "Superfícies de login", "Credenciais", "Teste com anti-bloqueio", "Acesso confirmado"],
          motor: "Motor próprio de teste de autenticação para web, FTP e SSH.",
          limites: "Não-destrutivo. Anti-bloqueio. Sem força bruta ilimitada.",
        },
      },
      {
        name: "Validação", icon: "validate",
        desc: "Prova não-destrutiva das falhas já encontradas.",
        exploit: false,
        doc: {
          como: "Reexecuta, de forma segura e sem explorar, a confirmação das falhas já identificadas, registrando evidência de leitura para o relatório.",
          fluxo: ["Achados", "Reteste de leitura", "Confirmação", "Evidência"],
          motor: "Sondas seguras do motor de validação.",
          limites: "Somente leitura. Não-intrusivo.",
        },
      },
      {
        name: "Validação avançada", icon: "validate_adv",
        desc: "Confirmação ativa de SQLi, XSS e LFI, sem causar dano. Requer opt-in do cliente.",
        exploit: true, needsIntrusive: true,
        doc: {
          como: "Executa sondas ativas, porém não-destrutivas, para confirmar com profundidade SQL injection, XSS e leitura indevida de arquivos, somente onde o cliente autorizou expressamente.",
          fluxo: ["Achados", "Sondas ativas", "Confirmação profunda", "Evidência"],
          motor: "Sondas intrusivas não-destrutivas do motor de validação.",
          limites: "Exige opt-in explícito. Sem escrita e sem DoS.",
        },
      },
    ],
  },
];

export const FLAT_TOOLS = CATEGORIES.flatMap((c) => c.items);
