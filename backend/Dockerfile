FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Dependencias de sistema: build, libs do WeasyPrint, nmap e utilitarios.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    nmap curl unzip git ca-certificates \
    chromium fonts-liberation \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 \
    libffi-dev libcairo2 shared-mime-info fonts-dejavu \
    && rm -rf /var/lib/apt/lists/*

# Base LOCAL de CVE para o nmap (vulscan): bancos CSV de CVE embutidos ->
# o nmap correlaciona versao->CVE OFFLINE (sem vulners.com/internet no scan).
RUN git clone --depth 1 https://github.com/scipag/vulscan \
    /usr/share/nmap/scripts/vulscan 2>/dev/null || true

# Exploit-DB (searchsploit): base LOCAL para dizer se ha exploit publico por CVE.
RUN git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git \
    /opt/exploitdb 2>/dev/null \
    && ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit || true

# Ferramentas: nuclei (vulns), subfinder + amass (subdominios).
ARG NUCLEI_VERSION=3.3.5
ARG SUBFINDER_VERSION=2.6.6
ARG AMASS_VERSION=4.2.0
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in arm64) A=arm64;; *) A=amd64;; esac; \
    curl -sSL -o /tmp/nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${A}.zip"; \
    unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin; \
    curl -sSL -o /tmp/subfinder.zip "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${A}.zip"; \
    unzip -o /tmp/subfinder.zip subfinder -d /usr/local/bin; \
    curl -sSL -o /tmp/amass.zip "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VERSION}/amass_Linux_${A}.zip"; \
    unzip -o -j /tmp/amass.zip "amass_Linux_${A}/amass" -d /usr/local/bin; \
    rm -f /tmp/*.zip; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/subfinder /usr/local/bin/amass

# Templates do nuclei: OBRIGATORIOS. O scan roda com -disable-update-check, entao
# os templates NAO baixam sozinhos em runtime -> TEM que vir no build.
# IMPORTANTE: NAO usar `nuclei -update-templates` aqui. Esse updater usa a API do
# GitHub e, sem token, bate em rate-limit e falha em SILENCIO: grava o marcador de
# versao em ~/.config/nuclei mas NAO baixa os arquivos .yaml -> a imagem sai
# "pronta" porem vazia e o web_vuln falha com "no templates provided for scan".
# Por isso baixamos por GIT CLONE (confiavel, mesmo metodo do exploitdb acima).
# Nao derruba o build se o GitHub falhar, mas AVISA alto -- o worker no boot
# tambem recupera por git clone (_ensure_nuclei_templates).
RUN set -eux; ok=0; \
    for i in 1 2 3; do \
      rm -rf /root/nuclei-templates; \
      if git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates /root/nuclei-templates; then ok=1; break; fi; \
      echo ">> retry templates nuclei ($i)"; sleep 5; \
    done; \
    if [ "$ok" = 1 ]; then echo ">> templates nuclei: $(find /root/nuclei-templates -name '*.yaml' | wc -l) arquivos"; \
    else echo ">> AVISO: templates do nuclei NAO baixaram; rebuilde com internet (web_vuln fica vazio sem eles)"; fi

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
